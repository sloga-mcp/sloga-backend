use std::collections::HashMap;

use revolt_result::Result;

use crate::{
    now_ms, ReferenceDb, TvCertState, TvCertificate, TvCertificateRequest, TvCheckInRecord,
    TvComputerChange, TvDevice, TvLibrary, TvNotice, TvNoticeKind, TvPairing, TvPairingKind,
    TvPairingState, TvProbe, TvReplaces, TvRequest, TvRequestOutcome, TvServer, TvServerState,
    TvSessionInfo, TvShare, TvShareKey, TvShareState, TV_ORDER_SPACING_MS, TV_REPLACED_KEPT,
};

use super::{AbstractTv, CHECK_SPACING_MS};

fn share_key(server_id: &str, user_id: &str) -> TvShareKey {
    TvShareKey {
        server: server_id.to_string(),
        user: user_id.to_string(),
    }
}

/// The rows that match, oldest first and then by id
fn sorted<K, T, O>(
    rows: &HashMap<K, T>,
    matches: impl Fn(&T) -> bool,
    order: impl Fn(&T) -> O,
) -> Vec<T>
where
    T: Clone,
    O: Ord,
{
    let mut found: Vec<T> = rows.values().filter(|row| matches(row)).cloned().collect();
    found.sort_by_key(order);
    found
}

fn server_order(server: &TvServer) -> (i64, String) {
    (server.created_at, server.id.clone())
}

fn share_order(share: &TvShare) -> (i64, String, String) {
    (
        share.created_at,
        share.id.server.clone(),
        share.id.user.clone(),
    )
}

fn device_order(device: &TvDevice) -> (i64, String) {
    (device.created_at, device.id.clone())
}

/// Nobody holds the claim, or it is stale
fn claimable(claimed_at: Option<i64>, stale_before: i64) -> bool {
    claimed_at.map_or(true, |at| at < stale_before)
}

/// Store a notice in place of the one of its kind, unless that one is newer
fn add_notice(server: &mut TvServer, notice: &TvNotice) {
    let newer = |row: &TvNotice| row.kind == notice.kind && row.at > notice.at;
    if !server.notices.iter().any(newer) {
        server.notices.retain(|row| row.kind != notice.kind);
        server.notices.push(notice.clone());
    }
}

/// Whether a server has this credential now or had it before a replacement
fn is_taken(servers: &HashMap<String, TvServer>, credential_hash: &str) -> bool {
    servers.values().any(|row| {
        row.credential_hash == credential_hash
            || row
                .replaced_credentials
                .iter()
                .any(|hash| hash == credential_hash)
    })
}

/// Unlink a server that is not unlinked yet
fn unlink(server: &mut TvServer) -> bool {
    if server.state == TvServerState::Deleting {
        return false;
    }
    server.state = TvServerState::Deleting;
    server.desired_version += 1;
    server.desired_digest.clear();
    server.desired_ip = None;
    server.probe = None;
    true
}

// Each collection has its own lock and every operation takes one, except
// `delete_tv_server`, which locks `tv_servers`, then `tv_shares`, then
// `tv_requests`. Anything else that needs several must use that order.
#[async_trait]
impl AbstractTv for ReferenceDb {
    async fn insert_tv_server(&self, server: &TvServer) -> Result<bool> {
        let mut servers = self.tv_servers.lock().await;
        if servers.contains_key(&server.id)
            || servers.values().any(|row| row.label == server.label)
            || is_taken(&servers, &server.credential_hash)
        {
            return Ok(false);
        }
        servers.insert(server.id.clone(), server.clone());
        Ok(true)
    }

    async fn fetch_tv_server(&self, id: &str) -> Result<TvServer> {
        self.tv_servers
            .lock()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| create_error!(NotFound))
    }

    async fn fetch_tv_server_by_credential(
        &self,
        credential_hash: &str,
    ) -> Result<Option<TvServer>> {
        Ok(self
            .tv_servers
            .lock()
            .await
            .values()
            .find(|row| row.credential_hash == credential_hash)
            .cloned())
    }

    async fn is_tv_credential_taken(&self, credential_hash: &str) -> Result<bool> {
        let servers = self.tv_servers.lock().await;
        Ok(is_taken(&servers, credential_hash))
    }

    async fn is_tv_credential_replaced(&self, credential_hash: &str) -> Result<bool> {
        let servers = self.tv_servers.lock().await;
        Ok(servers.values().any(|row| {
            row.state != TvServerState::Deleting
                && row
                    .replaced_credentials
                    .iter()
                    .any(|hash| hash == credential_hash)
        }))
    }

    async fn fetch_tv_servers_by_owner(&self, user_id: &str) -> Result<Vec<TvServer>> {
        let servers = self.tv_servers.lock().await;
        Ok(sorted(
            &servers,
            |row| row.owner_id == user_id,
            server_order,
        ))
    }

    async fn fetch_tv_server_ids_by_owner(&self, user_id: &str) -> Result<Vec<String>> {
        let servers = self.fetch_tv_servers_by_owner(user_id).await?;
        Ok(servers.into_iter().map(|row| row.id).collect())
    }

    async fn fetch_tv_servers(&self, ids: &[String]) -> Result<Vec<TvServer>> {
        let servers = self.tv_servers.lock().await;
        Ok(sorted(&servers, |row| ids.contains(&row.id), server_order))
    }

    async fn fetch_all_tv_servers(&self) -> Result<Vec<TvServer>> {
        let servers = self.tv_servers.lock().await;
        Ok(sorted(&servers, |_| true, server_order))
    }

    async fn count_tv_servers(&self) -> Result<u64> {
        let servers = self.tv_servers.lock().await;
        Ok(servers
            .values()
            .filter(|row| row.state != TvServerState::Deleting || row.applied_ip.is_some())
            .count() as u64)
    }

    async fn set_tv_server_name(&self, id: &str, name: &str) -> Result<()> {
        if let Some(server) = self.tv_servers.lock().await.get_mut(id) {
            server.name = name.to_string();
        }
        Ok(())
    }

    async fn set_tv_server_state(
        &self,
        id: &str,
        from: &[TvServerState],
        to: TvServerState,
    ) -> Result<Option<TvServer>> {
        if to == TvServerState::Deleting {
            return Err(create_error!(InvalidOperation));
        }
        let mut servers = self.tv_servers.lock().await;
        Ok(match servers.get_mut(id) {
            Some(server) if from.contains(&server.state) => {
                server.state = to;
                Some(server.clone())
            }
            _ => None,
        })
    }

    async fn unlink_tv_server(&self, id: &str) -> Result<bool> {
        let mut servers = self.tv_servers.lock().await;
        Ok(servers.get_mut(id).is_some_and(unlink))
    }

    async fn unlink_tv_server_by_credential(
        &self,
        id: &str,
        credential_hash: &str,
    ) -> Result<bool> {
        let mut servers = self.tv_servers.lock().await;
        Ok(servers
            .get_mut(id)
            .filter(|server| server.credential_hash == credential_hash)
            .is_some_and(unlink))
    }

    async fn replace_tv_computer(
        &self,
        id: &str,
        owner_id: &str,
        approved_hash: &str,
        change: &TvComputerChange,
    ) -> Result<bool> {
        let mut servers = self.tv_servers.lock().await;
        if is_taken(&servers, &change.credential_hash) {
            return Ok(false);
        }
        let Some(server) = servers.get_mut(id).filter(|server| {
            server.owner_id == owner_id
                && matches!(server.state, TvServerState::Pending | TvServerState::Active)
                && server.credential_hash == approved_hash
        }) else {
            return Ok(false);
        };

        let change = change.clone();
        let old = std::mem::replace(&mut server.credential_hash, change.credential_hash);
        server.replaced_credentials.push(old);
        let surplus = server
            .replaced_credentials
            .len()
            .saturating_sub(TV_REPLACED_KEPT);
        server.replaced_credentials.drain(..surplus);
        server.public_key = change.public_key;
        server.key_fingerprint = change.key_fingerprint;
        server.state = TvServerState::Pending;
        server.desired_version += 1;
        server.desired_digest.clear();
        server.acked_version = 0;
        server.port = None;
        server.version.clear();
        server.last_seen = None;
        server.desired_ip = None;
        server.probe = None;
        server
            .notices
            .retain(|row| row.kind != TvNoticeKind::NewKeyWaiting);
        server.problem = None;
        server.high_port_changed_at = None;
        server.replaced_at = Some(change.now);
        Ok(true)
    }

    async fn record_tv_checkin(
        &self,
        id: &str,
        credential_hash: &str,
        record: &TvCheckInRecord,
    ) -> Result<Option<TvServer>> {
        let mut servers = self.tv_servers.lock().await;
        let Some(server) = servers
            .get_mut(id)
            .filter(|server| server.credential_hash == credential_hash)
        else {
            return Ok(None);
        };
        server.last_seen = Some(record.now);
        server.version = record.version.clone();
        server.port = record.port;
        let linked = server.state != TvServerState::Deleting;
        if let Some(ip) = record.observed_ip.as_ref().filter(|_| linked) {
            let stored = server.desired_ip.replace(ip.clone());
            if stored.is_some_and(|stored| stored != *ip) {
                let notice = TvNotice {
                    kind: TvNoticeKind::NetworkChanged,
                    at: record.now,
                };
                add_notice(server, &notice);
            }
        }
        server.problem = record.problem;
        if record.applied_version > server.desired_version {
            server.desired_version = record.applied_version.saturating_add(1);
        } else {
            server.acked_version = server.acked_version.max(record.applied_version);
        }
        if let Some(probe) = server.probe.as_mut().filter(|_| record.check_now) {
            probe.next_at = probe.next_at.min(probe.checked_at + CHECK_SPACING_MS);
        }
        Ok(Some(server.clone()))
    }

    async fn change_tv_high_port(
        &self,
        id: &str,
        from: i32,
        to: i32,
        now: i64,
        changed_before: i64,
    ) -> Result<bool> {
        let mut servers = self.tv_servers.lock().await;
        Ok(match servers.get_mut(id) {
            Some(server)
                if server.high_port == from
                    && server
                        .high_port_changed_at
                        .map_or(true, |at| at < changed_before) =>
            {
                server.high_port = to;
                server.high_port_changed_at = Some(now);
                true
            }
            _ => false,
        })
    }

    async fn advance_tv_desired(
        &self,
        id: &str,
        expected_version: i64,
        digest: &str,
    ) -> Result<Option<TvServer>> {
        let mut servers = self.tv_servers.lock().await;
        Ok(match servers.get_mut(id) {
            Some(server) if server.desired_version == expected_version => {
                server.desired_version += 1;
                server.desired_digest = digest.to_string();
                Some(server.clone())
            }
            _ => None,
        })
    }

    async fn claim_tv_dns(&self, id: &str, now: i64, stale_before: i64) -> Result<bool> {
        let mut servers = self.tv_servers.lock().await;
        Ok(match servers.get_mut(id) {
            Some(server) if claimable(server.dns_claimed_at, stale_before) => {
                server.dns_claimed_at = Some(now);
                true
            }
            _ => false,
        })
    }

    async fn release_tv_dns(&self, id: &str, claimed_at: i64) -> Result<()> {
        if let Some(server) = self.tv_servers.lock().await.get_mut(id) {
            if server.dns_claimed_at == Some(claimed_at) {
                server.dns_claimed_at = None;
            }
        }
        Ok(())
    }

    async fn set_tv_probe(
        &self,
        checked: &TvServer,
        claimed_at: i64,
        probe: &TvProbe,
    ) -> Result<bool> {
        let mut servers = self.tv_servers.lock().await;
        Ok(match servers.get_mut(&checked.id) {
            Some(server)
                if server.dns_claimed_at == Some(claimed_at)
                    && server.credential_hash == checked.credential_hash
                    && server.key_fingerprint == checked.key_fingerprint
                    && server.state != TvServerState::Deleting =>
            {
                server.probe = Some(probe.clone());
                true
            }
            _ => false,
        })
    }

    async fn set_tv_applied_ip(&self, id: &str, claimed_at: i64, ip: Option<&str>) -> Result<bool> {
        let mut servers = self.tv_servers.lock().await;
        Ok(match servers.get_mut(id) {
            Some(server) if server.dns_claimed_at == Some(claimed_at) => {
                server.applied_ip = ip.map(str::to_string);
                true
            }
            _ => false,
        })
    }

    async fn put_tv_notice(&self, id: &str, notice: &TvNotice) -> Result<()> {
        if let Some(server) = self.tv_servers.lock().await.get_mut(id) {
            add_notice(server, notice);
        }
        Ok(())
    }

    async fn clear_tv_notices(&self, id: &str) -> Result<()> {
        if let Some(server) = self.tv_servers.lock().await.get_mut(id) {
            server.notices.clear();
            server.replaced_at = None;
        }
        Ok(())
    }

    async fn set_tv_server_key(
        &self,
        id: &str,
        expected_fingerprint: &str,
        spki: &str,
        fingerprint: &str,
    ) -> Result<bool> {
        let mut servers = self.tv_servers.lock().await;
        Ok(match servers.get_mut(id) {
            Some(server) if server.key_fingerprint == expected_fingerprint => {
                server.public_key = spki.to_string();
                server.key_fingerprint = fingerprint.to_string();
                true
            }
            _ => false,
        })
    }

    async fn delete_tv_server(&self, id: &str) -> Result<()> {
        let mut servers = self.tv_servers.lock().await;
        let mut shares = self.tv_shares.lock().await;
        let mut requests = self.tv_requests.lock().await;
        shares.retain(|key, _| key.server != id);
        requests.retain(|_, row| row.server_id != id);
        servers.remove(id);
        Ok(())
    }

    async fn fetch_tv_share(&self, server_id: &str, user_id: &str) -> Result<Option<TvShare>> {
        Ok(self
            .tv_shares
            .lock()
            .await
            .get(&share_key(server_id, user_id))
            .cloned())
    }

    async fn fetch_tv_shares_by_server(&self, server_id: &str) -> Result<Vec<TvShare>> {
        let shares = self.tv_shares.lock().await;
        Ok(sorted(
            &shares,
            |row| row.id.server == server_id,
            share_order,
        ))
    }

    async fn fetch_tv_shares_by_user(&self, user_id: &str) -> Result<Vec<TvShare>> {
        let shares = self.tv_shares.lock().await;
        Ok(sorted(&shares, |row| row.id.user == user_id, share_order))
    }

    async fn fetch_tv_share_keys_by_user(&self, user_id: &str) -> Result<Vec<TvShareKey>> {
        let shares = self.fetch_tv_shares_by_user(user_id).await?;
        Ok(shares.into_iter().map(|row| row.id).collect())
    }

    async fn invite_tv_share(&self, share: &TvShare) -> Result<bool> {
        let mut shares = self.tv_shares.lock().await;
        let mut row = share.clone();
        if let Some(stored) = shares.get(&share.id) {
            if stored.state != TvShareState::Removed {
                return Ok(false);
            }
            row.owes_removal = true;
        }
        shares.insert(share.id.clone(), row);
        Ok(true)
    }

    async fn accept_tv_share(&self, server_id: &str, user_id: &str) -> Result<Option<TvShare>> {
        let mut shares = self.tv_shares.lock().await;
        Ok(match shares.get_mut(&share_key(server_id, user_id)) {
            Some(share) if share.state == TvShareState::Pending => {
                share.state = TvShareState::Accepted;
                Some(share.clone())
            }
            _ => None,
        })
    }

    async fn set_tv_share_libraries(
        &self,
        server_id: &str,
        user_id: &str,
        libraries: &[String],
    ) -> Result<bool> {
        let mut shares = self.tv_shares.lock().await;
        Ok(match shares.get_mut(&share_key(server_id, user_id)) {
            Some(share) if share.state != TvShareState::Removed => {
                share.libraries = libraries.to_vec();
                true
            }
            _ => false,
        })
    }

    async fn end_tv_share(&self, server_id: &str, user_id: &str) -> Result<bool> {
        let mut shares = self.tv_shares.lock().await;
        let key = share_key(server_id, user_id);
        let Some(share) = shares.get_mut(&key) else {
            return Ok(false);
        };
        match share.state {
            TvShareState::Removed => return Ok(false),
            TvShareState::Pending if !share.owes_removal => {
                shares.remove(&key);
            }
            TvShareState::Pending | TvShareState::Accepted => {
                share.state = TvShareState::Removed;
                share.owes_removal = true;
                share.removed_in = None;
            }
        }
        Ok(true)
    }

    async fn stamp_tv_removed(
        &self,
        server_id: &str,
        removed: &[(String, String)],
        version: i64,
    ) -> Result<()> {
        let mut shares = self.tv_shares.lock().await;
        for (user_id, grant_id) in removed {
            if let Some(share) = shares.get_mut(&share_key(server_id, user_id)) {
                if share.state == TvShareState::Removed
                    && share.grant_id == *grant_id
                    && share.removed_in.is_none()
                {
                    share.removed_in = Some(version);
                }
            }
        }
        Ok(())
    }

    async fn confirm_tv_removed(&self, server_id: &str, acked_version: i64) -> Result<u64> {
        let mut shares = self.tv_shares.lock().await;
        let before = shares.len();
        shares.retain(|key, row| {
            key.server != server_id
                || row.state != TvShareState::Removed
                || row
                    .removed_in
                    .map_or(true, |version| version > acked_version)
        });
        Ok((before - shares.len()) as u64)
    }

    async fn insert_tv_request(&self, request: &TvRequest) -> Result<TvRequest> {
        let mut requests = self.tv_requests.lock().await;
        if let Some(stored) = requests.get(&request.id) {
            if stored.expires_at > request.created_at {
                return Ok(stored.clone());
            }
        }
        requests.insert(request.id.clone(), request.clone());
        Ok(request.clone())
    }

    async fn fetch_tv_request(&self, id: &str) -> Result<Option<TvRequest>> {
        let now = now_ms();
        Ok(self
            .tv_requests
            .lock()
            .await
            .get(id)
            .filter(|row| row.expires_at > now)
            .cloned())
    }

    async fn fetch_open_tv_requests(&self, server_id: &str, now: i64) -> Result<Vec<TvRequest>> {
        let requests = self.tv_requests.lock().await;
        Ok(sorted(
            &requests,
            |row| row.server_id == server_id && row.outcome.is_none() && row.expires_at > now,
            |row| (row.created_at, row.id.clone()),
        ))
    }

    async fn finish_tv_request(
        &self,
        server_id: &str,
        id: &str,
        outcome: TvRequestOutcome,
        sessions: Option<Vec<TvSessionInfo>>,
        libraries: Option<Vec<TvLibrary>>,
    ) -> Result<bool> {
        let now = now_ms();
        let mut requests = self.tv_requests.lock().await;
        Ok(match requests.get_mut(id) {
            Some(row)
                if row.server_id == server_id && row.outcome.is_none() && row.expires_at > now =>
            {
                row.outcome = Some(outcome);
                row.sessions = sessions;
                row.libraries = libraries;
                true
            }
            _ => false,
        })
    }

    async fn delete_tv_requests_for_device(&self, device_id: &str) -> Result<()> {
        self.tv_requests
            .lock()
            .await
            .retain(|_, row| row.device_id != device_id);
        Ok(())
    }

    async fn delete_tv_requests_for_user(&self, user_id: &str) -> Result<()> {
        self.tv_requests
            .lock()
            .await
            .retain(|_, row| row.user_id != user_id);
        Ok(())
    }

    async fn delete_tv_requests_for_server(&self, server_id: &str) -> Result<()> {
        self.tv_requests
            .lock()
            .await
            .retain(|_, row| row.server_id != server_id);
        Ok(())
    }

    async fn insert_tv_pairing(&self, pairing: &TvPairing) -> Result<bool> {
        let mut pairings = self.tv_pairings.lock().await;
        let clashes = |row: &TvPairing| row.id == pairing.id || row.code_hash == pairing.code_hash;
        pairings.retain(|_, row| !clashes(row) || row.expires_at > pairing.created_at);
        if pairings.values().any(clashes) {
            return Ok(false);
        }
        pairings.insert(pairing.id.clone(), pairing.clone());
        Ok(true)
    }

    async fn count_live_tv_pairings(&self, kind: TvPairingKind, now: i64) -> Result<u64> {
        let pairings = self.tv_pairings.lock().await;
        Ok(pairings
            .values()
            .filter(|row| row.kind == kind && row.expires_at > now)
            .count() as u64)
    }

    async fn fetch_tv_pairing_by_code(
        &self,
        code_hash: &str,
        now: i64,
    ) -> Result<Option<TvPairing>> {
        Ok(self
            .tv_pairings
            .lock()
            .await
            .values()
            .find(|row| {
                row.code_hash == code_hash
                    && row.state == TvPairingState::Waiting
                    && row.expires_at > now
            })
            .cloned())
    }

    async fn fetch_tv_pairing(&self, id: &str, now: i64) -> Result<Option<TvPairing>> {
        Ok(self
            .tv_pairings
            .lock()
            .await
            .get(id)
            .filter(|row| row.expires_at > now)
            .cloned())
    }

    async fn decide_tv_pairing(
        &self,
        code_hash: &str,
        now: i64,
        approved_by: Option<(&str, &str)>,
        name: Option<&str>,
        replaces: Option<&TvReplaces>,
    ) -> Result<Option<TvPairing>> {
        let mut pairings = self.tv_pairings.lock().await;
        let Some(row) = pairings.values_mut().find(|row| {
            row.code_hash == code_hash
                && row.state == TvPairingState::Waiting
                && row.expires_at > now
        }) else {
            return Ok(None);
        };
        row.state = if approved_by.is_some() {
            TvPairingState::Approved
        } else {
            TvPairingState::Denied
        };
        row.replaces = replaces.filter(|_| approved_by.is_some()).cloned();
        let (approved_by, approved_session) = approved_by.unzip();
        row.approved_by = approved_by.map(str::to_string);
        row.approved_session = approved_session.map(str::to_string);
        row.name = name.map(str::to_string);
        row.code_hash = format!("used:{}", row.id);
        Ok(Some(row.clone()))
    }

    async fn claim_tv_pairing(
        &self,
        id: &str,
        poll_secret_hash: &str,
        now: i64,
    ) -> Result<Option<TvPairing>> {
        let mut pairings = self.tv_pairings.lock().await;
        let ready = pairings.get(id).is_some_and(|row| {
            row.poll_secret_hash == poll_secret_hash
                && row.state == TvPairingState::Approved
                && row.expires_at > now
        });
        Ok(if ready { pairings.remove(id) } else { None })
    }

    async fn delete_tv_pairings_for_user(&self, user_id: &str) -> Result<()> {
        self.tv_pairings
            .lock()
            .await
            .retain(|_, row| row.approved_by.as_deref() != Some(user_id));
        Ok(())
    }

    async fn insert_tv_device(&self, device: &TvDevice) -> Result<bool> {
        let mut devices = self.tv_devices.lock().await;
        // `None` never clashes with `None`
        let same = |a: &Option<String>, b: &Option<String>| a.is_some() && a == b;
        if devices.contains_key(&device.id)
            || devices.values().any(|row| {
                same(&row.credential_hash, &device.credential_hash)
                    || same(&row.session_id, &device.session_id)
            })
        {
            return Ok(false);
        }
        devices.insert(device.id.clone(), device.clone());
        Ok(true)
    }

    async fn fetch_tv_device(&self, id: &str) -> Result<Option<TvDevice>> {
        Ok(self.tv_devices.lock().await.get(id).cloned())
    }

    async fn fetch_tv_devices(&self, ids: &[String]) -> Result<Vec<TvDevice>> {
        let devices = self.tv_devices.lock().await;
        Ok(sorted(&devices, |row| ids.contains(&row.id), device_order))
    }

    async fn fetch_tv_device_by_credential(
        &self,
        credential_hash: &str,
    ) -> Result<Option<TvDevice>> {
        Ok(self
            .tv_devices
            .lock()
            .await
            .values()
            .find(|row| row.credential_hash.as_deref() == Some(credential_hash))
            .cloned())
    }

    async fn fetch_tv_device_by_session(&self, session_id: &str) -> Result<Option<TvDevice>> {
        Ok(self
            .tv_devices
            .lock()
            .await
            .values()
            .find(|row| row.session_id.as_deref() == Some(session_id))
            .cloned())
    }

    async fn fetch_tv_devices_by_user(&self, user_id: &str) -> Result<Vec<TvDevice>> {
        let devices = self.tv_devices.lock().await;
        Ok(sorted(&devices, |row| row.user_id == user_id, device_order))
    }

    async fn touch_tv_device(&self, id: &str, now: i64) -> Result<()> {
        if let Some(device) = self.tv_devices.lock().await.get_mut(id) {
            device.last_seen = now;
        }
        Ok(())
    }

    async fn delete_tv_device(&self, id: &str, user_id: &str) -> Result<bool> {
        let mut devices = self.tv_devices.lock().await;
        let theirs = devices.get(id).is_some_and(|row| row.user_id == user_id);
        if theirs {
            devices.remove(id);
        }
        Ok(theirs)
    }

    async fn delete_tv_devices_by_user(&self, user_id: &str) -> Result<u64> {
        let mut devices = self.tv_devices.lock().await;
        let before = devices.len();
        devices.retain(|_, row| row.user_id != user_id);
        Ok((before - devices.len()) as u64)
    }

    async fn fetch_tv_certificate(&self, server_id: &str) -> Result<Option<TvCertificate>> {
        Ok(self.tv_certificates.lock().await.get(server_id).cloned())
    }

    async fn insert_tv_certificate(&self, certificate: &TvCertificate) -> Result<bool> {
        let mut certificates = self.tv_certificates.lock().await;
        if certificates.contains_key(&certificate.id) {
            return Ok(false);
        }
        certificates.insert(certificate.id.clone(), certificate.clone());
        Ok(true)
    }

    async fn request_tv_certificate(
        &self,
        server_id: &str,
        expected_fingerprint: &str,
        request: &TvCertificateRequest,
    ) -> Result<bool> {
        let mut certificates = self.tv_certificates.lock().await;
        Ok(match certificates.get_mut(server_id) {
            Some(row) if row.key_fingerprint == expected_fingerprint => {
                let request = request.clone();
                row.state = request.state;
                row.csr = request.csr;
                let mut current = row.next_attempt_at;
                if row.key_fingerprint != request.key_fingerprint {
                    current =
                        current.min(request.next_attempt_at.saturating_add(TV_ORDER_SPACING_MS));
                    row.chain_pem = None;
                    row.serial = None;
                    row.not_after = None;
                    row.renew_at = None;
                    row.issued_at = None;
                }
                row.key_fingerprint = request.key_fingerprint;
                row.pending_csr = request.pending_csr;
                row.pending_key = request.pending_key;
                row.pending_fingerprint = request.pending_fingerprint;
                row.attempts = request.attempts;
                row.next_attempt_at = request.next_attempt_at.max(current);
                true
            }
            _ => false,
        })
    }

    async fn clear_tv_waiting_key(&self, server_id: &str) -> Result<()> {
        if let Some(row) = self.tv_certificates.lock().await.get_mut(server_id) {
            if row.state == TvCertState::WaitingOwner {
                row.state = match row.chain_pem {
                    Some(_) => TvCertState::Issued,
                    None => TvCertState::Queued,
                };
            }
            row.pending_csr = None;
            row.pending_key = None;
            row.pending_fingerprint = None;
        }
        Ok(())
    }

    async fn fetch_all_tv_certificates(&self) -> Result<Vec<TvCertificate>> {
        let certificates = self.tv_certificates.lock().await;
        Ok(sorted(&certificates, |_| true, |row| row.id.clone()))
    }

    async fn claim_tv_certificate(
        &self,
        server_id: &str,
        now: i64,
        stale_before: i64,
    ) -> Result<bool> {
        let mut certificates = self.tv_certificates.lock().await;
        Ok(match certificates.get_mut(server_id) {
            Some(row) if claimable(row.claimed_at, stale_before) => {
                row.claimed_at = Some(now);
                true
            }
            _ => false,
        })
    }

    async fn finish_tv_certificate(
        &self,
        claimed_at: i64,
        key_fingerprint: &str,
        certificate: &TvCertificate,
    ) -> Result<bool> {
        let mut certificates = self.tv_certificates.lock().await;
        let Some(row) = certificates.get_mut(&certificate.id) else {
            return Ok(false);
        };
        row.counted_at = row.counted_at.max(certificate.counted_at);
        if row.claimed_at != Some(claimed_at) {
            return Ok(false);
        }
        row.claimed_at = None;
        if row.key_fingerprint != key_fingerprint {
            return Ok(false);
        }
        if row.state != TvCertState::WaitingOwner {
            row.state = certificate.state;
        }
        row.chain_pem = certificate.chain_pem.clone();
        row.serial = certificate.serial.clone();
        row.not_after = certificate.not_after;
        row.renew_at = certificate.renew_at;
        row.issued_at = certificate.issued_at;
        row.attempts = certificate.attempts;
        row.next_attempt_at = certificate.next_attempt_at;
        Ok(true)
    }

    async fn count_tv_certificates_since(&self, since: i64) -> Result<u64> {
        let certificates = self.tv_certificates.lock().await;
        Ok(certificates
            .values()
            .filter(|row| row.counted_at.is_some_and(|at| at >= since))
            .count() as u64)
    }

    async fn delete_tv_certificate(&self, server_id: &str) -> Result<()> {
        self.tv_certificates.lock().await.remove(server_id);
        Ok(())
    }
}
