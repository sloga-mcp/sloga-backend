use revolt_result::Result;

use crate::{
    TvCertificate, TvCertificateRequest, TvCheckInRecord, TvComputerChange, TvDevice, TvLibrary,
    TvNotice, TvPairing, TvPairingKind, TvProbe, TvReplaces, TvRequest, TvRequestOutcome, TvServer,
    TvServerState, TvSessionInfo, TvShare, TvShareKey,
};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// Least time between two outside checks of a server, also when it asks for
/// one
const CHECK_SPACING_MS: i64 = 30_000;

/// Storage for Sloga TV.
///
/// Every state change is one atomic operation on one row, with the state it
/// expects as part of the match. Rows with an `expires_at` count as gone from
/// that moment on, whether or not they have been cleaned up. Lists come back
/// oldest first.
#[async_trait]
pub trait AbstractTv: Sync + Send {
    // Servers

    /// Insert a server. False when its id, label or credential is taken; the
    /// credential of a computer that was replaced stays taken.
    async fn insert_tv_server(&self, server: &TvServer) -> Result<bool>;

    /// NotFound when there is no such server
    async fn fetch_tv_server(&self, id: &str) -> Result<TvServer>;

    async fn fetch_tv_server_by_credential(
        &self,
        credential_hash: &str,
    ) -> Result<Option<TvServer>>;

    /// Whether a server has this credential now, or remembers it as the one of
    /// an earlier computer. It cannot be used for another link then. Works on
    /// rows that cannot be read too.
    async fn is_tv_credential_taken(&self, credential_hash: &str) -> Result<bool>;

    /// Whether this is the credential of a computer that another one has
    /// replaced. Works on rows that cannot be read too. A server that is being
    /// unlinked does not count: nobody serves there any more.
    async fn is_tv_credential_replaced(&self, credential_hash: &str) -> Result<bool>;

    async fn fetch_tv_servers_by_owner(&self, user_id: &str) -> Result<Vec<TvServer>>;

    /// The ids alone, so that a row that cannot be read is in the list too
    async fn fetch_tv_server_ids_by_owner(&self, user_id: &str) -> Result<Vec<String>>;

    /// The servers that exist among `ids`
    async fn fetch_tv_servers(&self, ids: &[String]) -> Result<Vec<TvServer>>;

    /// Every server whose row can be read. The ids of the others are logged:
    /// a server missing here may still exist.
    async fn fetch_all_tv_servers(&self) -> Result<Vec<TvServer>>;

    /// Count the servers, without the unlinked ones whose address is withdrawn
    async fn count_tv_servers(&self) -> Result<u64>;

    /// Does nothing when the server is gone
    async fn set_tv_server_name(&self, id: &str, name: &str) -> Result<()>;

    /// Move a server to `to` if it is in one of the `from` states. Returns
    /// the updated row, or `None` when nothing matched. `Deleting` is refused
    /// as a target; that is `unlink_tv_server`.
    async fn set_tv_server_state(
        &self,
        id: &str,
        from: &[TvServerState],
        to: TvServerState,
    ) -> Result<Option<TvServer>>;

    /// Move a server to `Deleting` from any other state, also when the rest of
    /// its row cannot be read. True if this call did it.
    ///
    /// Raises `desired_version`, clears `desired_digest`, and removes
    /// `desired_ip` and `probe`.
    async fn unlink_tv_server(&self, id: &str) -> Result<bool>;

    /// The same, only while the server still has this credential
    async fn unlink_tv_server_by_credential(&self, id: &str, credential_hash: &str)
        -> Result<bool>;

    /// Put another computer in the place of the one a server has. True if
    /// written.
    ///
    /// Only for a pending or active server of this owner that still has the
    /// credential `approved_hash`. False as well when the new credential is
    /// taken (`is_tv_credential_taken`), which is read before the write.
    ///
    /// The server is pending again and has confirmed nothing, whatever it
    /// reported or was measured to be is gone, and `desired_version` rises by
    /// one. `approved_hash` goes on the list of earlier credentials. What the
    /// owner chose stays, and so do `applied_ip` and `dns_claimed_at`, which
    /// are the address worker's.
    async fn replace_tv_computer(
        &self,
        id: &str,
        owner_id: &str,
        approved_hash: &str,
        change: &TvComputerChange,
    ) -> Result<bool>;

    /// Record a check-in and return the updated row (`None`: no such server,
    /// or it has another credential by now).
    ///
    /// `acked_version` only rises, and never above the stored
    /// `desired_version`. An `applied_version` above it acknowledges nothing;
    /// `desired_version` then moves past it, so that the next answer is newer
    /// than what the server has. `check_now` brings the next outside check
    /// forward, to no sooner than 30 seconds after the last one.
    ///
    /// An address other than the stored one also leaves a `NetworkChanged`
    /// notice. An unlinked server gets neither address nor notice.
    async fn record_tv_checkin(
        &self,
        id: &str,
        credential_hash: &str,
        record: &TvCheckInRecord,
    ) -> Result<Option<TvServer>>;

    /// Replace the port `from` with `to` at `now`, only while `from` is still
    /// the stored one and was not itself chosen at `changed_before` or later.
    /// True if written.
    async fn change_tv_high_port(
        &self,
        id: &str,
        from: i32,
        to: i32,
        now: i64,
        changed_before: i64,
    ) -> Result<bool>;

    /// Raise `desired_version` by one and store the digest, only while the
    /// stored version is still `expected_version`. Returns the updated row.
    async fn advance_tv_desired(
        &self,
        id: &str,
        expected_version: i64,
        digest: &str,
    ) -> Result<Option<TvServer>>;

    /// Claim the address work of a server at `now`. True when nobody held it,
    /// or the holder claimed it before `stale_before`.
    async fn claim_tv_dns(&self, id: &str, now: i64, stale_before: i64) -> Result<bool>;

    /// Let go of a claim made at `claimed_at`; a later claim is left alone
    async fn release_tv_dns(&self, id: &str, claimed_at: i64) -> Result<()>;

    /// Store the result of an outside check. `checked` is the server as it was
    /// checked. True if written; false when the claim made at `claimed_at` is
    /// gone, the server was unlinked, or its key or credential is another one
    /// by now.
    async fn set_tv_probe(
        &self,
        checked: &TvServer,
        claimed_at: i64,
        probe: &TvProbe,
    ) -> Result<bool>;

    /// `None` clears the address. True if written; false when the claim made
    /// at `claimed_at` is gone.
    async fn set_tv_applied_ip(&self, id: &str, claimed_at: i64, ip: Option<&str>) -> Result<bool>;

    /// Store a notice in place of the one of the same kind, unless that one
    /// is newer
    async fn put_tv_notice(&self, id: &str, notice: &TvNotice) -> Result<()>;

    /// Remove the notices, and `replaced_at` with them
    async fn clear_tv_notices(&self, id: &str) -> Result<()>;

    /// Replace the public key of a server, only while the fingerprint of the
    /// stored one is `expected_fingerprint`. True if written.
    async fn set_tv_server_key(
        &self,
        id: &str,
        expected_fingerprint: &str,
        spki: &str,
        fingerprint: &str,
    ) -> Result<bool>;

    /// Delete a server with its shares and requests. Its certificate row
    /// stays. Safe to repeat.
    async fn delete_tv_server(&self, id: &str) -> Result<()>;

    // Shares

    async fn fetch_tv_share(&self, server_id: &str, user_id: &str) -> Result<Option<TvShare>>;

    async fn fetch_tv_shares_by_server(&self, server_id: &str) -> Result<Vec<TvShare>>;

    async fn fetch_tv_shares_by_user(&self, user_id: &str) -> Result<Vec<TvShare>>;

    /// The keys alone, so that a row that cannot be read is in the list too
    async fn fetch_tv_share_keys_by_user(&self, user_id: &str) -> Result<Vec<TvShareKey>>;

    /// Store an invite. A removed share is replaced, and the new row then
    /// owes that removal. False when a pending or accepted share exists.
    async fn invite_tv_share(&self, share: &TvShare) -> Result<bool>;

    /// Accept a pending share. Returns the updated row.
    async fn accept_tv_share(&self, server_id: &str, user_id: &str) -> Result<Option<TvShare>>;

    /// Change the libraries of a pending or accepted share
    async fn set_tv_share_libraries(
        &self,
        server_id: &str,
        user_id: &str,
        libraries: &[String],
    ) -> Result<bool>;

    /// End a pending or accepted share. True if this call ended it.
    ///
    /// An accepted share, or a pending one that still owes a removal, stays
    /// as a removed row until the server confirms. Any other pending share is
    /// deleted. Works on a row that cannot be read too.
    async fn end_tv_share(&self, server_id: &str, user_id: &str) -> Result<bool>;

    /// Note on removed shares, given as `(user id, grant id)`, that settings
    /// `version` no longer lists them. A share that is already stamped, or
    /// was invited again under another grant, is left alone.
    async fn stamp_tv_removed(
        &self,
        server_id: &str,
        removed: &[(String, String)],
        version: i64,
    ) -> Result<()>;

    /// Delete the removed shares the server has dealt with by
    /// `acked_version`. Returns how many.
    async fn confirm_tv_removed(&self, server_id: &str, acked_version: i64) -> Result<u64>;

    // Requests

    /// Insert a request and return it, or return the stored row when the id
    /// exists. A row that expired by the new one's `created_at` is replaced.
    async fn insert_tv_request(&self, request: &TvRequest) -> Result<TvRequest>;

    async fn fetch_tv_request(&self, id: &str) -> Result<Option<TvRequest>>;

    /// The requests a server still has to answer
    async fn fetch_open_tv_requests(&self, server_id: &str, now: i64) -> Result<Vec<TvRequest>>;

    /// Store a server's answer. The first answer wins; false for any later
    /// one, for another server's request and for an expired one.
    async fn finish_tv_request(
        &self,
        server_id: &str,
        id: &str,
        outcome: TvRequestOutcome,
        sessions: Option<Vec<TvSessionInfo>>,
        libraries: Option<Vec<TvLibrary>>,
    ) -> Result<bool>;

    async fn delete_tv_requests_for_device(&self, device_id: &str) -> Result<()>;

    async fn delete_tv_requests_for_user(&self, user_id: &str) -> Result<()>;

    async fn delete_tv_requests_for_server(&self, server_id: &str) -> Result<()>;

    // Pairings

    /// Insert a pairing. False when its id or code is in use. A row that
    /// expired by the new one's `created_at` does not count.
    async fn insert_tv_pairing(&self, pairing: &TvPairing) -> Result<bool>;

    /// Count the pairings of a kind that have not expired, in any state
    async fn count_live_tv_pairings(&self, kind: TvPairingKind, now: i64) -> Result<u64>;

    /// Find a pairing that waits for a decision by its code
    async fn fetch_tv_pairing_by_code(
        &self,
        code_hash: &str,
        now: i64,
    ) -> Result<Option<TvPairing>>;

    async fn fetch_tv_pairing(&self, id: &str, now: i64) -> Result<Option<TvPairing>>;

    /// Approve a waiting pairing for a user, given by the id of the user and
    /// of the session they approve it with, or deny it with `approved_by:
    /// None`. The code stops working either way. `name` is stored as given,
    /// and so is `replaces`, but only with an approval. Returns the updated
    /// row; of several decisions only one gets it.
    async fn decide_tv_pairing(
        &self,
        code_hash: &str,
        now: i64,
        approved_by: Option<(&str, &str)>,
        name: Option<&str>,
        replaces: Option<&TvReplaces>,
    ) -> Result<Option<TvPairing>>;

    /// Take an approved pairing: the row is returned to one caller and gone
    async fn claim_tv_pairing(
        &self,
        id: &str,
        poll_secret_hash: &str,
        now: i64,
    ) -> Result<Option<TvPairing>>;

    /// Delete the pairings a user approved
    async fn delete_tv_pairings_for_user(&self, user_id: &str) -> Result<()>;

    // Devices

    /// Insert a device. False when its id, credential or session is taken.
    async fn insert_tv_device(&self, device: &TvDevice) -> Result<bool>;

    async fn fetch_tv_device(&self, id: &str) -> Result<Option<TvDevice>>;

    /// The devices that exist among `ids`
    async fn fetch_tv_devices(&self, ids: &[String]) -> Result<Vec<TvDevice>>;

    async fn fetch_tv_device_by_credential(
        &self,
        credential_hash: &str,
    ) -> Result<Option<TvDevice>>;

    async fn fetch_tv_device_by_session(&self, session_id: &str) -> Result<Option<TvDevice>>;

    async fn fetch_tv_devices_by_user(&self, user_id: &str) -> Result<Vec<TvDevice>>;

    /// Record a use; does nothing when the device is gone
    async fn touch_tv_device(&self, id: &str, now: i64) -> Result<()>;

    /// Delete one of a user's devices; false when it is not theirs
    async fn delete_tv_device(&self, id: &str, user_id: &str) -> Result<bool>;

    async fn delete_tv_devices_by_user(&self, user_id: &str) -> Result<u64>;

    // Certificates

    async fn fetch_tv_certificate(&self, server_id: &str) -> Result<Option<TvCertificate>>;

    /// Insert a certificate row; false when the server has one
    async fn insert_tv_certificate(&self, certificate: &TvCertificate) -> Result<bool>;

    /// Write a new request into the row, only while its `key_fingerprint` is
    /// `expected_fingerprint`. A claim and the counted issue are left alone,
    /// and so is the certificate, unless the request is for another key: then
    /// it is removed. True if written.
    ///
    /// `next_attempt_at` is not brought forward by a request for the same key.
    /// For another key the row's own value holds too, for at most
    /// `TV_ORDER_SPACING_MS` after the one in the request: however often the key
    /// changes, two orders stay that far apart.
    async fn request_tv_certificate(
        &self,
        server_id: &str,
        expected_fingerprint: &str,
        request: &TvCertificateRequest,
    ) -> Result<bool>;

    /// Forget the key that waits for the owner, if there is one. A row that
    /// waited is then as it is after the owner refuses the key: `Issued` with
    /// a certificate, `Queued` without.
    async fn clear_tv_waiting_key(&self, server_id: &str) -> Result<()>;

    /// Every certificate whose row can be read, as in `fetch_all_tv_servers`
    async fn fetch_all_tv_certificates(&self) -> Result<Vec<TvCertificate>>;

    /// Claim a certificate at `now`. True when nobody held it, or the holder
    /// claimed it before `stale_before`.
    async fn claim_tv_certificate(
        &self,
        server_id: &str,
        now: i64,
        stale_before: i64,
    ) -> Result<bool>;

    /// Store the outcome of work on a certificate and let go of the claim, only
    /// while the claim made at `claimed_at` is held. True if stored.
    ///
    /// `key_fingerprint` is the key the work was done for. If the row has
    /// another one by now, or the claim was lost, only `counted_at` is stored.
    /// It never goes down, and `None` keeps it. The key and the requests are
    /// never written, and `WaitingOwner` stays.
    async fn finish_tv_certificate(
        &self,
        claimed_at: i64,
        key_fingerprint: &str,
        certificate: &TvCertificate,
    ) -> Result<bool>;

    /// How many certificates have a `counted_at` of `since` or later
    async fn count_tv_certificates_since(&self, since: i64) -> Result<u64>;

    async fn delete_tv_certificate(&self, server_id: &str) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use futures::future::join_all;
    use revolt_result::ErrorType;

    use crate::{
        now_ms, Database, TvCertState, TvCertificate, TvCertificateRequest, TvCheckInRecord,
        TvComputerChange, TvDevice, TvDeviceKind, TvHomeProblem, TvLibrary, TvLibraryKind,
        TvNotice, TvNoticeKind, TvPairing, TvPairingKind, TvPairingState, TvProbe, TvReplaces,
        TvRequest, TvRequestKind, TvRequestOutcome, TvServer, TvServerState, TvSessionInfo,
        TvShare, TvShareKey, TvShareState, TV_ORDER_SPACING_MS,
    };

    /// Install the real indexes on MongoDB. The reference driver has its
    /// uniqueness rules built in.
    async fn install_indexes(db: &Database) {
        match db {
            Database::Reference(_) => {}
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                crate::models::admin_migrations::create_tv_indexes(&mongo.db())
                    .await
                    .expect("failed to create the indexes")
            }
        }
    }

    fn server(n: i64, owner: &str) -> TvServer {
        TvServer {
            id: format!("server-{n}"),
            owner_id: owner.to_string(),
            name: format!("Server {n}"),
            label: format!("label-{n}"),
            credential_hash: format!("credential-{n}"),
            public_key: format!("key-{n}"),
            key_fingerprint: format!("fingerprint-{n}"),
            state: TvServerState::Active,
            desired_version: 5,
            desired_digest: "digest-5".to_string(),
            acked_version: 2,
            high_port: 20_000 + n as i32,
            port: None,
            version: "1.0.0".to_string(),
            created_at: 1_000 + n,
            last_seen: None,
            desired_ip: None,
            applied_ip: None,
            probe: None,
            dns_claimed_at: None,
            notices: vec![],
            problem: None,
            high_port_changed_at: None,
            replaced_at: None,
            replaced_credentials: vec![],
        }
    }

    /// A server that was in use: every field a takeover resets is set
    fn used_server(n: i64, state: TvServerState) -> TvServer {
        use TvNoticeKind::*;
        TvServer {
            state,
            port: Some(8443),
            last_seen: Some(7),
            desired_ip: Some("203.0.113.7".to_string()),
            applied_ip: Some("203.0.113.8".to_string()),
            probe: Some(TvProbe {
                ip: "203.0.113.7".to_string(),
                port: 8443,
                ok: true,
                checked_at: 1,
                failures: 0,
                next_at: 2,
            }),
            dns_claimed_at: Some(9),
            notices: [PasswordChanged, NewKeyWaiting, NetworkChanged]
                .map(|kind| TvNotice { kind, at: 4 })
                .to_vec(),
            problem: Some(TvHomeProblem::ApplyFailed),
            high_port_changed_at: Some(11),
            ..server(n, "alice")
        }
    }

    /// A new computer with the credential and key of this name
    fn computer(name: &str) -> TvComputerChange {
        TvComputerChange {
            now: 77,
            credential_hash: format!("credential-{name}"),
            public_key: format!("key-{name}"),
            key_fingerprint: format!("fingerprint-{name}"),
        }
    }

    /// The row of a server after this computer took it over
    fn taken_over(row: TvServer, by: &TvComputerChange) -> TvServer {
        let mut replaced_credentials = row.replaced_credentials;
        replaced_credentials.push(row.credential_hash);
        TvServer {
            credential_hash: by.credential_hash.clone(),
            public_key: by.public_key.clone(),
            key_fingerprint: by.key_fingerprint.clone(),
            state: TvServerState::Pending,
            desired_version: row.desired_version + 1,
            desired_digest: String::new(),
            acked_version: 0,
            port: None,
            version: String::new(),
            last_seen: None,
            desired_ip: None,
            probe: None,
            notices: row
                .notices
                .into_iter()
                .filter(|notice| notice.kind != TvNoticeKind::NewKeyWaiting)
                .collect(),
            problem: None,
            high_port_changed_at: None,
            replaced_at: Some(by.now),
            replaced_credentials,
            ..row
        }
    }

    fn check_in(now: i64, applied_version: i64) -> TvCheckInRecord {
        TvCheckInRecord {
            now,
            version: "1.2.3".to_string(),
            observed_ip: Some("203.0.113.7".to_string()),
            port: Some(443),
            applied_version,
            check_now: false,
            problem: None,
        }
    }

    fn invite(server: &str, user: &str, grant: &str) -> TvShare {
        TvShare {
            id: TvShareKey {
                server: server.to_string(),
                user: user.to_string(),
            },
            grant_id: grant.to_string(),
            state: TvShareState::Pending,
            libraries: vec!["films".to_string()],
            created_at: 1_000,
            owes_removal: false,
            removed_in: None,
        }
    }

    /// A request that has ten minutes left
    fn request(id: &str, server: &str, user: &str, device: &str) -> TvRequest {
        let now = now_ms();
        TvRequest {
            id: id.to_string(),
            server_id: server.to_string(),
            kind: TvRequestKind::ApproveCode,
            user_id: user.to_string(),
            grant_id: "grant".to_string(),
            device_id: device.to_string(),
            device_name: "Living room".to_string(),
            code: "123456".to_string(),
            secret_hash: "secret".to_string(),
            outcome: None,
            sessions: None,
            libraries: None,
            created_at: now,
            expires_at: now + 600_000,
        }
    }

    /// Far enough ahead that the TTL index leaves the rows to the test
    const NOW: i64 = 4_000_000_000_000;

    fn pairing(n: i64, kind: TvPairingKind) -> TvPairing {
        TvPairing {
            id: format!("pairing-{n}"),
            kind,
            state: TvPairingState::Waiting,
            code_hash: format!("code-{n}"),
            poll_secret_hash: format!("poll-{n}"),
            device_name: "Living room".to_string(),
            country: Some("NL".to_string()),
            ip_hash: "network".to_string(),
            public_key: None,
            name: None,
            approved_by: None,
            approved_session: None,
            replaces: None,
            created_at: NOW,
            expires_at: NOW + 600_000,
        }
    }

    fn device(n: i64, user: &str, credential: Option<&str>, session: Option<&str>) -> TvDevice {
        TvDevice {
            id: format!("device-{n}"),
            user_id: user.to_string(),
            kind: if credential.is_some() {
                TvDeviceKind::Tv
            } else {
                TvDeviceKind::App
            },
            credential_hash: credential.map(str::to_string),
            session_id: session.map(str::to_string),
            name: format!("Device {n}"),
            created_at: 1_000 + n,
            last_seen: 1_000 + n,
        }
    }

    fn certificate(n: i64) -> TvCertificate {
        TvCertificate {
            id: format!("server-{n}"),
            host: format!("label-{n}.example.test"),
            state: TvCertState::Queued,
            csr: "csr".to_string(),
            key_fingerprint: format!("fingerprint-{n}"),
            pending_csr: None,
            pending_key: None,
            pending_fingerprint: None,
            chain_pem: None,
            serial: None,
            not_after: None,
            renew_at: None,
            issued_at: None,
            counted_at: None,
            attempts: 0,
            next_attempt_at: 0,
            claimed_at: None,
        }
    }

    fn server_ids(rows: &[TvServer]) -> Vec<&str> {
        rows.iter().map(|row| row.id.as_str()).collect()
    }

    fn device_ids(rows: &[TvDevice]) -> Vec<&str> {
        rows.iter().map(|row| row.id.as_str()).collect()
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    // Servers

    #[tokio::test]
    async fn servers_are_stored_and_found() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            let first = server(1, "alice");
            let mut second = server(2, "alice");
            second.port = Some(8443);
            second.last_seen = Some(7);
            second.desired_ip = Some("203.0.113.7".to_string());
            second.applied_ip = Some("203.0.113.8".to_string());
            second.dns_claimed_at = Some(9);
            second.probe = Some(TvProbe {
                ip: "203.0.113.7".to_string(),
                port: 8443,
                ok: true,
                checked_at: 1,
                failures: 0,
                next_at: 2,
            });
            second.notices = vec![TvNotice {
                kind: TvNoticeKind::NetworkChanged,
                at: 4,
            }];
            second.problem = Some(TvHomeProblem::ApplyFailed);
            second.high_port_changed_at = Some(11);
            second.replaced_at = Some(12);
            second.replaced_credentials = strings(&["$earlier"]);
            let third = server(3, "bob");
            // Out of order: lists still come back oldest first
            for row in [&third, &second, &first] {
                assert!(db.insert_tv_server(row).await.unwrap());
            }

            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), first);
            assert_eq!(db.fetch_tv_server("server-2").await.unwrap(), second);
            let missing = db.fetch_tv_server("server-9").await.unwrap_err();
            assert!(matches!(missing.error_type, ErrorType::NotFound));

            let found = db.fetch_tv_server_by_credential("credential-3").await;
            assert_eq!(found.unwrap(), Some(third));
            let found = db.fetch_tv_server_by_credential("credential-9").await;
            assert_eq!(found.unwrap(), None);

            let rows = db.fetch_tv_servers_by_owner("alice").await.unwrap();
            assert_eq!(server_ids(&rows), ["server-1", "server-2"]);
            let ids = db.fetch_tv_server_ids_by_owner("alice").await.unwrap();
            assert_eq!(ids, ["server-1", "server-2"]);
            let ids = strings(&["server-3", "server-1", "server-9", "server-1"]);
            let rows = db.fetch_tv_servers(&ids).await.unwrap();
            assert_eq!(server_ids(&rows), ["server-1", "server-3"]);
            assert!(db.fetch_tv_servers(&[]).await.unwrap().is_empty());
            let rows = db.fetch_all_tv_servers().await.unwrap();
            assert_eq!(server_ids(&rows), ["server-1", "server-2", "server-3"]);
            assert_eq!(db.count_tv_servers().await.unwrap(), 3);
        });
    }

    #[tokio::test]
    async fn an_unlinked_server_counts_until_its_address_is_gone() {
        database_test!(|db| async move {
            use TvServerState::*;
            let address = Some("203.0.113.7".to_string());
            for (n, state, applied_ip, count) in [
                (1, Active, None, 1),
                (2, Pending, None, 2),
                (3, Suspended, address.clone(), 3),
                (4, Deleting, address, 4),
                (5, Deleting, None, 4),
            ] {
                let row = TvServer {
                    state,
                    applied_ip,
                    ..server(n, "alice")
                };
                db.insert_tv_server(&row).await.unwrap();
                assert_eq!(db.count_tv_servers().await.unwrap(), count, "{n}");
            }

            assert!(db.claim_tv_dns("server-4", 5, 0).await.unwrap());
            assert!(db.set_tv_applied_ip("server-4", 5, None).await.unwrap());
            assert_eq!(db.count_tv_servers().await.unwrap(), 3);
        });
    }

    #[tokio::test]
    async fn a_taken_id_label_or_credential_is_refused() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            let first = server(1, "alice");
            assert!(db.insert_tv_server(&first).await.unwrap());

            let mut same_id = server(2, "bob");
            same_id.id = first.id.clone();
            let mut same_label = server(2, "bob");
            same_label.label = first.label.clone();
            let mut same_credential = server(2, "bob");
            same_credential.credential_hash = first.credential_hash.clone();
            for row in [&same_id, &same_label, &same_credential] {
                assert!(!db.insert_tv_server(row).await.unwrap());
            }

            assert_eq!(db.fetch_all_tv_servers().await.unwrap(), [first]);
            assert!(db.insert_tv_server(&server(2, "bob")).await.unwrap());
        });
    }

    #[tokio::test]
    async fn names_and_keys_are_replaced() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();

            // Text that would mean something in an expression stays text
            db.set_tv_server_name("server-1", "$name").await.unwrap();
            db.set_tv_server_name("server-9", "Nobody").await.unwrap();
            assert!(db
                .set_tv_server_key("server-1", "fingerprint-1", "new-key", "new-fingerprint")
                .await
                .unwrap());
            // The key it was decided for is not the stored one anymore
            for (id, expected) in [("server-1", "fingerprint-1"), ("server-9", "fingerprint-9")] {
                let changed = db.set_tv_server_key(id, expected, "a", "b").await;
                assert!(!changed.unwrap(), "{id}");
            }

            let mut expected = server(1, "alice");
            expected.name = "$name".to_string();
            expected.public_key = "new-key".to_string();
            expected.key_fingerprint = "new-fingerprint".to_string();
            assert_eq!(db.fetch_all_tv_servers().await.unwrap(), [expected]);
        });
    }

    #[tokio::test]
    async fn a_state_change_needs_the_expected_state() {
        database_test!(|db| async move {
            use TvServerState::*;
            db.insert_tv_server(&server(1, "alice")).await.unwrap();

            for (id, from) in [
                ("server-1", &[Pending, Suspended][..]),
                ("server-1", &[]),
                ("server-9", &[Active]),
            ] {
                let row = db.set_tv_server_state(id, from, Suspended).await;
                assert_eq!(row.unwrap(), None, "{id} {from:?}");
            }
            let suspended = TvServer {
                state: Suspended,
                ..server(1, "alice")
            };
            let row = db
                .set_tv_server_state("server-1", &[Pending, Active], Suspended)
                .await;
            assert_eq!(row.unwrap(), Some(suspended.clone()));

            // Unlinking has an operation of its own
            let refused = db
                .set_tv_server_state("server-1", &[Suspended], Deleting)
                .await
                .unwrap_err();
            assert!(matches!(refused.error_type, ErrorType::InvalidOperation));
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), suspended);

            let moves =
                join_all((0..8).map(|_| db.set_tv_server_state("server-1", &[Suspended], Active)))
                    .await;
            let won = moves.iter().filter(|row| row.as_ref().unwrap().is_some());
            assert_eq!(won.count(), 1);
            let row = db.fetch_tv_server("server-1").await.unwrap();
            assert_eq!(row, server(1, "alice"));
        });
    }

    /// A server that has acknowledged everything still has to be told
    #[tokio::test]
    async fn unlinking_needs_a_new_acknowledgement() {
        database_test!(|db| async move {
            use TvServerState::*;
            assert!(!db.unlink_tv_server("server-1").await.unwrap());
            for (n, state) in [(1, Pending), (2, Active), (3, Suspended)] {
                let row = TvServer {
                    state,
                    acked_version: 5,
                    desired_ip: Some("203.0.113.7".to_string()),
                    applied_ip: Some("203.0.113.7".to_string()),
                    probe: Some(TvProbe {
                        ip: "203.0.113.7".to_string(),
                        port: 443,
                        ok: true,
                        checked_at: 1,
                        failures: 0,
                        next_at: 2,
                    }),
                    ..server(n, "alice")
                };
                db.insert_tv_server(&row).await.unwrap();

                let unlinks = join_all((0..8).map(|_| db.unlink_tv_server(&row.id))).await;
                let won = unlinks.iter().filter(|won| *won.as_ref().unwrap());
                assert_eq!(won.count(), 1, "{state:?}");

                let expected = TvServer {
                    state: Deleting,
                    desired_version: 6,
                    desired_digest: String::new(),
                    desired_ip: None,
                    probe: None,
                    ..row
                };
                assert!(expected.acked_version < expected.desired_version);
                let stored = db.fetch_tv_server(&expected.id).await.unwrap();
                assert_eq!(stored, expected);
            }
        });
    }

    #[tokio::test]
    async fn a_check_in_is_recorded() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();

            let row = db
                .record_tv_checkin("server-1", "credential-1", &check_in(50, 4))
                .await;
            let mut expected = server(1, "alice");
            expected.last_seen = Some(50);
            expected.version = "1.2.3".to_string();
            expected.desired_ip = Some("203.0.113.7".to_string());
            expected.port = Some(443);
            expected.acked_version = 4;
            assert_eq!(row.unwrap(), Some(expected.clone()));
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);

            let record = TvCheckInRecord {
                problem: Some(TvHomeProblem::MediaServerDown),
                ..check_in(55, 4)
            };
            let row = db
                .record_tv_checkin("server-1", "credential-1", &record)
                .await
                .unwrap();
            let problem = row.and_then(|row| row.problem);
            assert_eq!(problem, Some(TvHomeProblem::MediaServerDown));

            // No address leaves the stored one; no port and no problem clear
            // theirs
            let record = TvCheckInRecord {
                version: "$label".to_string(),
                observed_ip: None,
                port: None,
                ..check_in(60, 4)
            };
            let row = db
                .record_tv_checkin("server-1", "credential-1", &record)
                .await;
            expected.last_seen = Some(60);
            expected.version = "$label".to_string();
            expected.port = None;
            assert_eq!(row.unwrap(), Some(expected.clone()));
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);

            // No such server, and the credential of another computer
            for (id, credential) in [
                ("server-9", "credential-9"),
                ("server-9", "credential-1"),
                ("server-1", "credential-9"),
            ] {
                let row = db.record_tv_checkin(id, credential, &check_in(70, 5)).await;
                assert_eq!(row.unwrap(), None, "{id} {credential}");
            }
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);
        });
    }

    /// A check says something about the computer it was made with only
    #[tokio::test]
    async fn a_check_counts_for_the_computer_that_was_checked() {
        database_test!(|db| async move {
            let row = server(1, "alice");
            db.insert_tv_server(&row).await.unwrap();
            assert!(db.claim_tv_dns("server-1", 5, 0).await.unwrap());
            let probe = used_server(1, TvServerState::Active).probe.unwrap();

            // A copied disk has the same key and another credential
            let mut other_key = row.clone();
            other_key.key_fingerprint = "fingerprint-9".to_string();
            let mut other_credential = row.clone();
            other_credential.credential_hash = "credential-9".to_string();
            for checked in [&other_key, &other_credential, &server(9, "alice")] {
                assert!(!db.set_tv_probe(checked, 5, &probe).await.unwrap());
            }
            let stored = db.fetch_tv_server("server-1").await.unwrap();
            assert_eq!(stored.probe, None);

            assert!(db.set_tv_probe(&row, 5, &probe).await.unwrap());
            let stored = db.fetch_tv_server("server-1").await.unwrap();
            assert!(stored.probe == Some(probe));
        });
    }

    #[tokio::test]
    async fn a_new_computer_takes_a_server_over() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            for (n, state) in [(1, TvServerState::Pending), (2, TvServerState::Active)] {
                let mut row = used_server(n, state);
                row.replaced_credentials = vec![format!("earlier-{n}")];
                db.insert_tv_server(&row).await.unwrap();
                let share = invite(&row.id, "bob", "grant");
                db.invite_tv_share(&share).await.unwrap();

                // Text that would mean something in an expression stays text
                let new = TvComputerChange {
                    public_key: "$owner_id".to_string(),
                    ..computer(&format!("new-{n}"))
                };
                assert!(db
                    .replace_tv_computer(&row.id, "alice", &row.credential_hash, &new)
                    .await
                    .unwrap());

                let expected = taken_over(row.clone(), &new);
                let stored = db.fetch_tv_server(&row.id).await.unwrap();
                assert_eq!(stored, expected);
                // `Debug` does not show these
                assert!(stored.credential_hash == format!("credential-new-{n}"));
                assert!(
                    stored.replaced_credentials
                        == [format!("earlier-{n}"), format!("credential-{n}")]
                );
                let shares = db.fetch_tv_shares_by_server(&row.id).await.unwrap();
                assert_eq!(shares, [share]);

                // The credentials changed places
                let found = db.fetch_tv_server_by_credential(&row.credential_hash).await;
                assert_eq!(found.unwrap(), None);
                let found = db.fetch_tv_server_by_credential(&new.credential_hash).await;
                assert_eq!(found.unwrap(), Some(expected));
            }
        });
    }

    #[tokio::test]
    async fn a_takeover_needs_what_was_approved() {
        database_test!(|db| async move {
            use TvServerState::*;
            let own = used_server(1, Active);
            db.insert_tv_server(&own).await.unwrap();
            for (id, owner, approved) in [
                ("server-9", "alice", "credential-1"),
                ("server-1", "mallory", "credential-1"),
                ("server-1", "alice", "credential-9"),
            ] {
                let taken = db
                    .replace_tv_computer(id, owner, approved, &computer("new"))
                    .await;
                assert!(!taken.unwrap(), "{id} {owner} {approved}");
            }
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), own);

            for (n, state) in [(2, Suspended), (3, Deleting)] {
                let row = used_server(n, state);
                db.insert_tv_server(&row).await.unwrap();
                let taken = db
                    .replace_tv_computer(&row.id, "alice", &row.credential_hash, &computer("new"))
                    .await;
                assert!(!taken.unwrap(), "{state:?}");
                assert_eq!(db.fetch_tv_server(&row.id).await.unwrap(), row);
            }
        });
    }

    #[tokio::test]
    async fn one_approval_replaces_one_computer() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            let new: Vec<_> = (0..8).map(|n| computer(&format!("new-{n}"))).collect();
            let takeovers = join_all(
                new.iter()
                    .map(|new| db.replace_tv_computer("server-1", "alice", "credential-1", new)),
            )
            .await;
            let won: Vec<_> = takeovers
                .into_iter()
                .zip(&new)
                .filter_map(|(taken, new)| taken.unwrap().then_some(new))
                .collect();
            assert_eq!(won.len(), 1);

            // The computer that was replaced has nothing left to come back with
            let old = computer("1");
            for approved in ["credential-1", &won[0].credential_hash] {
                let back = db
                    .replace_tv_computer("server-1", "alice", approved, &old)
                    .await;
                assert!(!back.unwrap(), "{approved}");
            }
            let expected = taken_over(server(1, "alice"), won[0]);
            let stored = db.fetch_tv_server("server-1").await.unwrap();
            assert_eq!(stored, expected);
            assert!(stored == expected);
        });
    }

    /// One that a server has, and one that a server only remembers
    #[tokio::test]
    async fn a_taken_credential_is_not_used_again() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            let mut own = server(1, "alice");
            own.replaced_credentials = strings(&["credential-own-old"]);
            let mut other = server(2, "bob");
            other.replaced_credentials = strings(&["credential-other-old", "credential-x"]);
            let mut leaving = server(3, "bob");
            leaving.state = TvServerState::Deleting;
            leaving.replaced_credentials = strings(&["credential-leaving-old"]);
            for row in [&own, &other, &leaving] {
                db.insert_tv_server(row).await.unwrap();
            }

            for name in ["1", "own-old", "2", "other-old", "3", "leaving-old"] {
                let new = computer(name);
                assert!(db
                    .is_tv_credential_taken(&new.credential_hash)
                    .await
                    .unwrap());
                let taken = db
                    .replace_tv_computer("server-1", "alice", "credential-1", &new)
                    .await;
                assert!(!taken.unwrap(), "{name}");
                let link = TvServer {
                    credential_hash: new.credential_hash,
                    ..server(4, "alice")
                };
                assert!(!db.insert_tv_server(&link).await.unwrap(), "{name}");
            }
            let rows = db.fetch_all_tv_servers().await.unwrap();
            assert!(rows == [own, other, leaving]);
            assert!(!db.is_tv_credential_taken("credential-new").await.unwrap());

            // Several servers at once: one gets it, and for the others that
            // is an answer, not an error
            for n in 10..18 {
                db.insert_tv_server(&server(n, "alice")).await.unwrap();
            }
            let new = computer("new");
            let ids: Vec<_> = (10..18)
                .map(|n| (format!("server-{n}"), format!("credential-{n}")))
                .collect();
            let takeovers = join_all(
                ids.iter()
                    .map(|(id, approved)| db.replace_tv_computer(id, "alice", approved, &new)),
            )
            .await;
            let won = takeovers.iter().filter(|taken| *taken.as_ref().unwrap());
            assert_eq!(won.count(), 1);
        });
    }

    #[tokio::test]
    async fn the_last_twenty_credentials_are_remembered() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            let mut old = vec!["credential-1".to_string()];
            for n in 0..20 {
                let new = computer(&format!("new-{n}"));
                assert!(db
                    .replace_tv_computer("server-1", "alice", old.last().unwrap(), &new)
                    .await
                    .unwrap());
                old.push(new.credential_hash);
            }
            // The last one is in use
            let row = db.fetch_tv_server("server-1").await.unwrap();
            assert!(row.replaced_credentials == old[..20]);
            assert!(db.is_tv_credential_replaced("credential-1").await.unwrap());

            let last = computer("last");
            assert!(db
                .replace_tv_computer("server-1", "alice", &old[20], &last)
                .await
                .unwrap());
            let row = db.fetch_tv_server("server-1").await.unwrap();
            assert!(row.replaced_credentials == old[1..]);
            assert!(!db.is_tv_credential_replaced("credential-1").await.unwrap());
            for hash in &old[1..] {
                assert!(db.is_tv_credential_replaced(hash).await.unwrap());
            }
        });
    }

    #[tokio::test]
    async fn a_replaced_credential_is_known_while_its_server_is_linked() {
        database_test!(|db| async move {
            use TvServerState::*;
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            for hash in ["credential-1", "credential-9", ""] {
                assert!(!db.is_tv_credential_replaced(hash).await.unwrap(), "{hash}");
            }
            assert!(db
                .replace_tv_computer("server-1", "alice", "credential-1", &computer("new"))
                .await
                .unwrap());
            for (hash, replaced) in [("credential-1", true), ("credential-new", false)] {
                let known = db.is_tv_credential_replaced(hash).await.unwrap();
                assert_eq!(known, replaced, "{hash}");
            }

            // Pending until here
            for (from, to) in [(Pending, Active), (Active, Suspended)] {
                let row = db.set_tv_server_state("server-1", &[from], to).await;
                assert!(row.unwrap().is_some());
                assert!(
                    db.is_tv_credential_replaced("credential-1").await.unwrap(),
                    "{to:?}"
                );
            }
            assert!(db.unlink_tv_server("server-1").await.unwrap());
            assert!(!db.is_tv_credential_replaced("credential-1").await.unwrap());
            // It stays out of use until the row is gone
            assert!(db.is_tv_credential_taken("credential-1").await.unwrap());
            db.delete_tv_server("server-1").await.unwrap();
            assert!(!db.is_tv_credential_taken("credential-1").await.unwrap());
        });
    }

    #[tokio::test]
    async fn a_computer_unlinks_only_what_it_still_serves() {
        database_test!(|db| async move {
            for n in [1, 2] {
                let row = used_server(n, TvServerState::Active);
                db.insert_tv_server(&row).await.unwrap();
            }
            for (id, credential) in [
                ("server-1", "credential-2"),
                ("server-9", "credential-1"),
                ("server-1", "credential-9"),
            ] {
                let unlinked = db.unlink_tv_server_by_credential(id, credential).await;
                assert!(!unlinked.unwrap(), "{id} {credential}");
            }
            let rows = db.fetch_all_tv_servers().await.unwrap();
            assert_eq!(rows, [1, 2].map(|n| used_server(n, TvServerState::Active)));

            // The same as the other way to unlink
            for unlinked in [true, false] {
                let done = db
                    .unlink_tv_server_by_credential("server-1", "credential-1")
                    .await;
                assert_eq!(done.unwrap(), unlinked);
            }
            assert!(db.unlink_tv_server("server-2").await.unwrap());
            for n in [1, 2] {
                let row = db.fetch_tv_server(&format!("server-{n}")).await.unwrap();
                let expected = TvServer {
                    state: TvServerState::Deleting,
                    desired_version: 6,
                    desired_digest: String::new(),
                    desired_ip: None,
                    probe: None,
                    ..used_server(n, TvServerState::Active)
                };
                assert_eq!(row, expected);
            }
        });
    }

    #[tokio::test]
    async fn an_address_is_recorded_until_the_unlink() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            let from = |now, applied_version, ip: Option<&str>| TvCheckInRecord {
                observed_ip: ip.map(str::to_string),
                ..check_in(now, applied_version)
            };
            let changed = |at| TvNotice {
                kind: TvNoticeKind::NetworkChanged,
                at,
            };

            // The first address is no change, nor is the same one or none
            for (now, ip, stored, notices) in [
                (50, Some("203.0.113.7"), "203.0.113.7", vec![]),
                (51, Some("203.0.113.7"), "203.0.113.7", vec![]),
                (52, None, "203.0.113.7", vec![]),
                (53, Some("203.0.113.8"), "203.0.113.8", vec![changed(53)]),
                (54, Some("203.0.113.8"), "203.0.113.8", vec![changed(53)]),
                (55, Some("203.0.113.9"), "203.0.113.9", vec![changed(55)]),
            ] {
                let row = db
                    .record_tv_checkin("server-1", "credential-1", &from(now, 4, ip))
                    .await;
                let row = row.unwrap().unwrap();
                assert_eq!(row.desired_ip.as_deref(), Some(stored));
                assert_eq!(row.notices, notices);
            }

            // Unlinked while a check-in is on its way. The rest of it counts.
            let read = db.fetch_tv_server("server-1").await.unwrap();
            assert!(db.unlink_tv_server("server-1").await.unwrap());
            let mut expected = db.fetch_tv_server("server-1").await.unwrap();
            assert!(expected.desired_version > read.desired_version);
            for now in [60, 61] {
                let record = from(now, expected.desired_version, Some("203.0.113.10"));
                let row = db
                    .record_tv_checkin("server-1", "credential-1", &record)
                    .await;
                expected.last_seen = Some(now);
                expected.acked_version = expected.desired_version;
                assert_eq!(row.unwrap(), Some(expected.clone()));
                assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);
            }
            assert_eq!(expected.desired_ip, None);
            assert_eq!(expected.notices, [changed(55)]);
        });
    }

    #[tokio::test]
    async fn the_acknowledged_version_only_rises_up_to_the_desired_one() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            // Desired 5, acknowledged 2
            for (applied, acked) in [(1, 2), (3, 3), (-4, 3), (5, 5), (4, 5)] {
                let row = db
                    .record_tv_checkin("server-1", "credential-1", &check_in(50, applied))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(row.acked_version, acked, "applied {applied}");
                assert_eq!(row.desired_version, 5, "applied {applied}");
            }

            // Of check-ins that arrive together the highest one counts
            db.insert_tv_server(&TvServer {
                desired_version: 100,
                ..server(2, "alice")
            })
            .await
            .unwrap();
            let records: Vec<_> = (1..=20).rev().map(|n| check_in(50, n)).collect();
            join_all(
                records
                    .iter()
                    .map(|record| db.record_tv_checkin("server-2", "credential-2", record)),
            )
            .await;
            let row = db.fetch_tv_server("server-2").await.unwrap();
            assert_eq!(row.acked_version, 20);
        });
    }

    /// As when the database was restored from a backup and the server is ahead
    /// of it
    #[tokio::test]
    async fn a_version_above_the_desired_one_acknowledges_nothing() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            let report = |applied| {
                let db = db.clone();
                async move {
                    let row = db
                        .record_tv_checkin("server-1", "credential-1", &check_in(50, applied))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), row);
                    assert_eq!(row.desired_digest, "digest-5");
                    (row.acked_version, row.desired_version)
                }
            };

            // Desired 5, acknowledged 2
            assert_eq!(report(6).await, (2, 7));
            assert_eq!(report(9).await, (2, 10));
            // No longer above the desired one
            assert_eq!(report(9).await, (9, 10));
            assert_eq!(report(10).await, (10, 10));
            assert_eq!(report(i64::MAX).await, (10, i64::MAX));

            // The same report several times at once moves the version once
            db.insert_tv_server(&server(2, "alice")).await.unwrap();
            let record = check_in(50, 9);
            join_all((0..8).map(|_| db.record_tv_checkin("server-2", "credential-2", &record)))
                .await;
            let row = db.fetch_tv_server("server-2").await.unwrap();
            assert_eq!(row.desired_version, 10);
        });
    }

    #[tokio::test]
    async fn a_server_can_ask_for_an_earlier_check() {
        database_test!(|db| async move {
            let ask = |check_now| TvCheckInRecord {
                check_now,
                ..check_in(50, 2)
            };
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            // Not checked yet: there is nothing to bring forward
            let row = db
                .record_tv_checkin("server-1", "credential-1", &ask(true))
                .await
                .unwrap();
            assert_eq!(row.unwrap().probe, None);

            let mut probe = TvProbe {
                ip: "203.0.113.7".to_string(),
                port: 443,
                ok: false,
                checked_at: 1_000,
                failures: 6,
                next_at: 3_601_000,
            };
            assert!(db.claim_tv_dns("server-1", 5, 0).await.unwrap());
            assert!(db
                .set_tv_probe(&server(1, "alice"), 5, &probe)
                .await
                .unwrap());
            for (check_now, next_at) in [(false, 3_601_000), (true, 31_000), (true, 31_000)] {
                probe.next_at = next_at;
                let row = db
                    .record_tv_checkin("server-1", "credential-1", &ask(check_now))
                    .await
                    .unwrap();
                assert!(row.unwrap().probe == Some(probe.clone()), "{next_at}");
                let row = db.fetch_tv_server("server-1").await.unwrap();
                assert!(row.probe == Some(probe.clone()), "{next_at}");
            }

            // Due sooner already: it stays
            probe.next_at = 20_000;
            assert!(db
                .set_tv_probe(&server(1, "alice"), 5, &probe)
                .await
                .unwrap());
            let row = db
                .record_tv_checkin("server-1", "credential-1", &ask(true))
                .await
                .unwrap();
            assert!(row.unwrap().probe == Some(probe));
        });
    }

    #[tokio::test]
    async fn the_high_port_changes_once_in_a_while() {
        database_test!(|db| async move {
            // High port 20001
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            let change = |from, to, now, before| {
                let db = db.clone();
                async move {
                    db.change_tv_high_port("server-1", from, to, now, before)
                        .await
                        .unwrap()
                }
            };
            assert!(!change(20_002, 30_000, 100, 0).await, "not the stored one");
            let wrong = db
                .change_tv_high_port("server-9", 20_009, 30_000, 100, 0)
                .await;
            assert!(!wrong.unwrap());
            assert_eq!(
                db.fetch_tv_server("server-1").await.unwrap(),
                server(1, "alice")
            );

            let changes = join_all((0..8).map(|n| change(20_001, 30_000 + n, 100, 0))).await;
            assert_eq!(changes.iter().filter(|changed| **changed).count(), 1);
            let row = db.fetch_tv_server("server-1").await.unwrap();
            assert_eq!(row.high_port_changed_at, Some(100));

            assert!(!change(row.high_port, 40_000, 200, 100).await, "too soon");
            assert!(change(row.high_port, 40_000, 200, 101).await);
            let mut expected = server(1, "alice");
            expected.high_port = 40_000;
            expected.high_port_changed_at = Some(200);
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);
        });
    }

    #[tokio::test]
    async fn the_desired_version_advances_once_per_version() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();

            for stale in [4, 6] {
                let row = db.advance_tv_desired("server-1", stale, "wrong").await;
                assert_eq!(row.unwrap(), None);
            }
            assert_eq!(
                db.advance_tv_desired("server-9", 5, "none").await.unwrap(),
                None
            );
            assert_eq!(
                db.fetch_tv_server("server-1").await.unwrap(),
                server(1, "alice")
            );

            let digests: Vec<_> = (0..8).map(|n| format!("digest-of-{n}")).collect();
            let rows = join_all(
                digests
                    .iter()
                    .map(|digest| db.advance_tv_desired("server-1", 5, digest)),
            )
            .await;
            let won: Vec<_> = rows.into_iter().filter_map(|row| row.unwrap()).collect();
            assert_eq!(won.len(), 1);
            assert_eq!(won[0].desired_version, 6);
            assert!(digests.contains(&won[0].desired_digest));
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), won[0]);
        });
    }

    #[tokio::test]
    async fn the_address_work_is_claimed_by_one_worker() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();

            let claims = join_all((0..8).map(|n| db.claim_tv_dns("server-1", 100 + n, 50))).await;
            let won = claims.iter().filter(|claim| *claim.as_ref().unwrap());
            assert_eq!(won.count(), 1);
            let row = db.fetch_tv_server("server-1").await.unwrap();
            let held = row.dns_claimed_at.unwrap();

            // Stale only once it is older than the limit
            assert!(!db.claim_tv_dns("server-1", 300, held).await.unwrap());
            assert!(db.claim_tv_dns("server-1", 300, held + 1).await.unwrap());
            assert!(!db.claim_tv_dns("server-9", 300, held + 1).await.unwrap());

            // The first worker lost its claim: nothing it does counts now
            let probe = TvProbe {
                ip: "203.0.113.7".to_string(),
                port: 443,
                ok: false,
                checked_at: 300,
                failures: 2,
                next_at: 400,
            };
            db.release_tv_dns("server-1", held).await.unwrap();
            assert!(!db
                .set_tv_probe(&server(1, "alice"), held, &probe)
                .await
                .unwrap());
            let ip = Some("203.0.113.7");
            assert!(!db.set_tv_applied_ip("server-1", held, ip).await.unwrap());
            let mut expected = server(1, "alice");
            expected.dns_claimed_at = Some(300);
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);

            assert!(db
                .set_tv_probe(&server(1, "alice"), 300, &probe)
                .await
                .unwrap());
            assert!(db.set_tv_applied_ip("server-1", 300, ip).await.unwrap());
            expected.probe = Some(probe);
            expected.applied_ip = Some("203.0.113.7".to_string());
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);

            assert!(db.set_tv_applied_ip("server-1", 300, None).await.unwrap());
            db.release_tv_dns("server-1", 300).await.unwrap();
            expected.applied_ip = None;
            expected.dns_claimed_at = None;
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);
            // Free again, however old the limit
            assert!(db.claim_tv_dns("server-1", 500, 0).await.unwrap());
        });
    }

    #[tokio::test]
    async fn an_unlinked_server_gets_no_check_result() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            assert!(db.claim_tv_dns("server-1", 100, 0).await.unwrap());
            let ip = Some("203.0.113.7");
            assert!(db.set_tv_applied_ip("server-1", 100, ip).await.unwrap());
            let probe = TvProbe {
                ip: "203.0.113.7".to_string(),
                port: 443,
                ok: true,
                checked_at: 100,
                failures: 0,
                next_at: 200,
            };
            assert!(db
                .set_tv_probe(&server(1, "alice"), 100, &probe)
                .await
                .unwrap());

            // The claim is still held, and its address still has to go
            assert!(db.unlink_tv_server("server-1").await.unwrap());
            assert!(!db
                .set_tv_probe(&server(1, "alice"), 100, &probe)
                .await
                .unwrap());
            let row = db.fetch_tv_server("server-1").await.unwrap();
            assert_eq!((row.probe, row.dns_claimed_at), (None, Some(100)));
            assert!(db.set_tv_applied_ip("server-1", 100, None).await.unwrap());
        });
    }

    #[tokio::test]
    async fn one_notice_is_kept_per_kind() {
        database_test!(|db| async move {
            use TvNoticeKind::*;
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            let notice = |kind, at| TvNotice { kind, at };

            for (kind, at) in [
                (PasswordChanged, 10),
                (NetworkChanged, 20),
                (PasswordChanged, 30),
                // Older than the stored one
                (NetworkChanged, 15),
            ] {
                db.put_tv_notice("server-1", &notice(kind, at))
                    .await
                    .unwrap();
            }
            db.put_tv_notice("server-9", &notice(PasswordChanged, 1))
                .await
                .unwrap();
            assert_eq!(
                db.fetch_tv_server("server-1").await.unwrap().notices,
                [notice(NetworkChanged, 20), notice(PasswordChanged, 30)]
            );

            let burst: Vec<_> = (40..60).map(|at| notice(NewKeyWaiting, at)).collect();
            join_all(burst.iter().map(|row| db.put_tv_notice("server-1", row))).await;
            assert_eq!(
                db.fetch_tv_server("server-1").await.unwrap().notices,
                [
                    notice(NetworkChanged, 20),
                    notice(PasswordChanged, 30),
                    notice(NewKeyWaiting, 59)
                ]
            );

            db.clear_tv_notices("server-1").await.unwrap();
            db.clear_tv_notices("server-9").await.unwrap();
            assert_eq!(
                db.fetch_tv_server("server-1").await.unwrap(),
                server(1, "alice")
            );

            // That another computer took over is a notice too. The list of
            // earlier credentials is not.
            assert!(db
                .replace_tv_computer("server-1", "alice", "credential-1", &computer("new"))
                .await
                .unwrap());
            db.clear_tv_notices("server-1").await.unwrap();
            let mut expected = taken_over(server(1, "alice"), &computer("new"));
            expected.replaced_at = None;
            assert!(db.fetch_tv_server("server-1").await.unwrap() == expected);
        });
    }

    #[tokio::test]
    async fn deleting_a_server_takes_its_shares_and_requests() {
        database_test!(|db| async move {
            for n in [1, 2] {
                let id = format!("server-{n}");
                db.insert_tv_server(&server(n, "alice")).await.unwrap();
                assert!(db.insert_tv_certificate(&certificate(n)).await.unwrap());
                db.invite_tv_share(&invite(&id, "bob", "g")).await.unwrap();
                db.invite_tv_share(&invite(&id, "carol", "g"))
                    .await
                    .unwrap();
                db.insert_tv_request(&request(&format!("request-{n}"), &id, "bob", "d"))
                    .await
                    .unwrap();
            }

            // Twice: the second time finds nothing
            db.delete_tv_server("server-1").await.unwrap();
            db.delete_tv_server("server-1").await.unwrap();

            let rows = db.fetch_all_tv_servers().await.unwrap();
            assert_eq!(server_ids(&rows), ["server-2"]);
            let shares = db.fetch_tv_shares_by_server("server-1").await.unwrap();
            assert!(shares.is_empty());
            let shares = db.fetch_tv_shares_by_server("server-2").await.unwrap();
            assert_eq!(shares.len(), 2);
            assert_eq!(db.fetch_tv_request("request-1").await.unwrap(), None);
            assert!(db.fetch_tv_request("request-2").await.unwrap().is_some());
            assert_eq!(db.fetch_all_tv_certificates().await.unwrap().len(), 2);
        });
    }

    // Shares

    #[tokio::test]
    async fn shares_are_invited_accepted_and_listed() {
        database_test!(|db| async move {
            let first = invite("server-1", "bob", "g1");
            assert!(db.invite_tv_share(&first).await.unwrap());
            for (server, user) in [("server-1", "carol"), ("server-2", "bob")] {
                let share = invite(server, user, "g");
                assert!(db.invite_tv_share(&share).await.unwrap());
            }
            let stored = db.fetch_tv_share("server-1", "bob").await.unwrap();
            assert_eq!(stored, Some(first.clone()));
            assert_eq!(db.fetch_tv_share("bob", "server-1").await.unwrap(), None);

            // Pending and accepted both refuse a second invite
            let again = invite("server-1", "bob", "g2");
            assert!(!db.invite_tv_share(&again).await.unwrap());
            let mut expected = first;
            expected.state = TvShareState::Accepted;
            let accepted = db.accept_tv_share("server-1", "bob").await.unwrap();
            assert_eq!(accepted, Some(expected.clone()));
            assert!(!db.invite_tv_share(&again).await.unwrap());
            assert_eq!(db.accept_tv_share("server-1", "bob").await.unwrap(), None);
            assert_eq!(db.accept_tv_share("server-1", "dave").await.unwrap(), None);
            let stored = db.fetch_tv_share("server-1", "bob").await.unwrap();
            assert_eq!(stored, Some(expected));

            let users: Vec<_> = db
                .fetch_tv_shares_by_server("server-1")
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.id.user)
                .collect();
            assert_eq!(users, ["bob", "carol"]);
            let servers: Vec<_> = db
                .fetch_tv_shares_by_user("bob")
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.id.server)
                .collect();
            assert_eq!(servers, ["server-1", "server-2"]);
            let keys = db.fetch_tv_share_keys_by_user("bob").await.unwrap();
            assert_eq!(
                keys,
                ["server-1", "server-2"].map(|server| invite(server, "bob", "").id)
            );
        });
    }

    #[tokio::test]
    async fn libraries_change_while_a_share_lives() {
        database_test!(|db| async move {
            db.invite_tv_share(&invite("server-1", "bob", "g1"))
                .await
                .unwrap();
            let set = |libraries: Vec<String>| {
                let db = db.clone();
                async move {
                    db.set_tv_share_libraries("server-1", "bob", &libraries)
                        .await
                        .unwrap()
                }
            };
            let stored = || async {
                let share = db.fetch_tv_share("server-1", "bob").await.unwrap();
                share.unwrap().libraries
            };

            assert!(set(strings(&["$shows", "music"])).await);
            assert_eq!(stored().await, ["$shows", "music"]);
            db.accept_tv_share("server-1", "bob").await.unwrap();
            assert!(set(vec![]).await);
            assert!(stored().await.is_empty());
            db.end_tv_share("server-1", "bob").await.unwrap();
            assert!(!set(strings(&["films"])).await);
            assert!(stored().await.is_empty());
            let libraries = strings(&["films"]);
            assert!(!db
                .set_tv_share_libraries("server-1", "dave", &libraries)
                .await
                .unwrap());
        });
    }

    #[tokio::test]
    async fn an_ended_share_leaves_a_row_only_if_it_was_accepted() {
        database_test!(|db| async move {
            assert!(!db.end_tv_share("server-1", "bob").await.unwrap());

            // Never accepted: nothing to clean up at the server
            let share = invite("server-1", "bob", "g1");
            db.invite_tv_share(&share).await.unwrap();
            assert!(db.end_tv_share("server-1", "bob").await.unwrap());
            assert_eq!(db.fetch_tv_share("server-1", "bob").await.unwrap(), None);

            db.invite_tv_share(&share).await.unwrap();
            db.accept_tv_share("server-1", "bob").await.unwrap();
            assert!(db.end_tv_share("server-1", "bob").await.unwrap());
            let mut expected = share;
            expected.state = TvShareState::Removed;
            expected.owes_removal = true;
            let stored = db.fetch_tv_share("server-1", "bob").await.unwrap();
            assert_eq!(stored, Some(expected));
            // Already ended
            assert!(!db.end_tv_share("server-1", "bob").await.unwrap());
            assert_eq!(db.accept_tv_share("server-1", "bob").await.unwrap(), None);
        });
    }

    #[tokio::test]
    async fn an_invite_over_a_removed_share_still_owes_the_removal() {
        database_test!(|db| async move {
            db.invite_tv_share(&invite("server-1", "bob", "g1"))
                .await
                .unwrap();
            db.accept_tv_share("server-1", "bob").await.unwrap();
            db.end_tv_share("server-1", "bob").await.unwrap();
            db.stamp_tv_removed("server-1", &[("bob".into(), "g1".into())], 8)
                .await
                .unwrap();

            let mut again = invite("server-1", "bob", "g2");
            again.created_at = 2_000;
            again.libraries = strings(&["$shows"]);
            assert!(db.invite_tv_share(&again).await.unwrap());
            again.owes_removal = true;
            let stored = db.fetch_tv_share("server-1", "bob").await.unwrap();
            assert_eq!(stored, Some(again.clone()));

            // Declining it keeps the row, because of the first grant
            assert!(db.end_tv_share("server-1", "bob").await.unwrap());
            again.state = TvShareState::Removed;
            let stored = db.fetch_tv_share("server-1", "bob").await.unwrap();
            assert_eq!(stored, Some(again));
        });
    }

    #[tokio::test]
    async fn removed_shares_go_once_the_server_confirms() {
        database_test!(|db| async move {
            for (server, user) in [
                ("server-1", "bob"),
                ("server-1", "carol"),
                ("server-1", "dave"),
                ("server-1", "erin"),
                ("server-2", "bob"),
            ] {
                let share = invite(server, user, &format!("grant-{user}"));
                db.invite_tv_share(&share).await.unwrap();
                db.accept_tv_share(server, user).await.unwrap();
                // Erin keeps access
                if user != "erin" {
                    db.end_tv_share(server, user).await.unwrap();
                }
            }
            let removed_in = |server: &'static str, user: &'static str| {
                let db = db.clone();
                async move {
                    let share = db.fetch_tv_share(server, user).await.unwrap();
                    share.map(|share| share.removed_in)
                }
            };
            let grant = |user: &str, grant: &str| (user.to_string(), grant.to_string());

            // Not stamped yet: no version confirms it
            assert_eq!(db.confirm_tv_removed("server-1", 99).await.unwrap(), 0);

            db.stamp_tv_removed("server-1", &[], 6).await.unwrap();
            db.stamp_tv_removed(
                "server-1",
                &[
                    grant("bob", "grant-bob"),
                    grant("carol", "another-grant"),
                    grant("erin", "grant-erin"),
                    grant("nobody", "grant"),
                ],
                6,
            )
            .await
            .unwrap();
            assert_eq!(removed_in("server-1", "bob").await, Some(Some(6)));
            assert_eq!(removed_in("server-1", "carol").await, Some(None));
            assert_eq!(removed_in("server-1", "dave").await, Some(None));
            assert_eq!(removed_in("server-1", "erin").await, Some(None));
            assert_eq!(removed_in("server-2", "bob").await, Some(None));

            // The first stamp stays
            let both = [grant("bob", "grant-bob"), grant("dave", "grant-dave")];
            db.stamp_tv_removed("server-1", &both, 7).await.unwrap();
            assert_eq!(removed_in("server-1", "bob").await, Some(Some(6)));
            assert_eq!(removed_in("server-1", "dave").await, Some(Some(7)));

            assert_eq!(db.confirm_tv_removed("server-1", 5).await.unwrap(), 0);
            assert_eq!(db.confirm_tv_removed("server-2", 6).await.unwrap(), 0);
            assert_eq!(db.confirm_tv_removed("server-1", 6).await.unwrap(), 1);
            assert_eq!(removed_in("server-1", "bob").await, None);
            assert_eq!(db.confirm_tv_removed("server-1", 99).await.unwrap(), 1);
            assert_eq!(removed_in("server-1", "carol").await, Some(None));
            assert_eq!(removed_in("server-1", "dave").await, None);
            assert_eq!(removed_in("server-1", "erin").await, Some(None));
            assert_eq!(removed_in("server-2", "bob").await, Some(None));
        });
    }

    #[tokio::test]
    async fn a_late_stamp_leaves_a_new_invite_alone() {
        database_test!(|db| async move {
            let old = [("bob".to_string(), "g1".to_string())];
            db.invite_tv_share(&invite("server-1", "bob", "g1"))
                .await
                .unwrap();
            db.accept_tv_share("server-1", "bob").await.unwrap();
            db.end_tv_share("server-1", "bob").await.unwrap();
            db.invite_tv_share(&invite("server-1", "bob", "g2"))
                .await
                .unwrap();

            // Pending, accepted, or removed again: the old grant is not it
            for step in 0..3 {
                match step {
                    0 => {}
                    1 => {
                        db.accept_tv_share("server-1", "bob").await.unwrap();
                    }
                    _ => {
                        db.end_tv_share("server-1", "bob").await.unwrap();
                    }
                }
                db.stamp_tv_removed("server-1", &old, 6).await.unwrap();
                assert_eq!(db.confirm_tv_removed("server-1", 6).await.unwrap(), 0);
                let share = db.fetch_tv_share("server-1", "bob").await.unwrap();
                let share = share.unwrap();
                assert_eq!(share.grant_id, "g2");
                assert_eq!(share.removed_in, None);
            }
        });
    }

    #[tokio::test]
    async fn ending_a_share_races_with_accepting_it() {
        database_test!(|db| async move {
            let users: Vec<_> = (0..100).map(|n| format!("user-{n}")).collect();
            for user in &users {
                db.invite_tv_share(&invite("server-1", user, "g1"))
                    .await
                    .unwrap();
            }

            join_all(users.iter().map(|user| async {
                let (accepted, ended) = futures::join!(
                    db.accept_tv_share("server-1", user),
                    db.end_tv_share("server-1", user)
                );
                assert!(ended.unwrap(), "a live share was not ended");
                let left = db.fetch_tv_share("server-1", user).await.unwrap();
                match accepted.unwrap() {
                    // Accepted first: the server has to clean up
                    Some(_) => {
                        let left = left.expect("an accepted share left no row");
                        assert_eq!(left.state, TvShareState::Removed);
                        assert!(left.owes_removal);
                    }
                    None => assert_eq!(left, None),
                }
            }))
            .await;
        });
    }

    #[tokio::test]
    async fn invites_and_ends_that_race_have_one_winner() {
        database_test!(|db| async move {
            let shares: Vec<_> = (0..8)
                .map(|n| invite("server-1", "bob", &format!("g{n}")))
                .collect();
            let count = |results: Vec<revolt_result::Result<bool>>| {
                results.into_iter().filter(|r| *r.as_ref().unwrap()).count()
            };

            // Onto nothing, and onto a removed row
            for _ in 0..2 {
                let won = join_all(shares.iter().map(|share| db.invite_tv_share(share))).await;
                assert_eq!(count(won), 1);
                db.accept_tv_share("server-1", "bob").await.unwrap();
                let won = join_all((0..8).map(|_| db.end_tv_share("server-1", "bob"))).await;
                assert_eq!(count(won), 1);
            }
        });
    }

    // Requests

    #[tokio::test]
    async fn a_repeated_request_returns_the_stored_row() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            let first = request("request-1", "server-1", "bob", "device-1");
            assert_eq!(db.insert_tv_request(&first).await.unwrap(), first);
            let mut again = first.clone();
            again.device_name = "Another name".to_string();
            assert_eq!(db.insert_tv_request(&again).await.unwrap(), first);
            let stored = db.fetch_tv_request("request-1").await.unwrap();
            assert_eq!(stored, Some(first));
            assert_eq!(db.fetch_tv_request("request-9").await.unwrap(), None);

            // Sent several times at once, one row answers them all
            let burst: Vec<_> = (0..8)
                .map(|n| TvRequest {
                    device_name: format!("Name {n}"),
                    ..request("request-2", "server-1", "bob", "device-1")
                })
                .collect();
            let rows = join_all(burst.iter().map(|row| db.insert_tv_request(row))).await;
            let stored = db.fetch_tv_request("request-2").await.unwrap().unwrap();
            for row in rows {
                assert_eq!(row.unwrap(), stored);
            }
        });
    }

    #[tokio::test]
    async fn an_expired_request_counts_as_gone() {
        database_test!(|db| async move {
            // No indexes: the TTL one could delete the rows first
            let mut old = request("request-1", "server-1", "bob", "device-1");
            old.created_at -= 700_000;
            old.expires_at = old.created_at + 600_000;
            db.insert_tv_request(&old).await.unwrap();

            assert_eq!(db.fetch_tv_request("request-1").await.unwrap(), None);
            let outcome = TvRequestOutcome::Approved;
            assert!(!db
                .finish_tv_request("server-1", "request-1", outcome, None, None)
                .await
                .unwrap());
            let open = |now| db.fetch_open_tv_requests("server-1", now);
            assert_eq!(open(old.expires_at - 1).await.unwrap().len(), 1);
            assert!(open(old.expires_at).await.unwrap().is_empty());

            // The same id can be used again
            let new = request("request-1", "server-1", "bob", "device-1");
            assert_eq!(db.insert_tv_request(&new).await.unwrap(), new);
            let stored = db.fetch_tv_request("request-1").await.unwrap();
            assert_eq!(stored, Some(new));
        });
    }

    #[tokio::test]
    async fn the_first_answer_to_a_request_wins() {
        database_test!(|db| async move {
            use TvRequestOutcome::*;
            let mut first = request("request-1", "server-1", "bob", "device-1");
            first.created_at -= 10;
            let second = request("request-2", "server-1", "bob", "device-1");
            for row in [&second, &first] {
                db.insert_tv_request(row).await.unwrap();
            }
            db.insert_tv_request(&request("request-3", "server-2", "bob", "device-1"))
                .await
                .unwrap();
            let now = now_ms();
            let open = db.fetch_open_tv_requests("server-1", now).await.unwrap();
            assert_eq!(open, [first.clone(), second.clone()]);

            // Only the server that was asked may answer
            assert!(!db
                .finish_tv_request("server-2", "request-1", Approved, None, None)
                .await
                .unwrap());
            assert!(!db
                .finish_tv_request("server-1", "request-9", Approved, None, None)
                .await
                .unwrap());

            let sessions = vec![TvSessionInfo {
                grant_id: "g1".to_string(),
                device_id: None,
                device_name: "$phone".to_string(),
                last_seen: 5,
            }];
            assert!(db
                .finish_tv_request(
                    "server-1",
                    "request-1",
                    Failed,
                    Some(sessions.clone()),
                    None
                )
                .await
                .unwrap());
            assert!(!db
                .finish_tv_request("server-1", "request-1", Approved, None, None)
                .await
                .unwrap());
            first.outcome = Some(Failed);
            first.sessions = Some(sessions);
            let stored = db.fetch_tv_request("request-1").await.unwrap();
            assert_eq!(stored, Some(first));
            let open = db.fetch_open_tv_requests("server-1", now).await.unwrap();
            assert_eq!(open, [second]);

            let answers = join_all((0..8).map(|n| {
                let outcome = if n % 2 == 0 { Mismatch } else { Expired };
                db.finish_tv_request("server-1", "request-2", outcome, None, None)
            }))
            .await;
            let won = answers.iter().filter(|won| *won.as_ref().unwrap());
            assert_eq!(won.count(), 1);
        });
    }

    #[tokio::test]
    async fn libraries_are_kept_with_their_request() {
        database_test!(|db| async move {
            let mut row = request("request-1", "server-1", "alice", "");
            row.kind = TvRequestKind::ListLibraries;
            db.insert_tv_request(&row).await.unwrap();
            let library = |id: &str, name: &str, kind| TvLibrary {
                id: id.to_string(),
                name: name.to_string(),
                kind,
            };
            let libraries = vec![
                library("lib-1", "$films", TvLibraryKind::Films),
                library("lib-2", "Shows", TvLibraryKind::Shows),
                library("lib-3", "Music", TvLibraryKind::Music),
                library("lib-4", "Photos", TvLibraryKind::Other),
            ];
            let outcome = TvRequestOutcome::Approved;
            assert!(db
                .finish_tv_request(
                    "server-1",
                    "request-1",
                    outcome,
                    None,
                    Some(libraries.clone())
                )
                .await
                .unwrap());
            row.outcome = Some(outcome);
            row.libraries = Some(libraries);
            let stored = db.fetch_tv_request("request-1").await.unwrap();
            assert!(stored == Some(row));

            // Both lists at once are stored too
            db.insert_tv_request(&request("request-2", "server-1", "alice", ""))
                .await
                .unwrap();
            assert!(db
                .finish_tv_request("server-1", "request-2", outcome, Some(vec![]), Some(vec![]))
                .await
                .unwrap());
            let stored = db.fetch_tv_request("request-2").await.unwrap().unwrap();
            assert_eq!(stored.sessions, Some(vec![]));
            assert_eq!(stored.libraries, Some(vec![]));
        });
    }

    #[tokio::test]
    async fn requests_are_deleted_by_device_and_by_user() {
        database_test!(|db| async move {
            for (id, user, device) in [
                ("request-1", "bob", "device-1"),
                ("request-2", "bob", "device-2"),
                ("request-3", "carol", "device-3"),
            ] {
                db.insert_tv_request(&request(id, "server-1", user, device))
                    .await
                    .unwrap();
            }
            let left = || async {
                let rows = db.fetch_open_tv_requests("server-1", 0).await.unwrap();
                let mut ids: Vec<_> = rows.into_iter().map(|row| row.id).collect();
                ids.sort();
                ids
            };

            db.delete_tv_requests_for_device("device-1").await.unwrap();
            assert_eq!(left().await, ["request-2", "request-3"]);
            db.delete_tv_requests_for_user("bob").await.unwrap();
            assert_eq!(left().await, ["request-3"]);
            db.delete_tv_requests_for_user("nobody").await.unwrap();
            assert_eq!(left().await, ["request-3"]);
        });
    }

    #[tokio::test]
    async fn requests_are_deleted_by_server() {
        database_test!(|db| async move {
            for (n, server) in [(1, "server-1"), (2, "server-1"), (3, "server-2")] {
                let row = request(&format!("request-{n}"), server, "bob", "device-1");
                db.insert_tv_request(&row).await.unwrap();
            }
            db.delete_tv_requests_for_server("server-1").await.unwrap();
            db.delete_tv_requests_for_server("server-9").await.unwrap();
            for (id, kept) in [
                ("request-1", false),
                ("request-2", false),
                ("request-3", true),
            ] {
                let row = db.fetch_tv_request(id).await.unwrap();
                assert_eq!(row.is_some(), kept, "{id}");
            }
        });
    }

    // Pairings

    #[tokio::test]
    async fn a_live_code_is_used_once_and_an_expired_one_is_free() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            let first = pairing(1, TvPairingKind::Tv);
            assert!(db.insert_tv_pairing(&first).await.unwrap());
            let mut same_code = pairing(2, TvPairingKind::Tv);
            same_code.code_hash = first.code_hash.clone();
            let mut same_id = pairing(2, TvPairingKind::Tv);
            same_id.id = first.id.clone();
            assert!(!db.insert_tv_pairing(&same_code).await.unwrap());
            assert!(!db.insert_tv_pairing(&same_id).await.unwrap());
            let stored = db.fetch_tv_pairing(&first.id, NOW).await.unwrap();
            assert_eq!(stored, Some(first.clone()));

            // Live until its last millisecond
            same_code.created_at = first.expires_at - 1;
            assert!(!db.insert_tv_pairing(&same_code).await.unwrap());
            same_code.created_at = first.expires_at;
            same_code.expires_at = first.expires_at + 600_000;
            assert!(db.insert_tv_pairing(&same_code).await.unwrap());
            let stored = db.fetch_tv_pairing_by_code("code-1", NOW).await.unwrap();
            assert_eq!(stored, Some(same_code));

            let burst: Vec<_> = (10..18)
                .map(|n| TvPairing {
                    code_hash: "one code".to_string(),
                    ..pairing(n, TvPairingKind::Tv)
                })
                .collect();
            let won = join_all(burst.iter().map(|row| db.insert_tv_pairing(row))).await;
            let won = won.iter().filter(|won| *won.as_ref().unwrap());
            assert_eq!(won.count(), 1);
        });
    }

    #[tokio::test]
    async fn an_expired_pairing_counts_as_gone() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            let waiting = pairing(1, TvPairingKind::Tv);
            let end = waiting.expires_at;
            db.insert_tv_pairing(&waiting).await.unwrap();
            db.insert_tv_pairing(&pairing(2, TvPairingKind::Tv))
                .await
                .unwrap();
            db.insert_tv_pairing(&pairing(3, TvPairingKind::Server))
                .await
                .unwrap();
            db.decide_tv_pairing("code-2", NOW, Some(("alice", "session")), None, None)
                .await
                .unwrap();

            for (now, live) in [(end - 1, true), (end, false)] {
                let row = db.fetch_tv_pairing("pairing-1", now).await.unwrap();
                assert_eq!(row.is_some(), live);
                let row = db.fetch_tv_pairing_by_code("code-1", now).await.unwrap();
                assert_eq!(row.is_some(), live);
                // Decided ones still count until they expire
                let tvs = db.count_live_tv_pairings(TvPairingKind::Tv, now).await;
                assert_eq!(tvs.unwrap(), if live { 2 } else { 0 });
                let servers = db.count_live_tv_pairings(TvPairingKind::Server, now).await;
                assert_eq!(servers.unwrap(), u64::from(live));
            }

            let row = db
                .decide_tv_pairing("code-1", end, Some(("alice", "session")), None, None)
                .await;
            assert_eq!(row.unwrap(), None);
            let row = db.claim_tv_pairing("pairing-2", "poll-2", end).await;
            assert_eq!(row.unwrap(), None);
            let row = db.claim_tv_pairing("pairing-2", "poll-2", end - 1).await;
            assert!(row.unwrap().is_some());
        });
    }

    #[tokio::test]
    async fn a_pairing_is_decided_once() {
        database_test!(|db| async move {
            let mut approved = pairing(1, TvPairingKind::Server);
            db.insert_tv_pairing(&approved).await.unwrap();
            let row = db
                .decide_tv_pairing(
                    "code-1",
                    NOW,
                    Some(("alice", "$session")),
                    Some("$home"),
                    None,
                )
                .await;
            approved.state = TvPairingState::Approved;
            approved.approved_by = Some("alice".to_string());
            approved.approved_session = Some("$session".to_string());
            approved.name = Some("$home".to_string());
            approved.code_hash = "used:pairing-1".to_string();
            assert_eq!(row.unwrap(), Some(approved.clone()));
            let stored = db.fetch_tv_pairing("pairing-1", NOW).await.unwrap();
            assert_eq!(stored, Some(approved));

            // Neither the old code nor its replacement works
            for code in ["code-1", "used:pairing-1"] {
                let row = db.fetch_tv_pairing_by_code(code, NOW).await.unwrap();
                assert_eq!(row, None);
                let mallory = Some(("mallory", "session"));
                let row = db.decide_tv_pairing(code, NOW, mallory, None, None).await;
                assert_eq!(row.unwrap(), None);
            }

            let mut denied = pairing(2, TvPairingKind::Tv);
            denied.name = Some("Old name".to_string());
            denied.approved_by = Some("alice".to_string());
            denied.approved_session = Some("session".to_string());
            db.insert_tv_pairing(&denied).await.unwrap();
            let row = db.decide_tv_pairing("code-2", NOW, None, None, None).await;
            denied.state = TvPairingState::Denied;
            denied.name = None;
            denied.approved_by = None;
            denied.approved_session = None;
            denied.code_hash = "used:pairing-2".to_string();
            assert_eq!(row.unwrap(), Some(denied));

            db.insert_tv_pairing(&pairing(3, TvPairingKind::Tv))
                .await
                .unwrap();
            let users: Vec<_> = (0..8).map(|n| format!("user-{n}")).collect();
            let rows = join_all(users.iter().enumerate().map(|(n, user)| {
                let user = (n % 2 == 0).then_some((user.as_str(), user.as_str()));
                db.decide_tv_pairing("code-3", NOW, user, None, None)
            }))
            .await;
            let won: Vec<_> = rows.into_iter().filter_map(|row| row.unwrap()).collect();
            assert_eq!(won.len(), 1);
            let stored = db.fetch_tv_pairing("pairing-3", NOW).await.unwrap();
            assert_eq!(stored.as_ref(), won.first());
        });
    }

    #[tokio::test]
    async fn an_approval_keeps_what_it_replaces() {
        database_test!(|db| async move {
            let replaces = TvReplaces {
                server_id: "server-1".to_string(),
                credential_hash: "$name".to_string(),
            };
            for n in 1..=3 {
                // Whatever was there does not count
                let row = TvPairing {
                    replaces: Some(TvReplaces {
                        server_id: "server-9".to_string(),
                        credential_hash: "another".to_string(),
                    }),
                    ..pairing(n, TvPairingKind::Server)
                };
                assert!(db.insert_tv_pairing(&row).await.unwrap());
            }

            let alice = Some(("alice", "session"));
            for (code, approved_by, asked, kept) in [
                ("code-1", alice, Some(&replaces), Some(&replaces)),
                ("code-2", alice, None, None),
                // Denied
                ("code-3", None, Some(&replaces), None),
            ] {
                let row = db
                    .decide_tv_pairing(code, NOW, approved_by, None, asked)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(row.replaces.as_ref() == kept, "{code}");
                let stored = db.fetch_tv_pairing(&row.id, NOW).await.unwrap();
                assert!(stored == Some(row), "{code}");
            }
            let claimed = db.claim_tv_pairing("pairing-1", "poll-1", NOW).await;
            assert!(claimed.unwrap().unwrap().replaces == Some(replaces));
        });
    }

    #[tokio::test]
    async fn an_approved_pairing_is_claimed_once() {
        database_test!(|db| async move {
            for n in [1, 2, 3] {
                db.insert_tv_pairing(&pairing(n, TvPairingKind::Tv))
                    .await
                    .unwrap();
            }
            db.decide_tv_pairing("code-2", NOW, None, None, None)
                .await
                .unwrap();
            db.decide_tv_pairing("code-3", NOW, Some(("alice", "session")), None, None)
                .await
                .unwrap();

            // Waiting, denied, and approved with another secret
            for (id, secret) in [
                ("pairing-1", "poll-1"),
                ("pairing-2", "poll-2"),
                ("pairing-3", "poll-1"),
            ] {
                let row = db.claim_tv_pairing(id, secret, NOW).await.unwrap();
                assert_eq!(row, None, "{id}");
                assert!(db.fetch_tv_pairing(id, NOW).await.unwrap().is_some());
            }

            let claims =
                join_all((0..8).map(|_| db.claim_tv_pairing("pairing-3", "poll-3", NOW))).await;
            let won: Vec<_> = claims.into_iter().filter_map(|row| row.unwrap()).collect();
            assert_eq!(won.len(), 1);
            assert_eq!(won[0].approved_by.as_deref(), Some("alice"));
            assert_eq!(won[0].approved_session.as_deref(), Some("session"));
            assert_eq!(db.fetch_tv_pairing("pairing-3", NOW).await.unwrap(), None);
        });
    }

    #[tokio::test]
    async fn pairings_are_deleted_by_the_user_who_approved_them() {
        database_test!(|db| async move {
            for n in [1, 2, 3] {
                db.insert_tv_pairing(&pairing(n, TvPairingKind::Tv))
                    .await
                    .unwrap();
            }
            for (code, user) in [("code-1", "alice"), ("code-2", "bob")] {
                db.decide_tv_pairing(code, NOW, Some((user, "session")), None, None)
                    .await
                    .unwrap();
            }
            db.delete_tv_pairings_for_user("alice").await.unwrap();
            assert_eq!(db.fetch_tv_pairing("pairing-1", NOW).await.unwrap(), None);
            for id in ["pairing-2", "pairing-3"] {
                assert!(db.fetch_tv_pairing(id, NOW).await.unwrap().is_some());
            }
        });
    }

    // Devices

    #[tokio::test]
    async fn devices_are_stored_and_found() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            let tv = device(1, "alice", Some("credential-1"), None);
            let app = device(2, "alice", None, Some("session-2"));
            let other = device(3, "bob", None, Some("session-3"));
            for row in [&other, &app, &tv] {
                assert!(db.insert_tv_device(row).await.unwrap());
            }

            let found = db.fetch_tv_device("device-1").await.unwrap();
            assert_eq!(found, Some(tv.clone()));
            assert_eq!(db.fetch_tv_device("device-9").await.unwrap(), None);
            let found = db.fetch_tv_device_by_credential("credential-1").await;
            assert_eq!(found.unwrap(), Some(tv));
            let found = db.fetch_tv_device_by_credential("session-2").await;
            assert_eq!(found.unwrap(), None);
            let found = db.fetch_tv_device_by_session("session-2").await;
            assert_eq!(found.unwrap(), Some(app));
            let found = db.fetch_tv_device_by_session("credential-1").await;
            assert_eq!(found.unwrap(), None);

            let ids = strings(&["device-3", "device-9", "device-1"]);
            let rows = db.fetch_tv_devices(&ids).await.unwrap();
            assert_eq!(device_ids(&rows), ["device-1", "device-3"]);
            let rows = db.fetch_tv_devices_by_user("alice").await.unwrap();
            assert_eq!(device_ids(&rows), ["device-1", "device-2"]);

            db.touch_tv_device("device-1", 9_000).await.unwrap();
            db.touch_tv_device("device-9", 9_000).await.unwrap();
            let rows = db.fetch_tv_devices(&ids).await.unwrap();
            assert_eq!(rows[0].last_seen, 9_000);
            assert_eq!(rows[1].last_seen, 1_003);
        });
    }

    #[tokio::test]
    async fn a_taken_credential_or_session_is_refused() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            for row in [
                device(1, "alice", Some("credential-1"), None),
                device(2, "alice", None, Some("session-2")),
                // Another row without a session, and one without a credential
                device(3, "bob", Some("credential-3"), None),
                device(4, "bob", None, Some("session-4")),
            ] {
                assert!(db.insert_tv_device(&row).await.unwrap());
            }
            for row in [
                device(1, "bob", None, Some("session-5")),
                device(5, "bob", Some("credential-1"), None),
                device(5, "bob", None, Some("session-2")),
            ] {
                assert!(!db.insert_tv_device(&row).await.unwrap());
            }
            assert_eq!(db.fetch_tv_devices_by_user("alice").await.unwrap().len(), 2);
            assert_eq!(db.fetch_tv_devices_by_user("bob").await.unwrap().len(), 2);

            let burst: Vec<_> = (10..18)
                .map(|n| device(n, "carol", None, Some("one session")))
                .collect();
            let won = join_all(burst.iter().map(|row| db.insert_tv_device(row))).await;
            let won = won.iter().filter(|won| *won.as_ref().unwrap());
            assert_eq!(won.count(), 1);
        });
    }

    #[tokio::test]
    async fn devices_are_deleted_only_for_their_user() {
        database_test!(|db| async move {
            for n in [1, 2, 3] {
                let credential = format!("credential-{n}");
                db.insert_tv_device(&device(n, "alice", Some(&credential), None))
                    .await
                    .unwrap();
            }
            db.insert_tv_device(&device(4, "bob", None, Some("session-4")))
                .await
                .unwrap();

            assert!(!db.delete_tv_device("device-1", "bob").await.unwrap());
            assert!(db.fetch_tv_device("device-1").await.unwrap().is_some());
            assert!(db.delete_tv_device("device-1", "alice").await.unwrap());
            assert!(!db.delete_tv_device("device-1", "alice").await.unwrap());
            assert_eq!(db.fetch_tv_device("device-1").await.unwrap(), None);

            assert_eq!(db.delete_tv_devices_by_user("alice").await.unwrap(), 2);
            assert_eq!(db.delete_tv_devices_by_user("alice").await.unwrap(), 0);
            assert!(db.fetch_tv_device("device-4").await.unwrap().is_some());
        });
    }

    // Certificates

    #[tokio::test]
    async fn certificates_are_stored_and_counted() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            assert_eq!(db.fetch_tv_certificate("server-1").await.unwrap(), None);
            let first = TvCertificate {
                state: TvCertState::Issued,
                pending_csr: Some("new csr".to_string()),
                pending_key: Some("new key".to_string()),
                pending_fingerprint: Some("new fingerprint".to_string()),
                chain_pem: Some("chain".to_string()),
                serial: Some("01".to_string()),
                not_after: Some(5_000),
                renew_at: Some(4_000),
                issued_at: Some(1_000),
                counted_at: Some(1_000),
                ..certificate(1)
            };
            assert!(db.insert_tv_certificate(&first).await.unwrap());
            assert!(!db.insert_tv_certificate(&certificate(1)).await.unwrap());
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert_eq!(stored, Some(first.clone()));

            let second = TvCertificate {
                counted_at: Some(2_000),
                ..certificate(2)
            };
            for row in [&certificate(3), &second] {
                assert!(db.insert_tv_certificate(row).await.unwrap());
            }
            assert_eq!(
                db.fetch_all_tv_certificates().await.unwrap(),
                [first, second, certificate(3)]
            );

            for (since, count) in [(0, 2), (1_000, 2), (1_001, 1), (2_001, 0)] {
                let counted = db.count_tv_certificates_since(since).await.unwrap();
                assert_eq!(counted, count, "since {since}");
            }

            db.delete_tv_certificate("server-1").await.unwrap();
            db.delete_tv_certificate("server-1").await.unwrap();
            assert_eq!(db.fetch_tv_certificate("server-1").await.unwrap(), None);
            assert_eq!(db.fetch_all_tv_certificates().await.unwrap().len(), 2);

            let row = certificate(4);
            let inserts = join_all((0..8).map(|_| db.insert_tv_certificate(&row))).await;
            let won = inserts.iter().filter(|won| *won.as_ref().unwrap());
            assert_eq!(won.count(), 1);
        });
    }

    #[tokio::test]
    async fn a_certificate_is_claimed_and_finished_by_one_worker() {
        database_test!(|db| async move {
            assert!(!db.claim_tv_certificate("server-1", 100, 50).await.unwrap());
            db.insert_tv_certificate(&certificate(1)).await.unwrap();
            let claims =
                join_all((0..8).map(|n| db.claim_tv_certificate("server-1", 100 + n, 50))).await;
            let won = claims.iter().filter(|claim| *claim.as_ref().unwrap());
            assert_eq!(won.count(), 1);
            let row = db.fetch_tv_certificate("server-1").await.unwrap().unwrap();
            let held = row.claimed_at.unwrap();

            assert!(!db
                .claim_tv_certificate("server-1", 300, held)
                .await
                .unwrap());
            assert!(db
                .claim_tv_certificate("server-1", 300, held + 1)
                .await
                .unwrap());

            // The first worker is too late. What it had issued still counts,
            // and an older count does not take that back
            let mut done = issued(row);
            let key = "fingerprint-1";
            let earlier = TvCertificate {
                counted_at: Some(900),
                ..done.clone()
            };
            let counted = TvCertificate {
                counted_at: Some(1_000),
                claimed_at: Some(300),
                ..certificate(1)
            };
            for late in [&done, &earlier] {
                assert!(!db.finish_tv_certificate(held, key, late).await.unwrap());
                let stored = db.fetch_tv_certificate("server-1").await.unwrap();
                assert_eq!(stored, Some(counted.clone()));
            }

            // Finishing lets go of the claim, whatever the row passed in says
            assert!(db.finish_tv_certificate(300, key, &done).await.unwrap());
            done.claimed_at = None;
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert_eq!(stored, Some(done.clone()));
            assert!(!db.finish_tv_certificate(300, key, &done).await.unwrap());

            // A failed renewal: absent values clear theirs, the count stays
            assert!(db.claim_tv_certificate("server-1", 400, 0).await.unwrap());
            let failed = TvCertificate {
                state: TvCertState::Failed,
                attempts: 1,
                next_attempt_at: 9_000,
                ..certificate(1)
            };
            assert!(db.finish_tv_certificate(400, key, &failed).await.unwrap());
            let expected = TvCertificate {
                counted_at: done.counted_at,
                ..failed
            };
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert_eq!(stored, Some(expected));

            // Deleted while claimed: finishing does not bring it back
            assert!(db.claim_tv_certificate("server-1", 400, 0).await.unwrap());
            db.delete_tv_certificate("server-1").await.unwrap();
            assert!(!db.finish_tv_certificate(400, key, &done).await.unwrap());
            assert_eq!(db.fetch_tv_certificate("server-1").await.unwrap(), None);
        });
    }

    /// What a worker makes of a row once the certificate was issued
    fn issued(row: TvCertificate) -> TvCertificate {
        TvCertificate {
            state: TvCertState::Issued,
            chain_pem: Some("chain".to_string()),
            serial: Some("01".to_string()),
            not_after: Some(5_000),
            renew_at: Some(4_000),
            issued_at: Some(1_000),
            counted_at: Some(1_000),
            attempts: 0,
            next_attempt_at: 2_000,
            ..row
        }
    }

    fn certificate_request(csr: &str, fingerprint: &str) -> TvCertificateRequest {
        TvCertificateRequest {
            state: TvCertState::Queued,
            csr: csr.to_string(),
            key_fingerprint: fingerprint.to_string(),
            pending_csr: None,
            pending_key: None,
            pending_fingerprint: None,
            attempts: 0,
            next_attempt_at: 700,
        }
    }

    #[tokio::test]
    async fn a_certificate_request_leaves_the_rest_of_the_row_alone() {
        database_test!(|db| async move {
            let ask = |server: &'static str, expected: &'static str, request| {
                let db = db.clone();
                async move {
                    db.request_tv_certificate(server, expected, &request)
                        .await
                        .unwrap()
                }
            };
            let mut row = issued(certificate(1));
            row.pending_csr = Some("old pending".to_string());
            row.attempts = 3;
            db.insert_tv_certificate(&row).await.unwrap();
            assert!(db.claim_tv_certificate("server-1", 100, 0).await.unwrap());
            row.claimed_at = Some(100);

            let request = certificate_request("$csr", "fingerprint-1");
            assert!(!ask("server-1", "another", request.clone()).await);
            assert!(!ask("server-9", "fingerprint-1", request.clone()).await);
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert_eq!(stored, Some(row.clone()));

            // While a worker holds the claim
            assert!(ask("server-1", "fingerprint-1", request).await);
            row.state = TvCertState::Queued;
            row.csr = "$csr".to_string();
            row.pending_csr = None;
            row.attempts = 0;
            // The next order does not come any sooner
            assert_eq!(row.next_attempt_at, 2_000);
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert!(stored == Some(row.clone()));
            assert!(!db.claim_tv_certificate("server-1", 101, 50).await.unwrap());

            // The worker still gets to store its result, and not its old
            // request with it
            let done = issued(TvCertificate {
                csr: "csr".to_string(),
                pending_csr: Some("old pending".to_string()),
                ..row.clone()
            });
            assert!(db
                .finish_tv_certificate(100, "fingerprint-1", &done)
                .await
                .unwrap());
            row = issued(row);
            row.claimed_at = None;
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert!(stored == Some(row.clone()));

            // A new key that waits for the owner goes on waiting
            let waiting = TvCertificateRequest {
                state: TvCertState::WaitingOwner,
                pending_csr: Some("new csr".to_string()),
                pending_key: Some("new key".to_string()),
                pending_fingerprint: Some("new print".to_string()),
                ..certificate_request("$csr", "fingerprint-1")
            };
            assert!(db.claim_tv_certificate("server-1", 200, 0).await.unwrap());
            assert!(ask("server-1", "fingerprint-1", waiting).await);
            assert!(db
                .finish_tv_certificate(200, "fingerprint-1", &done)
                .await
                .unwrap());
            row.state = TvCertState::WaitingOwner;
            row.pending_csr = Some("new csr".to_string());
            row.pending_key = Some("new key".to_string());
            row.pending_fingerprint = Some("new print".to_string());
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert!(stored == Some(row));
        });
    }

    #[tokio::test]
    async fn a_waiting_key_can_be_forgotten() {
        database_test!(|db| async move {
            use TvCertState::*;
            for (n, row, state, left) in [
                (1, issued(certificate(1)), WaitingOwner, Issued),
                (2, certificate(2), WaitingOwner, Queued),
                // Not waiting: the state is left alone
                (3, certificate(3), Failed, Failed),
                (4, issued(certificate(4)), Issued, Issued),
            ] {
                let waiting = TvCertificate {
                    state,
                    pending_csr: Some("new csr".to_string()),
                    pending_key: Some("new key".to_string()),
                    pending_fingerprint: Some("new print".to_string()),
                    claimed_at: Some(100),
                    attempts: 3,
                    next_attempt_at: 2_000,
                    ..row
                };
                db.insert_tv_certificate(&waiting).await.unwrap();

                // Twice: the second time finds nothing
                for _ in 0..2 {
                    db.clear_tv_waiting_key(&waiting.id).await.unwrap();
                    let expected = TvCertificate {
                        state: left,
                        pending_csr: None,
                        pending_key: None,
                        pending_fingerprint: None,
                        ..waiting.clone()
                    };
                    let stored = db.fetch_tv_certificate(&waiting.id).await.unwrap();
                    assert!(stored == Some(expected), "{n}");
                }
            }
            db.clear_tv_waiting_key("server-9").await.unwrap();
            assert_eq!(db.fetch_all_tv_certificates().await.unwrap().len(), 4);
        });
    }

    #[tokio::test]
    async fn a_certificate_for_a_replaced_key_is_counted_and_dropped() {
        database_test!(|db| async move {
            let old = issued(certificate(1));
            db.insert_tv_certificate(&old).await.unwrap();
            assert!(db.claim_tv_certificate("server-1", 100, 0).await.unwrap());
            let done = TvCertificate {
                counted_at: Some(1_500),
                ..old
            };
            let request = certificate_request("new csr", "new print");
            assert!(db
                .request_tv_certificate("server-1", "fingerprint-1", &request)
                .await
                .unwrap());

            // The certificate of the old key goes, the count and the claim stay
            let mut expected = TvCertificate {
                csr: "new csr".to_string(),
                key_fingerprint: "new print".to_string(),
                next_attempt_at: 2_000,
                counted_at: Some(1_000),
                claimed_at: Some(100),
                ..certificate(1)
            };
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert_eq!(stored, Some(expected.clone()));

            assert!(!db
                .finish_tv_certificate(100, "fingerprint-1", &done)
                .await
                .unwrap());
            expected.counted_at = Some(1_500);
            expected.claimed_at = None;
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert_eq!(stored, Some(expected));
        });
    }

    #[tokio::test]
    async fn a_new_key_does_not_bring_the_next_order_too_close() {
        database_test!(|db| async move {
            const SPACING: i64 = TV_ORDER_SPACING_MS;
            // The time in the row, the time asked for, and what comes of them
            // for the same key and for another one
            for (n, stored, asked, same, other) in [
                (1, 5, 700, 700, 700),
                (2, 700 + SPACING - 1, 700, 699 + SPACING, 699 + SPACING),
                (3, 700 + SPACING, 700, 700 + SPACING, 700 + SPACING),
                (
                    4,
                    700 + 72 * SPACING,
                    700,
                    700 + 72 * SPACING,
                    700 + SPACING,
                ),
            ] {
                let id = format!("server-{n}");
                let row = TvCertificate {
                    next_attempt_at: stored,
                    ..certificate(n)
                };
                assert!(db.insert_tv_certificate(&row).await.unwrap());
                let print = row.key_fingerprint.as_str();
                for (new, expected) in [(print, same), ("another", other)] {
                    let request = TvCertificateRequest {
                        next_attempt_at: asked,
                        ..certificate_request("csr", new)
                    };
                    assert!(db
                        .request_tv_certificate(&id, print, &request)
                        .await
                        .unwrap());
                    let row = db.fetch_tv_certificate(&id).await.unwrap().unwrap();
                    assert_eq!(row.next_attempt_at, expected, "{n} {new}");
                }
            }
        });
    }

    /// A row that does not decode stops the reads that are about it, not the
    /// ones that go over everything or only need ids, and none of the writes
    /// that clean up
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn an_unreadable_row_does_not_hide_the_others() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                return;
            };
            for n in [1, 2] {
                db.insert_tv_server(&server(n, "alice")).await.unwrap();
                db.insert_tv_certificate(&certificate(n)).await.unwrap();
                let share = invite(&format!("server-{n}"), "bob", "g");
                db.invite_tv_share(&share).await.unwrap();
                db.accept_tv_share(&share.id.server, "bob").await.unwrap();
            }
            for (col, id, field) in [
                ("tv_servers", bson::Bson::from("server-1"), "high_port"),
                ("tv_certificates", bson::Bson::from("server-1"), "attempts"),
                (
                    "tv_shares",
                    bson::Bson::from(doc! { "server": "server-1", "user": "bob" }),
                    "created_at",
                ),
            ] {
                let result = mongo
                    .col::<bson::Document>(col)
                    .update_one(doc! { "_id": id }, doc! { "$set": { field: 1.5_f64 } })
                    .await
                    .unwrap();
                assert_eq!(result.modified_count, 1, "{col}");
            }

            assert!(db.fetch_tv_server("server-1").await.is_err());
            assert!(db.fetch_tv_servers_by_owner("alice").await.is_err());
            assert!(db.fetch_tv_shares_by_user("bob").await.is_err());
            assert!(db.fetch_tv_certificate("server-1").await.is_err());

            let rows = db.fetch_all_tv_servers().await.unwrap();
            assert_eq!(server_ids(&rows), ["server-2"]);
            assert_eq!(
                db.fetch_all_tv_certificates().await.unwrap(),
                [certificate(2)]
            );
            let ids = db.fetch_tv_server_ids_by_owner("alice").await.unwrap();
            assert_eq!(ids, ["server-1", "server-2"]);
            let keys = db.fetch_tv_share_keys_by_user("bob").await.unwrap();
            assert_eq!(keys.len(), 2);

            let state = |col: &'static str, id: bson::Bson| async move {
                let row = mongo
                    .col::<bson::Document>(col)
                    .find_one(doc! { "_id": id })
                    .await
                    .unwrap()
                    .unwrap();
                row.get_str("state").unwrap().to_string()
            };
            assert!(db.end_tv_share("server-1", "bob").await.unwrap());
            let share = doc! { "server": "server-1", "user": "bob" };
            assert_eq!(state("tv_shares", share.into()).await, "removed");
            assert!(!db.end_tv_share("server-1", "bob").await.unwrap());
            assert!(db.fetch_tv_share("server-1", "bob").await.is_err());

            // A share in a state this version does not know is ended as well
            db.invite_tv_share(&invite("server-1", "carol", "g"))
                .await
                .unwrap();
            let share = doc! { "server": "server-1", "user": "carol" };
            let result = mongo
                .col::<bson::Document>("tv_shares")
                .update_one(
                    doc! { "_id": share.clone() },
                    doc! { "$set": { "state": "added_later" } },
                )
                .await
                .unwrap();
            assert_eq!(result.modified_count, 1);
            assert!(db.fetch_tv_share("server-1", "carol").await.is_err());
            assert!(db.end_tv_share("server-1", "carol").await.unwrap());
            assert_eq!(state("tv_shares", share.into()).await, "removed");
            assert!(!db.end_tv_share("server-1", "carol").await.unwrap());

            // The server that cannot be read still answers for its computers
            assert!(db
                .replace_tv_computer("server-1", "alice", "credential-1", &computer("new"))
                .await
                .unwrap());
            assert!(db.fetch_tv_server("server-1").await.is_err());
            assert!(db.is_tv_credential_replaced("credential-1").await.unwrap());
            for hash in ["credential-1", "credential-new"] {
                assert!(db.is_tv_credential_taken(hash).await.unwrap(), "{hash}");
            }

            assert!(db.unlink_tv_server("server-1").await.unwrap());
            assert_eq!(state("tv_servers", "server-1".into()).await, "deleting");
            assert!(!db.unlink_tv_server("server-1").await.unwrap());
            assert!(db.fetch_tv_server("server-1").await.is_err());

            let done = issued(certificate(1));
            let key = "fingerprint-1";
            assert!(db.claim_tv_certificate("server-1", 100, 0).await.unwrap());
            assert!(!db.finish_tv_certificate(99, key, &done).await.unwrap());
            assert_eq!(db.count_tv_certificates_since(1_000).await.unwrap(), 1);
            assert!(db.fetch_tv_certificate("server-1").await.is_err());
            assert!(db.finish_tv_certificate(100, key, &done).await.unwrap());

            db.delete_tv_server("server-1").await.unwrap();
            let ids = db.fetch_tv_server_ids_by_owner("alice").await.unwrap();
            assert_eq!(ids, ["server-2"]);
            let keys = db.fetch_tv_share_keys_by_user("bob").await.unwrap();
            assert_eq!(keys.len(), 1);
        });
    }

    /// Rows stored before there were takeovers have none of the fields
    #[test]
    fn rows_without_the_takeover_fields_are_read() {
        use serde_json::json;

        let mut row = json!(server(1, "alice"));
        assert!(row.as_object().unwrap().get("replaced_at").is_none());
        let list = row.as_object_mut().unwrap().remove("replaced_credentials");
        assert_eq!(list, Some(json!([])));
        let read: TvServer = serde_json::from_value(row).unwrap();
        assert!(read == server(1, "alice"));

        let row = json!(pairing(1, TvPairingKind::Tv));
        assert!(row.as_object().unwrap().get("replaces").is_none());
        let read: TvPairing = serde_json::from_value(row).unwrap();
        assert!(read == pairing(1, TvPairingKind::Tv));
    }

    /// The same as MongoDB has them, and what becomes of such a server
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn a_row_without_the_takeover_fields_can_be_taken_over() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                return;
            };
            let row = used_server(1, TvServerState::Active);
            db.insert_tv_server(&row).await.unwrap();
            let result = mongo
                .col::<bson::Document>("tv_servers")
                .update_one(
                    doc! { "_id": "server-1" },
                    doc! { "$unset": { "replaced_credentials": "" } },
                )
                .await
                .unwrap();
            assert_eq!(result.modified_count, 1);
            assert!(db.fetch_tv_server("server-1").await.unwrap() == row);
            assert!(!db.is_tv_credential_replaced("credential-1").await.unwrap());

            let new = computer("new");
            assert!(db
                .replace_tv_computer("server-1", "alice", "credential-1", &new)
                .await
                .unwrap());
            assert!(db.fetch_tv_server("server-1").await.unwrap() == taken_over(row, &new));
        });
    }

    /// The wire has its own copy of these types, with the same names
    #[test]
    fn conversions_keep_the_value() {
        use revolt_models::v0;
        use serde_json::json;

        for kind in [
            TvLibraryKind::Films,
            TvLibraryKind::Shows,
            TvLibraryKind::Music,
            TvLibraryKind::Other,
        ] {
            let row = TvLibrary {
                id: "lib-1".to_string(),
                name: "Name".to_string(),
                kind,
            };
            let wire = v0::TvLibrary::from(row.clone());
            assert_eq!(json!(wire), json!(row));
            assert!(TvLibrary::from(wire) == row, "{kind:?}");
        }
        for problem in [TvHomeProblem::MediaServerDown, TvHomeProblem::ApplyFailed] {
            let wire = v0::TvHomeProblem::from(problem);
            assert_eq!(json!(wire), json!(problem));
            assert_eq!(TvHomeProblem::from(wire), problem);
        }
    }

    /// The rows and the check-in print no code, hash, address, key request or
    /// library name
    #[test]
    fn debug_keeps_sensitive_values_out() {
        const MARKER: &str = "SECRET-MARKER";
        let marker = || MARKER.to_string();
        let probe = TvProbe {
            ip: marker(),
            port: 443,
            ok: true,
            checked_at: 1,
            failures: 0,
            next_at: 2,
        };
        let library = TvLibrary {
            id: "lib-1".to_string(),
            name: marker(),
            kind: TvLibraryKind::Films,
        };
        let printed = [
            format!("{probe:?}"),
            format!("{library:?}"),
            format!(
                "{:?}",
                TvServer {
                    credential_hash: marker(),
                    desired_ip: Some(marker()),
                    applied_ip: Some(marker()),
                    probe: Some(probe),
                    replaced_credentials: vec![marker()],
                    ..server(1, "alice")
                }
            ),
            format!(
                "{:?}",
                TvCheckInRecord {
                    observed_ip: Some(marker()),
                    ..check_in(1, 1)
                }
            ),
            format!(
                "{:?}",
                TvRequest {
                    code: marker(),
                    secret_hash: marker(),
                    libraries: Some(vec![library]),
                    ..request("request-1", "server-1", "bob", "device-1")
                }
            ),
            format!(
                "{:?}",
                TvPairing {
                    code_hash: marker(),
                    poll_secret_hash: marker(),
                    ip_hash: marker(),
                    ..pairing(1, TvPairingKind::Tv)
                }
            ),
            format!(
                "{:?}",
                TvReplaces {
                    server_id: "server-1".to_string(),
                    credential_hash: marker(),
                }
            ),
            format!(
                "{:?}",
                TvComputerChange {
                    credential_hash: marker(),
                    ..computer("new")
                }
            ),
            format!("{:?}", device(1, "alice", Some(MARKER), None)),
            format!(
                "{:?}",
                TvCertificate {
                    csr: marker(),
                    pending_csr: Some(marker()),
                    ..certificate(1)
                }
            ),
            format!(
                "{:?}",
                TvCertificateRequest {
                    pending_csr: Some(marker()),
                    ..certificate_request(MARKER, "print")
                }
            ),
        ];
        for text in printed {
            assert!(!text.contains(MARKER), "{text}");
            assert!(text.contains("<redacted>"), "{text}");
        }

        // An absent value prints as absent
        assert!(format!("{:?}", server(1, "alice")).contains("applied_ip: None"));
    }

    /// What the indexes rely on: a date to expire by, and no field at all
    /// where there is no value
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn stored_rows_fit_the_indexes() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                return;
            };
            let raw = |col: &'static str| async move {
                mongo
                    .col::<bson::Document>(col)
                    .find_one(doc! {})
                    .await
                    .unwrap()
                    .unwrap()
            };

            let row = request("request-1", "server-1", "bob", "device-1");
            db.insert_tv_request(&row).await.unwrap();
            let stored = raw("tv_requests").await;
            let ttl_at = stored.get_datetime("ttl_at").unwrap();
            assert_eq!(ttl_at.timestamp_millis(), row.expires_at);
            assert_eq!(stored.get_i64("expires_at").unwrap(), row.expires_at);
            assert_eq!(stored.get_str("kind").unwrap(), "approve_code");
            assert!(!stored.contains_key("outcome"));

            let row = pairing(1, TvPairingKind::Tv);
            db.insert_tv_pairing(&row).await.unwrap();
            db.decide_tv_pairing("code-1", NOW, None, None, None)
                .await
                .unwrap();
            let stored = raw("tv_pairings").await;
            let ttl_at = stored.get_datetime("ttl_at").unwrap();
            assert_eq!(ttl_at.timestamp_millis(), row.expires_at);
            assert!(!stored.contains_key("approved_by"));
            assert!(!stored.contains_key("approved_session"));
            assert!(!stored.contains_key("replaces"));

            db.insert_tv_device(&device(1, "alice", Some("credential-1"), None))
                .await
                .unwrap();
            let stored = raw("tv_devices").await;
            assert!(!stored.contains_key("session_id"));

            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            db.claim_tv_dns("server-1", 5, 0).await.unwrap();
            db.set_tv_applied_ip("server-1", 5, Some("203.0.113.7"))
                .await
                .unwrap();
            db.record_tv_checkin("server-1", "credential-1", &check_in(5, 1))
                .await
                .unwrap();
            let record = TvCheckInRecord {
                port: None,
                check_now: true,
                ..check_in(6, 1)
            };
            db.record_tv_checkin("server-1", "credential-1", &record)
                .await
                .unwrap();
            db.set_tv_applied_ip("server-1", 5, None).await.unwrap();
            db.release_tv_dns("server-1", 5).await.unwrap();
            let stored = raw("tv_servers").await;
            for field in [
                "applied_ip",
                "port",
                "dns_claimed_at",
                "problem",
                "probe",
                "replaced_at",
            ] {
                assert!(!stored.contains_key(field), "{field}");
            }
        });
    }
}
