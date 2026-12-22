use revolt_result::Result;

use crate::{
    TvCertificate, TvCheckInRecord, TvDevice, TvNotice, TvPairing, TvPairingKind, TvProbe,
    TvRequest, TvRequestOutcome, TvServer, TvServerState, TvSessionInfo, TvShare,
};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// Storage for Sloga TV.
///
/// Every state change is one atomic operation on one row, with the state it
/// expects as part of the match. Rows with an `expires_at` count as gone from
/// that moment on, whether or not they have been cleaned up. Lists come back
/// oldest first.
#[async_trait]
pub trait AbstractTv: Sync + Send {
    // Servers

    /// Insert a server. False when its id, label or credential is taken.
    async fn insert_tv_server(&self, server: &TvServer) -> Result<bool>;

    /// NotFound when there is no such server
    async fn fetch_tv_server(&self, id: &str) -> Result<TvServer>;

    async fn fetch_tv_server_by_credential(
        &self,
        credential_hash: &str,
    ) -> Result<Option<TvServer>>;

    async fn fetch_tv_servers_by_owner(&self, user_id: &str) -> Result<Vec<TvServer>>;

    /// The servers that exist among `ids`
    async fn fetch_tv_servers(&self, ids: &[String]) -> Result<Vec<TvServer>>;

    async fn fetch_all_tv_servers(&self) -> Result<Vec<TvServer>>;

    async fn count_tv_servers(&self) -> Result<u64>;

    /// Does nothing when the server is gone
    async fn set_tv_server_name(&self, id: &str, name: &str) -> Result<()>;

    /// Move a server to `to` if it is in one of the `from` states. Returns
    /// the updated row, or `None` when nothing matched.
    async fn set_tv_server_state(
        &self,
        id: &str,
        from: &[TvServerState],
        to: TvServerState,
    ) -> Result<Option<TvServer>>;

    /// Record a check-in and return the updated row (`None`: no such server).
    ///
    /// `acked_version` only rises, and never above the stored
    /// `desired_version`.
    async fn record_tv_checkin(
        &self,
        id: &str,
        record: &TvCheckInRecord,
    ) -> Result<Option<TvServer>>;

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

    /// True if written; false when the claim made at `claimed_at` is gone
    async fn set_tv_probe(&self, id: &str, claimed_at: i64, probe: &TvProbe) -> Result<bool>;

    /// `None` clears the address. True if written; false when the claim made
    /// at `claimed_at` is gone.
    async fn set_tv_applied_ip(&self, id: &str, claimed_at: i64, ip: Option<&str>) -> Result<bool>;

    /// Store a notice in place of the one of the same kind, unless that one
    /// is newer
    async fn put_tv_notice(&self, id: &str, notice: &TvNotice) -> Result<()>;

    async fn clear_tv_notices(&self, id: &str) -> Result<()>;

    /// Replace the public key of a server; false when the server is gone
    async fn set_tv_server_key(&self, id: &str, spki: &str, fingerprint: &str) -> Result<bool>;

    /// Delete a server with its shares and requests. Its certificate row
    /// stays. Safe to repeat.
    async fn delete_tv_server(&self, id: &str) -> Result<()>;

    // Shares

    async fn fetch_tv_share(&self, server_id: &str, user_id: &str) -> Result<Option<TvShare>>;

    async fn fetch_tv_shares_by_server(&self, server_id: &str) -> Result<Vec<TvShare>>;

    async fn fetch_tv_shares_by_user(&self, user_id: &str) -> Result<Vec<TvShare>>;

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
    /// deleted.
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
    ) -> Result<bool>;

    async fn delete_tv_requests_for_device(&self, device_id: &str) -> Result<()>;

    async fn delete_tv_requests_for_user(&self, user_id: &str) -> Result<()>;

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

    /// Approve a waiting pairing for a user, or deny it with `approved_by:
    /// None`. The code stops working either way. `name` is stored as given.
    /// Returns the updated row; of several decisions only one gets it.
    async fn decide_tv_pairing(
        &self,
        code_hash: &str,
        now: i64,
        approved_by: Option<&str>,
        name: Option<&str>,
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

    /// Insert or replace the whole row, claim included
    async fn save_tv_certificate(&self, certificate: &TvCertificate) -> Result<()>;

    async fn fetch_all_tv_certificates(&self) -> Result<Vec<TvCertificate>>;

    /// Claim a certificate at `now`. True when nobody held it, or the holder
    /// claimed it before `stale_before`.
    async fn claim_tv_certificate(
        &self,
        server_id: &str,
        now: i64,
        stale_before: i64,
    ) -> Result<bool>;

    /// Replace the row and let go of the claim, only while the claim made at
    /// `claimed_at` is held
    async fn finish_tv_certificate(
        &self,
        claimed_at: i64,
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
        now_ms, Database, TvCertState, TvCertificate, TvCheckInRecord, TvDevice, TvDeviceKind,
        TvNotice, TvNoticeKind, TvPairing, TvPairingKind, TvPairingState, TvProbe, TvRequest,
        TvRequestKind, TvRequestOutcome, TvServer, TvServerState, TvSessionInfo, TvShare,
        TvShareKey, TvShareState,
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
        }
    }

    fn check_in(now: i64, applied_version: i64) -> TvCheckInRecord {
        TvCheckInRecord {
            now,
            version: "1.2.3".to_string(),
            observed_ip: Some("203.0.113.7".to_string()),
            port: Some(443),
            applied_version,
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
                .set_tv_server_key("server-1", "new-key", "new-fingerprint")
                .await
                .unwrap());
            assert!(!db.set_tv_server_key("server-9", "a", "b").await.unwrap());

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

            let row = db
                .set_tv_server_state("server-1", &[Pending, Suspended], Deleting)
                .await;
            assert_eq!(row.unwrap(), None);
            let row = db.set_tv_server_state("server-1", &[], Deleting).await;
            assert_eq!(row.unwrap(), None);
            let row = db
                .set_tv_server_state("server-1", &[Pending, Active], Suspended)
                .await;
            assert_eq!(row.unwrap().unwrap().state, Suspended);
            let row = db
                .set_tv_server_state("server-9", &[Active], Deleting)
                .await;
            assert_eq!(row.unwrap(), None);

            let moves = join_all(
                (0..8).map(|_| db.set_tv_server_state("server-1", &[Suspended], Deleting)),
            )
            .await;
            let won = moves.iter().filter(|row| row.as_ref().unwrap().is_some());
            assert_eq!(won.count(), 1);
            let row = db.fetch_tv_server("server-1").await.unwrap();
            assert_eq!(row.state, Deleting);
        });
    }

    #[tokio::test]
    async fn a_check_in_is_recorded() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();

            let row = db.record_tv_checkin("server-1", &check_in(50, 4)).await;
            let mut expected = server(1, "alice");
            expected.last_seen = Some(50);
            expected.version = "1.2.3".to_string();
            expected.desired_ip = Some("203.0.113.7".to_string());
            expected.port = Some(443);
            expected.acked_version = 4;
            assert_eq!(row.unwrap(), Some(expected.clone()));
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);

            // No address leaves the stored one; no port clears it
            let record = TvCheckInRecord {
                version: "$label".to_string(),
                observed_ip: None,
                port: None,
                ..check_in(60, 4)
            };
            let row = db.record_tv_checkin("server-1", &record).await;
            expected.last_seen = Some(60);
            expected.version = "$label".to_string();
            expected.port = None;
            assert_eq!(row.unwrap(), Some(expected.clone()));
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);

            let row = db.record_tv_checkin("server-9", &check_in(60, 4)).await;
            assert_eq!(row.unwrap(), None);
        });
    }

    #[tokio::test]
    async fn the_acknowledged_version_only_rises_up_to_the_desired_one() {
        database_test!(|db| async move {
            db.insert_tv_server(&server(1, "alice")).await.unwrap();
            // Desired 5, acknowledged 2
            for (applied, acked) in [(1, 2), (3, 3), (-4, 3), (900, 5), (4, 5)] {
                let row = db
                    .record_tv_checkin("server-1", &check_in(50, applied))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(row.acked_version, acked, "applied {applied}");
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
                    .map(|record| db.record_tv_checkin("server-2", record)),
            )
            .await;
            let row = db.fetch_tv_server("server-2").await.unwrap();
            assert_eq!(row.acked_version, 20);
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
            assert!(!db.set_tv_probe("server-1", held, &probe).await.unwrap());
            let ip = Some("203.0.113.7");
            assert!(!db.set_tv_applied_ip("server-1", held, ip).await.unwrap());
            let mut expected = server(1, "alice");
            expected.dns_claimed_at = Some(300);
            assert_eq!(db.fetch_tv_server("server-1").await.unwrap(), expected);

            assert!(db.set_tv_probe("server-1", 300, &probe).await.unwrap());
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
        });
    }

    #[tokio::test]
    async fn deleting_a_server_takes_its_shares_and_requests() {
        database_test!(|db| async move {
            for n in [1, 2] {
                let id = format!("server-{n}");
                db.insert_tv_server(&server(n, "alice")).await.unwrap();
                db.save_tv_certificate(&certificate(n)).await.unwrap();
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
                .finish_tv_request("server-1", "request-1", outcome, None)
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
                .finish_tv_request("server-2", "request-1", Approved, None)
                .await
                .unwrap());
            assert!(!db
                .finish_tv_request("server-1", "request-9", Approved, None)
                .await
                .unwrap());

            let sessions = vec![TvSessionInfo {
                grant_id: "g1".to_string(),
                device_id: None,
                device_name: "$phone".to_string(),
                last_seen: 5,
            }];
            assert!(db
                .finish_tv_request("server-1", "request-1", Failed, Some(sessions.clone()))
                .await
                .unwrap());
            assert!(!db
                .finish_tv_request("server-1", "request-1", Approved, None)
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
                db.finish_tv_request("server-1", "request-2", outcome, None)
            }))
            .await;
            let won = answers.iter().filter(|won| *won.as_ref().unwrap());
            assert_eq!(won.count(), 1);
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
            db.decide_tv_pairing("code-2", NOW, Some("alice"), None)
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
                .decide_tv_pairing("code-1", end, Some("alice"), None)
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
                .decide_tv_pairing("code-1", NOW, Some("alice"), Some("$home"))
                .await;
            approved.state = TvPairingState::Approved;
            approved.approved_by = Some("alice".to_string());
            approved.name = Some("$home".to_string());
            approved.code_hash = "used:pairing-1".to_string();
            assert_eq!(row.unwrap(), Some(approved.clone()));
            let stored = db.fetch_tv_pairing("pairing-1", NOW).await.unwrap();
            assert_eq!(stored, Some(approved));

            // Neither the old code nor its replacement works
            for code in ["code-1", "used:pairing-1"] {
                let row = db.fetch_tv_pairing_by_code(code, NOW).await.unwrap();
                assert_eq!(row, None);
                let row = db.decide_tv_pairing(code, NOW, Some("mallory"), None).await;
                assert_eq!(row.unwrap(), None);
            }

            let mut denied = pairing(2, TvPairingKind::Tv);
            denied.name = Some("Old name".to_string());
            db.insert_tv_pairing(&denied).await.unwrap();
            let row = db.decide_tv_pairing("code-2", NOW, None, None).await;
            denied.state = TvPairingState::Denied;
            denied.name = None;
            denied.code_hash = "used:pairing-2".to_string();
            assert_eq!(row.unwrap(), Some(denied));

            db.insert_tv_pairing(&pairing(3, TvPairingKind::Tv))
                .await
                .unwrap();
            let users: Vec<_> = (0..8).map(|n| format!("user-{n}")).collect();
            let rows = join_all(users.iter().enumerate().map(|(n, user)| {
                let user = (n % 2 == 0).then_some(user.as_str());
                db.decide_tv_pairing("code-3", NOW, user, None)
            }))
            .await;
            let won: Vec<_> = rows.into_iter().filter_map(|row| row.unwrap()).collect();
            assert_eq!(won.len(), 1);
            let stored = db.fetch_tv_pairing("pairing-3", NOW).await.unwrap();
            assert_eq!(stored.as_ref(), won.first());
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
            db.decide_tv_pairing("code-2", NOW, None, None)
                .await
                .unwrap();
            db.decide_tv_pairing("code-3", NOW, Some("alice"), None)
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
                db.decide_tv_pairing(code, NOW, Some(user), None)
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
    async fn certificates_are_saved_replaced_and_counted() {
        database_test!(|db| async move {
            install_indexes(&db).await;
            assert_eq!(db.fetch_tv_certificate("server-1").await.unwrap(), None);
            let mut first = certificate(1);
            first.pending_csr = Some("new csr".to_string());
            first.pending_key = Some("new key".to_string());
            first.pending_fingerprint = Some("new fingerprint".to_string());
            db.save_tv_certificate(&first).await.unwrap();
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert_eq!(stored, Some(first));

            // The whole row is replaced, so fields can be cleared
            let mut first = certificate(1);
            first.state = TvCertState::Issued;
            first.chain_pem = Some("chain".to_string());
            first.serial = Some("01".to_string());
            first.not_after = Some(5_000);
            first.renew_at = Some(4_000);
            first.issued_at = Some(1_000);
            first.counted_at = Some(1_000);
            db.save_tv_certificate(&first).await.unwrap();
            let second = TvCertificate {
                counted_at: Some(2_000),
                ..certificate(2)
            };
            db.save_tv_certificate(&second).await.unwrap();
            db.save_tv_certificate(&certificate(3)).await.unwrap();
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

            // First saves that arrive together all succeed
            let row = certificate(4);
            let saves = join_all((0..8).map(|_| db.save_tv_certificate(&row))).await;
            assert!(saves.iter().all(|saved| saved.is_ok()));
        });
    }

    #[tokio::test]
    async fn a_certificate_is_claimed_and_finished_by_one_worker() {
        database_test!(|db| async move {
            assert!(!db.claim_tv_certificate("server-1", 100, 50).await.unwrap());
            db.save_tv_certificate(&certificate(1)).await.unwrap();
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

            // The first worker is too late
            let mut done = row;
            done.state = TvCertState::Issued;
            done.serial = Some("01".to_string());
            assert!(!db.finish_tv_certificate(held, &done).await.unwrap());
            let stored = db.fetch_tv_certificate("server-1").await.unwrap().unwrap();
            assert_eq!(stored.state, TvCertState::Queued);
            assert_eq!(stored.claimed_at, Some(300));

            // Finishing lets go of the claim, whatever the row passed in says
            assert!(db.finish_tv_certificate(300, &done).await.unwrap());
            done.claimed_at = None;
            let stored = db.fetch_tv_certificate("server-1").await.unwrap();
            assert_eq!(stored, Some(done.clone()));
            assert!(!db.finish_tv_certificate(300, &done).await.unwrap());

            // Deleted while claimed: finishing does not bring it back
            assert!(db.claim_tv_certificate("server-1", 400, 0).await.unwrap());
            db.delete_tv_certificate("server-1").await.unwrap();
            assert!(!db.finish_tv_certificate(400, &done).await.unwrap());
            assert_eq!(db.fetch_tv_certificate("server-1").await.unwrap(), None);
        });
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
            db.decide_tv_pairing("code-1", NOW, None, None)
                .await
                .unwrap();
            let stored = raw("tv_pairings").await;
            let ttl_at = stored.get_datetime("ttl_at").unwrap();
            assert_eq!(ttl_at.timestamp_millis(), row.expires_at);
            assert!(!stored.contains_key("approved_by"));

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
            db.record_tv_checkin("server-1", &check_in(5, 1))
                .await
                .unwrap();
            let record = TvCheckInRecord {
                port: None,
                ..check_in(6, 1)
            };
            db.record_tv_checkin("server-1", &record).await.unwrap();
            db.set_tv_applied_ip("server-1", 5, None).await.unwrap();
            db.release_tv_dns("server-1", 5).await.unwrap();
            let stored = raw("tv_servers").await;
            for field in ["applied_ip", "port", "dns_claimed_at"] {
                assert!(!stored.contains_key(field), "{field}");
            }
        });
    }
}
