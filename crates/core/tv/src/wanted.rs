//! Whether a server should have a public address and a certificate
//!
//! Pure rules; the worker that keeps both in step applies them.

use revolt_config::FeaturesTv;
use revolt_database::{TvServer, TvServerState};

use crate::standing::TvStanding;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// Whether this server's address should be published at `now` (unix ms)
///
/// Whether the server can be reached there is a separate question, answered
/// by the outside check.
pub fn address_wanted(
    cfg: &FeaturesTv,
    server: &TvServer,
    owner_standing: TvStanding,
    now: i64,
) -> bool {
    certificate_wanted(cfg, server, owner_standing, now) && !outdated(cfg, &server.version)
}

/// Whether this server should have a certificate at `now` (unix ms)
///
/// It is of use at home too, so a server that cannot be reached from outside
/// or runs old software still gets one.
pub fn certificate_wanted(
    cfg: &FeaturesTv,
    server: &TvServer,
    owner_standing: TvStanding,
    now: i64,
) -> bool {
    let allowed_state = match server.state {
        TvServerState::Pending | TvServerState::Active => true,
        TvServerState::Suspended | TvServerState::Deleting => false,
    };

    allowed_state
        && cfg.active()
        && cfg.allows(&server.owner_id)
        && owner_standing == TvStanding::Ok
        && !is_stale(cfg, server, now)
}

/// Whether software of this version is older than `min_helper_version`
///
/// With a minimum set, a version that cannot be read counts as too old. A
/// minimum that cannot be read counts as none.
pub fn outdated(cfg: &FeaturesTv, version: &str) -> bool {
    match (
        version_parts(&cfg.min_helper_version),
        version_parts(version),
    ) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(oldest), Some(version)) => version < oldest,
    }
}

/// The numbers of a dotted version, without zeros at the end: `1.2` and
/// `1.2.0` are the same. `None` if a part is not a plain number.
fn version_parts(version: &str) -> Option<Vec<u64>> {
    let mut parts = version
        .split('.')
        .map(|part| {
            part.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect::<Option<Vec<u64>>>()?;
    while parts.last() == Some(&0) {
        parts.pop();
    }
    Some(parts)
}

/// Whether the server has not checked in for longer than `stale_after_days`,
/// or never has
pub fn is_stale(cfg: &FeaturesTv, server: &TvServer, now: i64) -> bool {
    let longest = i64::try_from(cfg.stale_after_days)
        .unwrap_or(i64::MAX)
        .saturating_mul(DAY_MS);

    server
        .last_seen
        .map_or(true, |seen| now.saturating_sub(seen) > longest)
}

/// Whether to leave stale addresses alone for now
///
/// `published` is how many servers have an address in DNS and `stale` how
/// many of those are due to lose it only because they are stale. When many go
/// quiet together the fault is more likely on this side than in every home.
pub fn hold_stale_sweep(cfg: &FeaturesTv, published: usize, stale: usize) -> bool {
    let (published, stale) = (published as u64, stale as u64);

    stale > cfg.sweep_hold_min
        && stale.saturating_mul(100) > cfg.sweep_hold_pct.saturating_mul(published)
}

#[cfg(test)]
mod tests {
    use revolt_database::TvProbe;

    use super::*;
    use crate::testing::{config, server, OWNER, SERVER};

    const NOW: i64 = 1_800_000_000_000;

    fn seen(last_seen: Option<i64>) -> TvServer {
        TvServer {
            state: TvServerState::Active,
            last_seen,
            ..server(SERVER, OWNER)
        }
    }

    /// Fails if: one reason to withdraw an address is not enough by itself,
    /// or an address is withdrawn for no reason.
    #[test]
    fn every_reason_alone_withdraws_the_address() {
        let cfg = config();
        let recent = seen(Some(NOW - 30_000));
        // The certificate goes for the same reasons
        let wanted = |cfg: &FeaturesTv, server: &TvServer, standing: TvStanding| {
            let address = address_wanted(cfg, server, standing, NOW);
            assert_eq!(address, certificate_wanted(cfg, server, standing, NOW));
            address
        };
        assert!(wanted(&cfg, &recent, TvStanding::Ok), "the control");

        assert!(!wanted(&cfg, &recent, TvStanding::Suspended));
        assert!(!wanted(&cfg, &recent, TvStanding::Leaving));

        for (state, expected) in [
            (TvServerState::Pending, true),
            (TvServerState::Active, true),
            (TvServerState::Suspended, false),
            (TvServerState::Deleting, false),
        ] {
            let server = TvServer {
                state: state.clone(),
                ..recent.clone()
            };
            assert_eq!(wanted(&cfg, &server, TvStanding::Ok), expected, "{state:?}");
        }

        for cfg in [
            FeaturesTv {
                enabled: false,
                ..cfg.clone()
            },
            FeaturesTv {
                code_key: String::new(),
                ..cfg.clone()
            },
            FeaturesTv {
                allowed_users: vec![],
                ..cfg.clone()
            },
            FeaturesTv {
                allowed_users: vec!["01SOMEONEELSE".to_string()],
                ..cfg.clone()
            },
        ] {
            assert!(!wanted(&cfg, &recent, TvStanding::Ok), "{cfg:?}");
        }
    }

    /// Fails if: versions are compared as text or by their first numbers only,
    /// or what cannot be read counts the wrong way.
    #[test]
    fn versions_are_compared_by_number() {
        for (min, version, old) in [
            ("1.2.3", "1.2.3", false),
            ("1.2.3", "1.2.2", true),
            ("1.2.3", "1.2.4", false),
            ("1.2.3", "1.10.0", false),
            ("1.10", "1.9.9", true),
            ("2", "1.99", true),
            ("1.2", "1.2.0", false),
            ("1.2.0", "1.2", false),
            ("1.2.1", "1.2", true),
            ("1.2", "1.2.0.1", false),
            ("1.2", "0.9", true),
            // Cannot be read
            ("1.2", "", true),
            ("1.2", "1.3-beta", true),
            ("1.2", "v1.3", true),
            ("1.2", "1..3", true),
            ("1.2", "+2", true),
            ("1.2", "99999999999999999999", true),
            // No minimum
            ("", "0.1", false),
            ("", "", false),
            ("newest", "0.1", false),
        ] {
            let cfg = FeaturesTv {
                min_helper_version: min.to_string(),
                ..config()
            };
            assert_eq!(outdated(&cfg, version), old, "{version:?} for {min:?}");
        }
    }

    /// Fails if: a server with old software keeps its address, or loses its
    /// certificate.
    #[test]
    fn old_software_costs_the_address_only() {
        let cfg = FeaturesTv {
            min_helper_version: "1.2.0".to_string(),
            ..config()
        };
        for (version, address) in [("1.1.9", false), ("1.2.0", true)] {
            let server = TvServer {
                version: version.to_string(),
                ..seen(Some(NOW))
            };
            assert_eq!(
                address_wanted(&cfg, &server, TvStanding::Ok, NOW),
                address,
                "{version}"
            );
            assert!(
                certificate_wanted(&cfg, &server, TvStanding::Ok, NOW),
                "{version}"
            );
        }
    }

    /// Fails if: a server nobody can reach from outside gets no certificate.
    #[test]
    fn a_certificate_does_not_wait_for_the_outside_check() {
        let mut server = seen(Some(NOW));
        assert!(certificate_wanted(&config(), &server, TvStanding::Ok, NOW));
        server.probe = Some(TvProbe {
            ip: "9.8.7.6".to_string(),
            port: 443,
            ok: false,
            checked_at: NOW,
            failures: 9,
            next_at: NOW + DAY_MS,
        });
        assert!(certificate_wanted(&config(), &server, TvStanding::Ok, NOW));
    }

    /// Fails if: an address goes before the last allowed day is over, or
    /// stays after it.
    #[test]
    fn a_quiet_server_keeps_its_address_for_the_set_days() {
        let cfg = config();
        for (last_seen, stale) in [
            (Some(NOW), false),
            // Another machine's clock a little ahead
            (Some(NOW + 5_000), false),
            (Some(NOW - 7 * DAY_MS), false),
            (Some(NOW - 7 * DAY_MS - 1), true),
            (Some(0), true),
            (None, true),
        ] {
            let server = seen(last_seen);
            assert_eq!(is_stale(&cfg, &server, NOW), stale, "{last_seen:?}");
            assert_eq!(
                address_wanted(&cfg, &server, TvStanding::Ok, NOW),
                !stale,
                "{last_seen:?}"
            );
        }

        // A huge setting means never, not an overflow
        let never = FeaturesTv {
            stale_after_days: u64::MAX,
            ..cfg
        };
        assert!(!is_stale(&never, &seen(Some(0)), NOW));
    }

    /// Fails if: the sweep is held without both conditions, or goes on when
    /// both are met.
    #[test]
    fn the_sweep_is_held_only_when_both_limits_are_passed() {
        let cfg = config();
        assert_eq!((cfg.sweep_hold_min, cfg.sweep_hold_pct), (3, 20));

        for (published, stale, held) in [
            (0, 0, false),
            (100, 0, false),
            // Most of a few, but not more than three
            (3, 3, false),
            (4, 3, false),
            (4, 4, true),
            // Exactly twenty percent, then more
            (20, 4, false),
            (19, 4, true),
            (100, 20, false),
            (100, 21, true),
        ] {
            assert_eq!(
                hold_stale_sweep(&cfg, published, stale),
                held,
                "{stale} of {published}"
            );
        }
    }
}
