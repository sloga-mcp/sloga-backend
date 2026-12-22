//! Whether the public address of a server should be in DNS
//!
//! Pure rules; the worker that keeps DNS in step applies them.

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
        let wanted = |cfg: &FeaturesTv, server: &TvServer, standing| {
            address_wanted(cfg, server, standing, NOW)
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
