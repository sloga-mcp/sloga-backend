//! How much of Sloga TV an account may use

use revolt_database::User;
use revolt_models::v0::TvLimits;

/// The limits of this account; an absent number means unlimited
///
/// The one place that decides. Everything that enforces or shows a limit asks
/// here.
pub fn limits_for(_user: &User) -> TvLimits {
    TvLimits {
        servers: None,
        people: None,
        streams: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fails if: an account is limited.
    #[test]
    fn everything_is_unlimited() {
        assert_eq!(
            limits_for(&crate::testing::user("01USER")),
            TvLimits::default()
        );
    }
}
