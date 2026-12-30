//! Channel slowmode enforcement, shared by every route that creates
//! user-authored messages (`message_send`, `message_roll`).

use std::sync::LazyLock;

use redis_kiss::redis::aio::ConnectionLike;
use redis_kiss::redis::{RedisResult, Script};
use redis_kiss::{get_connection, AsyncCommands};
use revolt_database::events::client::EventV1;
use revolt_database::{Channel, User};
use revolt_models::v0::ChannelSlowmode;
use revolt_permissions::{ChannelPermission, PermissionValue};
use revolt_result::{create_error, Result};

/// Take the slot at `KEYS[1]` for `ARGV[1]` seconds, the channel's current
/// slowmode, unless an earlier message still holds it. Returns `{held, left}`:
/// `{0, 0}` when the slot was free and is now taken, otherwise the wait the
/// holder is under and the seconds left of it.
///
/// The value stored is the wait the slot was taken for, so the time since the
/// message is that wait minus the TTL. When the channel's slowmode was
/// shortened since, the slot is cut down to the new wait counted from the
/// message, and freed if that has passed. A longer slowmode never extends it.
///
/// A value below the TTL comes from a server that stored a bare `1`: when the
/// message was sent is unknown, so the new wait counts from now. The cut is
/// written back, so it is made once and not again on every try.
const CLAIM_LUA: &str = concat!(
    "local current = tonumber(ARGV[1])\n",
    "local left = redis.call('TTL', KEYS[1])\n",
    "if left > 0 then\n",
    "  local held = tonumber(redis.call('GET', KEYS[1])) or 0\n",
    "  if held < left then held = left end\n",
    "  if held <= current then return {held, left} end\n",
    "  left = left - (held - current)\n",
    "  if left > 0 then\n",
    "    redis.call('SET', KEYS[1], current, 'EX', left)\n",
    "    return {current, left}\n",
    "  end\n",
    "end\n",
    "redis.call('SET', KEYS[1], current, 'EX', current)\n",
    "return {0, 0}\n",
);

static CLAIM: LazyLock<Script> = LazyLock::new(|| Script::new(CLAIM_LUA));

/// Take the slowmode slot at `key` for `slowmode` seconds. `None` when it was
/// free, otherwise the wait it is held for and the seconds left.
async fn claim_slot<C: ConnectionLike + Send>(
    conn: &mut C,
    key: &str,
    slowmode: u64,
) -> RedisResult<Option<(u64, u64)>> {
    let (held, left): (u64, u64) = CLAIM.key(key).arg(slowmode).invoke_async(conn).await?;
    Ok((left > 0).then_some((held, left)))
}

/// Enforce slowmode for `user` posting into `channel`. The wait is the
/// channel's slowmode as it is now, not as it was when the last message was
/// sent.
///
/// No-op for users holding `BypassSlowmode`, non-text channels, and
/// channels without slowmode configured. If Redis is unavailable the
/// check is skipped entirely (fail-open, matching historic behaviour).
pub async fn enforce_slowmode(
    user: &User,
    channel: &Channel,
    permissions: &PermissionValue,
) -> Result<()> {
    if !permissions.has_channel_permission(ChannelPermission::BypassSlowmode) {
        if let Channel::TextChannel {
            slowmode: Some(channel_slowmode),
            id: channel_id,
            ..
        } = channel
        {
            if *channel_slowmode > 0 {
                if let Ok(conn) = get_connection().await {
                    let mut conn = conn.into_inner();

                    let slowmode_key = format!("slowmode:{}:{}", user.id, channel_id);

                    let claim = match claim_slot(&mut conn, &slowmode_key, *channel_slowmode).await
                    {
                        Ok(claim) => claim,
                        Err(err) => {
                            log::warn!("slowmode: not enforced, the slot was not read: {err}");
                            return Ok(());
                        }
                    };

                    if let Some((duration, retry_after)) = claim {
                        EventV1::UserSlowmodes {
                            slowmodes: vec![ChannelSlowmode {
                                channel_id: channel_id.to_string(),
                                duration,
                                retry_after,
                            }],
                        }
                        .private(user.id.clone())
                        .await;
                        return Err(create_error!(InSlowmode { retry_after }));
                    }

                    let idx_key = format!("slowmode_idx:{}", user.id);
                    conn.sadd::<_, _, ()>(&idx_key, channel_id.as_str())
                        .await
                        .ok();
                    // Kept as long as the longest wait it lists: a short
                    // slowmode must not drop another channel's long one
                    let idx_left: i64 = conn.ttl(&idx_key).await.unwrap_or(-1);
                    if idx_left < *channel_slowmode as i64 {
                        conn.expire::<_, ()>(&idx_key, *channel_slowmode as usize)
                            .await
                            .ok();
                    }

                    EventV1::UserSlowmodes {
                        slowmodes: vec![ChannelSlowmode {
                            channel_id: channel_id.to_string(),
                            duration: *channel_slowmode,
                            retry_after: *channel_slowmode,
                        }],
                    }
                    .private(user.id.clone())
                    .await;
                }
                // If Redis connection fails, just skip the slowmode check
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::claim_slot;
    use crate::util::test::rt;
    use redis_kiss::{get_connection, AsyncCommands};
    use ulid::Ulid;

    /// Hold a fresh slot as a server would have left it: `value` stored, with
    /// `ttl` seconds left. Answers a claim at `slowmode`, then the value and
    /// TTL the slot has afterwards.
    async fn claim_held(
        value: u64,
        ttl: usize,
        slowmode: u64,
    ) -> (Option<(u64, u64)>, u64, i64) {
        let mut conn = get_connection().await.expect("redis").into_inner();
        let key = format!("slowmode:test:{}", Ulid::new());
        conn.set_ex::<_, _, ()>(&key, value, ttl).await.expect("SETEX");

        let claim = claim_slot(&mut conn, &key, slowmode).await.expect("claim");
        let stored: u64 = conn.get(&key).await.expect("GET");
        let left: i64 = conn.ttl(&key).await.expect("TTL");
        conn.del::<_, ()>(&key).await.expect("DEL");
        (claim, stored, left)
    }

    /// A second or two may pass between the calls
    fn about(actual: i64, expected: i64) -> bool {
        (expected - 2..=expected).contains(&actual)
    }

    #[test]
    fn a_free_slot_is_taken_once() {
        rt().block_on(async {
            let mut conn = get_connection().await.expect("redis").into_inner();
            let key = format!("slowmode:test:{}", Ulid::new());

            assert_eq!(claim_slot(&mut conn, &key, 60).await.unwrap(), None);
            let (held, left) = claim_slot(&mut conn, &key, 60)
                .await
                .unwrap()
                .expect("the slot is held");
            conn.del::<_, ()>(&key).await.unwrap();

            assert_eq!(held, 60);
            assert!(about(left as i64, 60), "{}", left);
        })
    }

    /// A slot that would never run out does not hold anyone
    #[test]
    fn a_slot_without_an_expiry_is_taken() {
        rt().block_on(async {
            let mut conn = get_connection().await.expect("redis").into_inner();
            let key = format!("slowmode:test:{}", Ulid::new());
            conn.set::<_, _, ()>(&key, 21600).await.unwrap();

            let claim = claim_slot(&mut conn, &key, 60).await.unwrap();
            let left: i64 = conn.ttl(&key).await.unwrap();
            conn.del::<_, ()>(&key).await.unwrap();
            assert_eq!(claim, None);
            assert!(about(left, 60), "{}", left);
        })
    }

    /// Six hours, sent five minutes ago, cut to ten minutes: five remain
    #[test]
    fn a_shorter_slowmode_counts_from_the_message() {
        rt().block_on(async {
            let (claim, stored, ttl) = claim_held(21600, 21300, 600).await;
            let (held, left) = claim.expect("still held");
            assert_eq!((held, stored), (600, 600));
            assert!(about(left as i64, 300), "{}", left);
            assert!(about(ttl, 300), "{}", ttl);
        })
    }

    /// Six hours, sent an hour ago, cut to ten minutes: free, and taken again
    /// for the new wait
    #[test]
    fn a_shorter_slowmode_that_has_passed_frees_the_slot() {
        rt().block_on(async {
            let (claim, stored, ttl) = claim_held(21600, 18000, 600).await;
            assert_eq!(claim, None);
            assert_eq!(stored, 600);
            assert!(about(ttl, 600), "{}", ttl);
        })
    }

    #[test]
    fn a_longer_slowmode_does_not_extend_a_wait() {
        rt().block_on(async {
            let (claim, stored, ttl) = claim_held(60, 30, 21600).await;
            let (held, left) = claim.expect("still held");
            assert_eq!((held, stored), (60, 60));
            assert!(about(left as i64, 30), "{}", left);
            assert!(about(ttl, 30), "{}", ttl);
        })
    }

    /// Slots taken before the wait was stored hold `1`
    #[test]
    fn an_old_slot_is_capped_at_the_new_slowmode() {
        rt().block_on(async {
            let (claim, stored, ttl) = claim_held(1, 21300, 600).await;
            let (held, left) = claim.expect("still held");
            assert_eq!((held, stored), (600, 600));
            assert!(about(left as i64, 600), "{}", left);
            assert!(about(ttl, 600), "{}", ttl);

            let (claim, _, ttl) = claim_held(1, 300, 600).await;
            let (_, left) = claim.expect("still held");
            assert!(about(left as i64, 300), "{}", left);
            assert!(about(ttl, 300), "{}", ttl);
        })
    }
}
