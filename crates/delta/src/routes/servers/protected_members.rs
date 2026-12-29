use iso8601_timestamp::Timestamp;
use revolt_database::{Database, ServerSeatRequest, User};
use revolt_models::v0;
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

use super::protected_state::server_as_member;

/// Most seat requests in one answer
const MAX_REQUESTS: usize = 100;

/// # Fetch Protected Server Members
///
/// Who takes up the seats of a Protected server, in which channels, and who
/// is asking for one: the oldest requests first, at most 100. When there are
/// more, `next_requests` is what to send as `after` to get the next ones; the
/// seats are the same in every answer.
///
/// The server owner only. A missing server and one the caller is not in get
/// the same 404; an ordinary server is refused.
#[openapi(tag = "E2EE")]
#[get("/<target>/protected_members?<after>")]
pub async fn fetch_members(
    db: &State<Database>,
    user: User,
    target: String,
    after: Option<String>,
) -> Result<Json<v0::ResponseProtectedServerMembers>> {
    let (server, _) = server_as_member(db, &user, &target).await?;
    if !server.protected_mode {
        return Err(create_error!(InvalidOperation));
    }
    // By id: no permission stands for owning the server
    if user.id != server.owner {
        return Err(create_error!(NotOwner));
    }
    let after = after.as_deref().map(place_of).transpose()?;

    let now = Timestamp::now_utc();
    let slots = db
        .fetch_server_slots(&server.id)
        .await?
        .into_iter()
        .filter(|slot| slot.is_used(now))
        .map(|slot| v0::ProtectedServerSlot {
            user_id: slot.user_id,
            channels: slot.channels,
            cooldown_until: slot.cooldown_until.filter(|until| *until > now),
        })
        .collect();
    // One more than fits says whether there are more
    let mut stored = db
        .fetch_server_seat_requests_after(&server.id, after, MAX_REQUESTS + 1)
        .await?;
    let more = stored.len() > MAX_REQUESTS;
    stored.truncate(MAX_REQUESTS);
    let next_requests = stored.last().filter(|_| more).map(place_after);
    let requests = stored
        .into_iter()
        .map(|request| v0::ProtectedServerSeatRequest {
            user_id: request.user_id,
            at: request.at,
        })
        .collect();

    Ok(Json(v0::ResponseProtectedServerMembers {
        slots,
        requests,
        next_requests,
    }))
}

/// Where a request stands among the others: `{milliseconds since 1970}-{user
/// id}`. It says so itself, so it stays good when that request is gone.
fn place_after(request: &ServerSeatRequest) -> String {
    let at = request.at.duration_since(Timestamp::UNIX_EPOCH);
    format!("{}-{}", at.whole_milliseconds(), request.user_id)
}

/// Read what [`place_after`] wrote
fn place_of(after: &str) -> Result<(i64, &str)> {
    after
        .split_once('-')
        .and_then(|(at, user_id)| Some((at.parse::<i64>().ok()?, user_id)))
        .filter(|(_, user_id)| !user_id.is_empty())
        .ok_or_else(|| {
            create_error!(FailedValidation {
                error: "after is not what an answer named".to_string()
            })
        })
}

#[cfg(test)]
mod tests {
    //! On whichever driver `TEST_DB` names

    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_database::{Database, ServerSeatRequest, ServerSlot};
    use rocket::http::Status;
    use serde_json::json;

    use super::MAX_REQUESTS;
    use crate::routes::servers::protected_state::fixture::{assert_refused, world, Lists, World};
    use crate::util::test::rt;

    /// Store the slot of someone without a seat, cooling until `until`
    async fn put_cooling_slot(world: &World, user_id: &str, until: Timestamp) {
        let mut slot = ServerSlot::new(&world.server.id, user_id);
        slot.cooldown_until = Some(until);
        match world.db() {
            Database::Reference(reference) => {
                reference
                    .server_slots
                    .lock()
                    .await
                    .insert(slot.id.clone(), slot);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<ServerSlot>("server_slots")
                    .insert_one(&slot)
                    .await
                    .expect("the slot");
            }
        }
    }

    /// The owner reads who takes a seat and where, who still takes one after
    /// leaving, and who is asking, the first to ask first.
    ///
    /// Controls: the `is_used` filter dropped (the staff member's old slot is
    /// listed); the requests reversed.
    #[test]
    fn the_owner_reads_the_seats_and_the_requests() {
        rt().block_on(Box::pin(the_owner_reads_the_seats_and_the_requests_case()))
    }

    async fn the_owner_reads_the_seats_and_the_requests_case() {
        let world = world(Lists::First).await;
        // Whole milliseconds, as Mongo stores them
        let now = Timestamp::UNIX_EPOCH
            .checked_add(Duration::milliseconds(
                Timestamp::now_utc()
                    .duration_since(Timestamp::UNIX_EPOCH)
                    .whole_milliseconds() as i64,
            ))
            .expect("now");
        let later = now.checked_add(Duration::days(3)).expect("later");
        let before = now.checked_sub(Duration::days(3)).expect("before");
        put_cooling_slot(&world, &world.stranger.user.id, later).await;
        put_cooling_slot(&world, &world.staff.user.id, before).await;
        for (person, at) in [(&world.staff, now), (&world.member, before)] {
            world
                .db()
                .put_server_seat_request(&world.server.id, &person.user.id, at)
                .await
                .expect("a request");
        }

        let (status, answer) = world.get(&world.owner, "protected_members").await;
        assert_eq!(status, Status::Ok, "{:?}", answer);
        let slots = answer["slots"].as_array().expect("slots");
        let of = |user_id: &str| slots.iter().find(|slot| slot["user_id"] == user_id);
        assert_eq!(slots.len(), 3, "{}", answer);
        assert_eq!(
            of(&world.seated.user.id),
            Some(&json!({
                "user_id": world.seated.user.id,
                "channels": [world.shown.id()],
            }))
        );
        assert_eq!(
            of(&world.stranger.user.id),
            Some(&json!({
                "user_id": world.stranger.user.id,
                "channels": [],
                "cooldown_until": later,
            }))
        );
        let owner = of(&world.owner.user.id).expect("the owner's seat");
        assert_eq!(owner["channels"].as_array().map(Vec::len), Some(3));

        assert_eq!(
            answer["requests"],
            json!([
                { "user_id": world.member.user.id, "at": before },
                { "user_id": world.staff.user.id, "at": now },
            ])
        );
        assert!(answer.get("next_requests").is_none(), "{}", answer);
    }

    /// The owner reaches every request, page by page and each once, also when
    /// many were made at the same moment and when the one a page ended with is
    /// gone. With as many as fit there is no next page.
    ///
    /// Controls: `MAX_REQUESTS` asked for instead of one more (no next page);
    /// `after` not handed to the driver (the first page again); only the time
    /// compared in either driver (those of the same moment are left out);
    /// `>=` instead of `>` for `more` (a next page after 100 requests).
    #[test]
    fn the_owner_reaches_every_request() {
        rt().block_on(Box::pin(the_owner_reaches_every_request_case()))
    }

    async fn the_owner_reaches_every_request_case() {
        let world = world(Lists::First).await;
        let ids: Vec<String> = (0..=2 * MAX_REQUESTS)
            .map(|n| format!("01USER{:03}", n))
            .collect();
        for (n, user_id) in ids.iter().enumerate() {
            let request = ServerSeatRequest {
                id: format!("{}:{}", world.server.id, user_id),
                server_id: world.server.id.clone(),
                user_id: user_id.clone(),
                // Forty at each moment, so that a page ends among them
                at: Timestamp::UNIX_EPOCH
                    .checked_add(Duration::days(20_000 + n as i64 / 40))
                    .expect("a time"),
            };
            match world.db() {
                Database::Reference(reference) => {
                    reference
                        .server_seat_requests
                        .lock()
                        .await
                        .insert(request.id.clone(), request);
                }
                Database::MongoDb(mongo) => {
                    mongo
                        .col::<ServerSeatRequest>("server_seat_requests")
                        .insert_one(&request)
                        .await
                        .expect("the request");
                }
            }
            if n + 1 == MAX_REQUESTS {
                let (_, answer) = world.get(&world.owner, "protected_members").await;
                assert!(answer.get("next_requests").is_none(), "{}", answer);
            }
        }

        let mut route = "protected_members".to_string();
        let mut reached = Vec::new();
        for expected in [MAX_REQUESTS, MAX_REQUESTS, 1] {
            let (status, answer) = world.get(&world.owner, &route).await;
            assert_eq!(status, Status::Ok, "{:?}", answer);
            let page: Vec<String> = answer["requests"]
                .as_array()
                .expect("requests")
                .iter()
                .map(|request| request["user_id"].as_str().expect("an id").to_string())
                .collect();
            assert_eq!(page.len(), expected);
            assert_eq!(answer["slots"].as_array().map(Vec::len), Some(2));

            let last = page.last().expect("a request").clone();
            world
                .db()
                .delete_server_seat_requests(&last, Some(&world.server.id))
                .await
                .expect("answered meanwhile");
            reached.extend(page);
            match answer["next_requests"].as_str() {
                Some(next) => route = format!("protected_members?after={}", next),
                None => assert_eq!(expected, 1, "{}", answer),
            }
        }
        assert_eq!(reached, ids);

        for after in ["", "1", "x-01USER000", "1-"] {
            let route = format!("protected_members?after={}", after);
            let answer = world.get(&world.owner, &route).await;
            assert_refused(&answer, "FailedValidation", after);
        }
    }
}
