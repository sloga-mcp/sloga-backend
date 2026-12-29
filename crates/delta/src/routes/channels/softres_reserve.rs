use std::collections::HashMap;

use revolt_config::config;
use revolt_database::events::client::EventV1;
use revolt_database::util::e2ee_only;
use revolt_database::util::permissions::DatabasePermissionQuery;
use revolt_database::util::reference::Reference;
use revolt_database::{Channel, Database, Session, SoftResReserveRow, SoftResSheet, User};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission, PermissionValue};
use revolt_result::{create_error, Result};
use rocket::serde::json::Json;
use rocket::State;
use validator::Validate;

use crate::util::polls::now_ms;
use crate::util::softres::{can_see_full, validate_reserve_items};

/// Resolve the sheet after the usual channel permission gate, rejecting
/// locked sheets (manual lock, event-cancel lock, or the snapshotted
/// `locks_at` instant having passed — a pure compare, no event fetch).
/// The channel is handed back for the checks that depend on it.
async fn resolve_open_sheet(
    db: &Database,
    target: &Reference<'_>,
    sheet_id: &str,
    user: &User,
) -> Result<(SoftResSheet, PermissionValue, Channel)> {
    let channel = target.as_channel(db).await?;

    let permission_channel = channel.permission_target(db).await?.into_owned();
    let mut query = DatabasePermissionQuery::new(db, user).channel(&permission_channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::ViewChannel)?;

    // A voice channel without a text chat holds no sheet to reserve on.
    permission_channel.refuse_no_text()?;

    // A reserve row is server-validated plaintext, so a protected channel
    // (or a thread under one) takes no row and no retraction (design 7.4
    // "S4"); protect locks the open sheets itself. After the ViewChannel
    // check, so a non-viewer gets the pre-S4 answer (decision 18), and
    // before the sheet is read or a row is written.
    if channel.is_protected() || permission_channel.is_protected() {
        return Err(create_error!(ChannelProtected));
    }

    let sheet = db.fetch_sheet(sheet_id).await?;
    if sheet.channel != channel.id() {
        return Err(create_error!(NotFound));
    }

    if sheet.is_locked_now(now_ms()) {
        return Err(create_error!(SoftResLocked));
    }

    Ok((sheet, permissions, channel))
}

/// Publish `SoftresReserveUpdate` for a row change. For hidden sheets the
/// row AND the per-item count deltas are omitted — aggregate item counts
/// are exactly the signal `hidden` hides, and the channel topic has one
/// audience; leaders refetch over REST. For visible sheets only the
/// CHANGED items' new absolute counts are sent (the client merges).
async fn publish_reserve_update(
    db: &Database,
    sheet: &SoftResSheet,
    changed_items: &[u32],
    reserve: Option<v0::SoftResReserve>,
    removed_user: Option<String>,
) -> Result<Vec<SoftResReserveRow>> {
    let rows = db.fetch_reserves_for_sheet(&sheet.id).await?;

    let (changed_item_counts, reserve, removed_user) = if sheet.hidden {
        // Hidden sheets broadcast the total ONLY — the row, the per-item
        // deltas, and even the retracting user's id are all part of the
        // reserve set `hidden` conceals.
        (HashMap::new(), None, None)
    } else {
        let counts = SoftResSheet::item_counts_of(&rows);
        let mut changed: HashMap<String, u32> = HashMap::new();
        for item in changed_items {
            let key = item.to_string();
            changed.insert(key.clone(), counts.get(&key).copied().unwrap_or(0));
        }
        (changed, reserve, removed_user)
    };

    EventV1::SoftresReserveUpdate {
        id: sheet.id.clone(),
        channel_id: sheet.channel.clone(),
        message_id: sheet.message.clone(),
        total_reserves: rows.len() as i64,
        changed_item_counts,
        reserve,
        removed_user,
    }
    .p(sheet.channel.clone())
    .await;

    Ok(rows)
}

/// Restore a reserve row to its pre-request state (compensation for the
/// check-then-write races: per-item cap overflow and a lock landing
/// between the open check and the write).
///
/// If the restore itself errors, the over-cap/post-lock row persists
/// while the client sees the rejection — an accepted residual (plan
/// Risks): storage self-heals on the raider's next write and the leader
/// can evict by lock+export inspection; there is no compensation for the
/// compensator.
async fn restore_previous(
    db: &Database,
    sheet: &SoftResSheet,
    user_id: &str,
    previous: &Option<SoftResReserveRow>,
) -> Result<()> {
    match previous {
        Some(row) => {
            db.upsert_reserve(row).await?;
        }
        None => {
            db.remove_reserve(&sheet.id, user_id).await?;
        }
    }
    Ok(())
}

/// # Set Soft Reserve
///
/// Sets (or replaces) the calling user's reservation row on a sheet.
#[openapi(tag = "Soft Reserves")]
#[put("/<target>/softres/<sheet_id>/reserve", data = "<data>")]
pub async fn softres_reserve(
    db: &State<Database>,
    user: User,
    session: Option<Session>,
    target: Reference<'_>,
    sheet_id: String,
    data: Json<v0::DataSoftResReserve>,
) -> Result<Json<v0::SoftRes>> {
    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    let (sheet, permissions, channel) = resolve_open_sheet(db, &target, &sheet_id, &user).await?;

    // A reserve row carries a character name and a note, plain text that an
    // encrypted-only account or group never takes. Refused right after the
    // channel, permission and sheet checks, before the row is validated or
    // written. A direct message marked encrypted takes a row only from a
    // session bound to one of the author's devices (a bot has no session).
    let e2ee_config = config().await.features.e2ee.clone();
    e2ee_only::plain_write_allowed(db, &e2ee_config, &user, &channel, None, session.as_ref())
        .await?;

    // Character names are letters-only (WoW name rules — a free charset
    // buys nothing and hurts addon-import robustness).
    if !data.character_name.chars().all(char::is_alphabetic) {
        return Err(create_error!(InvalidProperty));
    }

    // The class must exist in the sheet's edition (Death Knights are
    // Wrath-only).
    if !data.class.valid_in_edition(&sheet.edition) {
        return Err(create_error!(InvalidProperty));
    }

    // Item count against the per-sheet setting (the DTO only enforces the
    // global ceiling).
    if data.items.is_empty() || data.items.len() > sheet.reserves_per_user as usize {
        return Err(create_error!(InvalidProperty));
    }

    validate_reserve_items(&sheet, &data.items, &data.class)?;

    // Per-item cap: copies held by others + the incoming row's own copies
    // must fit. Check-then-write with post-write recount compensation —
    // the check and the write are not atomic.
    if let Some(cap) = sheet.per_item_cap {
        let mut distinct: Vec<u32> = data.items.clone();
        distinct.sort_unstable();
        distinct.dedup();
        for item in &distinct {
            let own = data.items.iter().filter(|i| **i == *item).count() as u32;
            let others = db
                .count_item_reservations(&sheet.id, *item, &user.id)
                .await?;
            if others + own > cap as u32 {
                return Err(create_error!(SoftResItemCapReached));
            }
        }
    }

    let row = SoftResReserveRow {
        id: SoftResSheet::reserve_key(&sheet.id, &user.id),
        sheet: sheet.id.clone(),
        user: user.id.clone(),
        channel: sheet.channel.clone(),
        character_name: data.character_name,
        class: data.class,
        items: data.items.clone(),
        note: data.note,
        plus_ones: 0,
        edited_at: now_ms(),
    };

    let previous = db.upsert_reserve(&row).await?;

    // Post-write cap recount: concurrent writes can all pass the eager
    // check. If this write pushed an item over the cap, restore the
    // previous row and reject (storage self-heals; the poll
    // after-close-compensation precedent).
    if let Some(cap) = sheet.per_item_cap {
        let mut distinct: Vec<u32> = data.items.clone();
        distinct.sort_unstable();
        distinct.dedup();
        for item in &distinct {
            let own = data.items.iter().filter(|i| **i == *item).count() as u32;
            let others = db
                .count_item_reservations(&sheet.id, *item, &user.id)
                .await?;
            if others + own > cap as u32 {
                restore_previous(db, &sheet, &user.id, &previous).await?;
                return Err(create_error!(SoftResItemCapReached));
            }
        }
    }

    // Post-write lock re-check: a lock (manual or event-cancel) can land
    // between the open check and the write. A row slipping in after the
    // lock would silently change what the leader exports — restore and
    // reject instead.
    let fresh = match db.fetch_sheet(&sheet.id).await {
        Ok(fresh) => fresh,
        Err(error) => {
            // The sheet was cascade-deleted between the open check and
            // this re-read (message/channel deletion) — the row just
            // written is permanent garbage nothing else will sweep, so
            // remove it before failing.
            let _ = db.remove_reserve(&sheet.id, &user.id).await;
            return Err(error);
        }
    };
    if fresh.is_locked_now(now_ms()) {
        restore_previous(db, &sheet, &user.id, &previous).await?;
        return Err(create_error!(SoftResLocked));
    }

    // Changed items: everything in the previous row plus everything in
    // the new one (overlaps collapse — absolute counts are sent).
    let mut changed: Vec<u32> = previous
        .as_ref()
        .map(|row| row.items.clone())
        .unwrap_or_default();
    changed.extend(&data.items);
    changed.sort_unstable();
    changed.dedup();

    let rows = publish_reserve_update(
        db,
        &sheet,
        &changed,
        Some(row.clone().into_model()),
        None,
    )
    .await?;

    let include_full = can_see_full(&sheet, &user.id, &permissions);
    Ok(Json(sheet.into_model(include_full, rows, &user.id, now_ms())))
}

/// # Retract Soft Reserve
///
/// Removes the calling user's reservation row from a sheet.
#[openapi(tag = "Soft Reserves")]
#[delete("/<target>/softres/<sheet_id>/reserve")]
pub async fn softres_unreserve(
    db: &State<Database>,
    user: User,
    target: Reference<'_>,
    sheet_id: String,
) -> Result<Json<v0::SoftRes>> {
    // A retraction only removes the caller's own row, so it carries no
    // plain content and stays allowed in an encrypted-only conversation.
    let (sheet, permissions, _) = resolve_open_sheet(db, &target, &sheet_id, &user).await?;

    let previous = db.remove_reserve(&sheet.id, &user.id).await?;

    let rows = if let Some(removed) = &previous {
        // Post-write lock re-check, mirroring the set path: a retraction
        // racing the lock would change what the leader exports.
        let fresh = db.fetch_sheet(&sheet.id).await?;
        if fresh.is_locked_now(now_ms()) {
            db.upsert_reserve(removed).await?;
            return Err(create_error!(SoftResLocked));
        }

        let mut changed = removed.items.clone();
        changed.sort_unstable();
        changed.dedup();

        publish_reserve_update(db, &sheet, &changed, None, Some(user.id.clone())).await?
    } else {
        db.fetch_reserves_for_sheet(&sheet.id).await?
    };

    let include_full = can_see_full(&sheet, &user.id, &permissions);
    Ok(Json(sheet.into_model(include_full, rows, &user.id, now_ms())))
}

#[cfg(test)]
pub mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::Member;
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Method, Status};
    use serde_json::json;

    use super::super::message_send::test::{
        assert_accepted, assert_encryption_required, e2ee_dm, e2ee_request, set_e2ee_only,
    };

    pub async fn create_sheet(
        harness: &TestHarness,
        session_token: &str,
        channel_id: &str,
        body: serde_json::Value,
    ) -> v0::Message {
        let response = harness
            .client
            .post(format!("/channels/{channel_id}/softres"))
            .header(Header::new("x-session-token", session_token.to_string()))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        response.into_json().await.expect("`Message`")
    }

    #[test]
    fn reserve_replace_and_retract() {
        crate::util::test::rt().block_on(reserve_replace_and_retract_case())
    }

    async fn reserve_replace_and_retract_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let message = create_sheet(
            &harness,
            &session.token,
            channel.id(),
            json!({
                "title": "Sunday MC",
                "edition": "classic",
                "raids": ["mc"],
                "reserves_per_user": 2
            }),
        )
        .await;
        let sheet_id = message.softres.expect("softres").id;

        // Reserve two items (Eye of Sulfuras + a Garr binding)
        let response = harness
            .client
            .put(format!(
                "/channels/{}/softres/{}/reserve",
                channel.id(),
                sheet_id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "character_name": "Leeroy",
                    "class": "paladin",
                    "items": [17204, 18563]
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let state: v0::SoftRes = response.into_json().await.expect("`SoftRes`");
        assert_eq!(state.total_reserves, 1);
        let mine = state.my_reserve.expect("own row");
        assert_eq!(mine.items, vec![17204, 18563]);
        assert_eq!(mine.character_name, "Leeroy");
        let counts = state.item_counts.expect("visible sheet");
        assert_eq!(counts.get("17204"), Some(&1));

        // Replace with a single different item — the row is replaced, not
        // appended.
        let response = harness
            .client
            .put(format!(
                "/channels/{}/softres/{}/reserve",
                channel.id(),
                sheet_id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({
                    "character_name": "Leeroy",
                    "class": "paladin",
                    "items": [18564]
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let state: v0::SoftRes = response.into_json().await.expect("`SoftRes`");
        assert_eq!(state.total_reserves, 1);
        let counts = state.item_counts.expect("visible sheet");
        assert_eq!(counts.get("17204"), None);
        assert_eq!(counts.get("18564"), Some(&1));

        // Retract
        let response = harness
            .client
            .delete(format!(
                "/channels/{}/softres/{}/reserve",
                channel.id(),
                sheet_id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let state: v0::SoftRes = response.into_json().await.expect("`SoftRes`");
        assert_eq!(state.total_reserves, 0);
        assert!(state.my_reserve.is_none());
    }

    #[test]
    fn reserve_validation_rejects_bad_rows() {
        crate::util::test::rt().block_on(reserve_validation_rejects_bad_rows_case())
    }

    async fn reserve_validation_rejects_bad_rows_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        let channel = harness.new_channel(&server).await;

        let message = create_sheet(
            &harness,
            &session.token,
            channel.id(),
            json!({
                "title": "Sunday MC",
                "edition": "classic",
                "raids": ["mc"],
                "reserves_per_user": 1,
                "class_restriction": true,
                "hard_reserves": [
                    { "item_id": 17204, "reserved_for": "Guild bank" }
                ]
            }),
        )
        .await;
        let sheet_id = message.softres.expect("softres").id;

        for body in [
            // Item not in the raid (Warglaive in MC)
            json!({ "character_name": "Leeroy", "class": "paladin", "items": [32837] }),
            // Hard-reserved item
            json!({ "character_name": "Leeroy", "class": "paladin", "items": [17204] }),
            // Death Knight on a classic sheet
            json!({ "character_name": "Arthas", "class": "deathknight", "items": [18563] }),
            // Too many items for the sheet setting
            json!({ "character_name": "Leeroy", "class": "paladin", "items": [18563, 18564] }),
            // Empty items
            json!({ "character_name": "Leeroy", "class": "paladin", "items": [] }),
            // Non-letter character name
            json!({ "character_name": "L33roy", "class": "paladin", "items": [18563] }),
            // Name too short
            json!({ "character_name": "L", "class": "paladin", "items": [18563] }),
        ] {
            let response = harness
                .client
                .put(format!(
                    "/channels/{}/softres/{}/reserve",
                    channel.id(),
                    sheet_id
                ))
                .header(Header::new("x-session-token", session.token.to_string()))
                .header(ContentType::JSON)
                .body(body.to_string())
                .dispatch()
                .await;
            assert_ne!(response.status(), Status::Ok, "row should be rejected: {body}");
        }
    }

    #[test]
    fn per_item_cap_blocks_the_overflowing_reserve() {
        crate::util::test::rt().block_on(per_item_cap_blocks_the_overflowing_reserve_case())
    }

    async fn per_item_cap_blocks_the_overflowing_reserve_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (_, other_session, other_user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        Member::create(&harness.db, &server, &other_user, None)
            .await
            .expect("member");
        let channel = harness.new_channel(&server).await;

        let message = create_sheet(
            &harness,
            &session.token,
            channel.id(),
            json!({
                "title": "Capped",
                "edition": "classic",
                "raids": ["mc"],
                "per_item_cap": 1
            }),
        )
        .await;
        let sheet_id = message.softres.expect("softres").id;

        // First reserve takes the only slot for the item
        let response = harness
            .client
            .put(format!(
                "/channels/{}/softres/{}/reserve",
                channel.id(),
                sheet_id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({ "character_name": "Leeroy", "class": "paladin", "items": [17204] })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        // Second raider hits the cap
        let response = harness
            .client
            .put(format!(
                "/channels/{}/softres/{}/reserve",
                channel.id(),
                sheet_id
            ))
            .header(Header::new(
                "x-session-token",
                other_session.token.to_string(),
            ))
            .header(ContentType::JSON)
            .body(
                json!({ "character_name": "Jenkins", "class": "mage", "items": [17204] })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Conflict);

        // A different item is fine
        let response = harness
            .client
            .put(format!(
                "/channels/{}/softres/{}/reserve",
                channel.id(),
                sheet_id
            ))
            .header(Header::new(
                "x-session-token",
                other_session.token.to_string(),
            ))
            .header(ContentType::JSON)
            .body(
                json!({ "character_name": "Jenkins", "class": "mage", "items": [18563] })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        // Replacing one's own row does not collide with one's own copies
        let response = harness
            .client
            .put(format!(
                "/channels/{}/softres/{}/reserve",
                channel.id(),
                sheet_id
            ))
            .header(Header::new("x-session-token", session.token.to_string()))
            .header(ContentType::JSON)
            .body(
                json!({ "character_name": "Leeroy", "class": "paladin", "items": [17204] })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
    }

    #[test]
    fn hidden_sheet_gates_reserves_but_not_own_row() {
        crate::util::test::rt().block_on(hidden_sheet_gates_reserves_but_not_own_row_case())
    }

    async fn hidden_sheet_gates_reserves_but_not_own_row_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (_, other_session, other_user) = harness.new_user().await;
        let (server, _) = harness.new_server(&user).await;
        Member::create(&harness.db, &server, &other_user, None)
            .await
            .expect("member");
        let channel = harness.new_channel(&server).await;

        let message = create_sheet(
            &harness,
            &session.token,
            channel.id(),
            json!({
                "title": "Hidden",
                "edition": "classic",
                "raids": ["mc"],
                "hidden": true
            }),
        )
        .await;
        let sheet_id = message.softres.expect("softres").id;

        // The non-creator reserves — response must not leak the sheet's
        // rows or aggregates, but must include their own row.
        let response = harness
            .client
            .put(format!(
                "/channels/{}/softres/{}/reserve",
                channel.id(),
                sheet_id
            ))
            .header(Header::new(
                "x-session-token",
                other_session.token.to_string(),
            ))
            .header(ContentType::JSON)
            .body(
                json!({ "character_name": "Jenkins", "class": "mage", "items": [17204] })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let state: v0::SoftRes = response.into_json().await.expect("`SoftRes`");
        assert!(state.reserves.is_none(), "hidden sheet leaked rows");
        assert!(state.item_counts.is_none(), "hidden sheet leaked counts");
        assert_eq!(state.total_reserves, 1);
        assert!(state.my_reserve.is_some(), "own row must always be visible");

        // The creator sees everything
        let response = harness
            .client
            .get(format!("/channels/{}/softres/{}", channel.id(), sheet_id))
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let state: v0::SoftRes = response.into_json().await.expect("`SoftRes`");
        assert!(state.reserves.is_some(), "creator sees rows");
        assert!(state.item_counts.is_some(), "creator sees counts");
        assert_eq!(user.id, user.id);
    }

    /// A reserve on a sheet in a direct message with an encrypted-only side
    /// is refused and stores no row; retracting stays allowed. Control:
    /// with the flags lifted the same reserve is stored.
    #[test]
    fn e2ee_only_reserve_refused_without_side_effects() {
        crate::util::test::rt().block_on(Box::pin(
            e2ee_only_reserve_refused_without_side_effects_case(),
        ))
    }

    async fn e2ee_only_reserve_refused_without_side_effects_case() {
        let harness = TestHarness::new().await;
        let (author_session, mut author, peer_session, mut peer, dm) = e2ee_dm(&harness).await;
        let message = create_sheet(
            &harness,
            &author_session.token,
            dm.id(),
            json!({ "title": "Sunday MC", "edition": "classic", "raids": ["mc"] }),
        )
        .await;
        let sheet_id = message.softres.expect("softres").id;
        let path = format!("/channels/{}/softres/{}/reserve", dm.id(), sheet_id);
        let row = json!({ "character_name": "Leeroy", "class": "paladin", "items": [17204] });

        set_e2ee_only(&harness, &mut author, true).await;
        let answer = e2ee_request(&harness, Method::Put, &path, &author_session, Some(&row)).await;
        assert_encryption_required(&answer, "sender", "an encrypted-only author");

        // Retracting writes nothing plain
        let answer = e2ee_request(&harness, Method::Delete, &path, &author_session, None).await;
        assert_accepted(&answer, "a retraction");

        set_e2ee_only(&harness, &mut author, false).await;
        set_e2ee_only(&harness, &mut peer, true).await;
        let answer = e2ee_request(&harness, Method::Put, &path, &author_session, Some(&row)).await;
        assert_encryption_required(&answer, "recipient", "an encrypted-only peer");
        let answer = e2ee_request(
            &harness,
            Method::Put,
            &path,
            &peer_session,
            Some(&json!({ "character_name": "Jenkins", "class": "mage", "items": [18563] })),
        )
        .await;
        assert_encryption_required(&answer, "sender", "the encrypted-only peer");

        let rows = harness
            .db
            .fetch_reserves_for_sheet(&sheet_id)
            .await
            .expect("reserves");
        assert!(
            rows.is_empty(),
            "a refused reserve stored a row: {}",
            rows.len()
        );

        // Control: no flags, the same reserve
        set_e2ee_only(&harness, &mut peer, false).await;
        let answer = e2ee_request(&harness, Method::Put, &path, &author_session, Some(&row)).await;
        assert_accepted(&answer, "no flags");
        assert_eq!(answer.1["total_reserves"], 1, "{}", answer.1);
    }

    /// With `only_enforced = false` the same reserves are stored
    #[test]
    fn e2ee_only_reserve_allowed_when_not_enforced() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee.only_enforced = false;
            })
            .await;
            Box::pin(e2ee_only_reserve_allowed_when_not_enforced_case()).await
        })
    }

    async fn e2ee_only_reserve_allowed_when_not_enforced_case() {
        assert!(
            !revolt_config::config().await.features.e2ee.only_enforced,
            "precondition: the refusals are switched off"
        );

        let harness = TestHarness::new().await;
        let (author_session, mut author, peer_session, mut peer, dm) = e2ee_dm(&harness).await;
        let message = create_sheet(
            &harness,
            &author_session.token,
            dm.id(),
            json!({ "title": "Sunday MC", "edition": "classic", "raids": ["mc"] }),
        )
        .await;
        let sheet_id = message.softres.expect("softres").id;
        let path = format!("/channels/{}/softres/{}/reserve", dm.id(), sheet_id);
        set_e2ee_only(&harness, &mut author, true).await;
        set_e2ee_only(&harness, &mut peer, true).await;

        for (session, row, case) in [
            (
                &author_session,
                json!({ "character_name": "Leeroy", "class": "paladin", "items": [17204] }),
                "an encrypted-only author and peer",
            ),
            (
                &peer_session,
                json!({ "character_name": "Jenkins", "class": "mage", "items": [18563] }),
                "the encrypted-only peer",
            ),
        ] {
            let answer = e2ee_request(&harness, Method::Put, &path, session, Some(&row)).await;
            assert_accepted(&answer, case);
        }

        let rows = harness
            .db
            .fetch_reserves_for_sheet(&sheet_id)
            .await
            .expect("reserves");
        assert_eq!(rows.len(), 2);
    }
}

/// Protected channels (S4): a protected channel takes no reserve row
#[cfg(test)]
mod protected_test {
    use rocket::http::{Method, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use crate::routes::channels::softres_fetch::protected_fixture::{
        assert_refused, new_sheet, request, reserved_items, thread_under, world, World,
        SEEDED_ITEMS,
    };

    async fn reserve(world: &World, channel_id: &str, sheet_id: &str) -> (Status, Value) {
        request(
            &world.harness,
            &world.member_session,
            Method::Put,
            format!("/channels/{channel_id}/softres/{sheet_id}/reserve"),
            Some(json!({
                "character_name": "Jenkins",
                "class": "paladin",
                "items": [18563]
            })),
        )
        .await
    }

    async fn unreserve(world: &World, channel_id: &str, sheet_id: &str) -> (Status, Value) {
        request(
            &world.harness,
            &world.member_session,
            Method::Delete,
            format!("/channels/{channel_id}/softres/{sheet_id}/reserve"),
            None,
        )
        .await
    }

    /// Design 7.4 "S4": a reserve and a retraction on an open sheet of a
    /// protected channel answer `ChannelProtected` and leave the member's
    /// row as it was; the same reserve and retraction on the ordinary
    /// channel's sheet still land
    #[test]
    fn a_protected_channel_refuses_a_reserve_and_a_retraction() {
        crate::util::test::rt().block_on(Box::pin(
            a_protected_channel_refuses_a_reserve_and_a_retraction_case(),
        ))
    }

    async fn a_protected_channel_refuses_a_reserve_and_a_retraction_case() {
        let w = world().await;
        let channel_id = w.protected.channel.id();

        assert_refused(
            &reserve(&w, channel_id, &w.sheet.id).await,
            Status::BadRequest,
            "ChannelProtected",
            "a reserve",
        );
        assert_refused(
            &unreserve(&w, channel_id, &w.sheet.id).await,
            Status::BadRequest,
            "ChannelProtected",
            "a retraction",
        );
        assert_eq!(
            reserved_items(&w, &w.sheet.id, &w.member.id).await,
            Some(SEEDED_ITEMS.to_vec()),
            "the reserve row"
        );

        let ordinary = reserve(&w, w.ordinary.id(), &w.ordinary_sheet.id).await;
        assert_eq!(ordinary.0, Status::Ok, "ordinary: {}", ordinary.1);
        assert_eq!(
            reserved_items(&w, &w.ordinary_sheet.id, &w.member.id).await,
            Some(vec![18563])
        );
        let ordinary = unreserve(&w, w.ordinary.id(), &w.ordinary_sheet.id).await;
        assert_eq!(ordinary.0, Status::Ok, "ordinary: {}", ordinary.1);
        assert_eq!(
            reserved_items(&w, &w.ordinary_sheet.id, &w.member.id).await,
            None
        );
    }

    /// A thread is judged by its parent (#182): a thread under the
    /// protected channel refuses a reserve, one under the ordinary channel
    /// takes it
    #[test]
    fn a_thread_under_a_protected_parent_refuses_a_reserve() {
        crate::util::test::rt().block_on(Box::pin(
            a_thread_under_a_protected_parent_refuses_a_reserve_case(),
        ))
    }

    async fn a_thread_under_a_protected_parent_refuses_a_reserve_case() {
        let w = world().await;
        let server_id = &w.protected.server.id;
        let mut sheets = Vec::new();
        for parent in [&w.protected.channel, &w.ordinary] {
            let thread = thread_under(parent, server_id, &w.owner);
            w.harness.db.insert_channel(&thread).await.expect("thread");
            let sheet = new_sheet(
                &w.harness,
                &thread,
                server_id,
                &w.owner,
                &w.owner,
                &Ulid::new().to_string(),
            )
            .await;
            sheets.push((thread, sheet));
        }

        let (thread, sheet) = &sheets[0];
        assert_refused(
            &reserve(&w, thread.id(), &sheet.id).await,
            Status::BadRequest,
            "ChannelProtected",
            "a thread under a protected parent",
        );
        assert_eq!(
            reserved_items(&w, &sheet.id, &w.member.id).await,
            None,
            "the reserve row"
        );

        let (thread, sheet) = &sheets[1];
        let ordinary = reserve(&w, thread.id(), &sheet.id).await;
        assert_eq!(ordinary.0, Status::Ok, "ordinary thread: {}", ordinary.1);
        assert_eq!(
            reserved_items(&w, &sheet.id, &w.member.id).await,
            Some(vec![18563])
        );
    }
}

/// Passkey-first Part 2: a sheet in a direct message carrying the encrypted
/// mark takes a reserve row only from a session bound to one of the
/// author's devices, while `[features.e2ee] dm_mark` is on
#[cfg(test)]
mod passkey_first_dm_mark_tests {
    use revolt_config::config;
    use rocket::http::Method;
    use serde_json::json;

    use super::super::message_send::test::{
        assert_accepted, assert_encryption_required, e2ee_dm, e2ee_request,
    };
    use super::super::poll_create::passkey_first_dm_mark_tests::{
        bind_author, dm_mark_on, mark_with_unbound_author,
    };
    use super::test::create_sheet;
    use crate::util::test::TestHarness;

    /// With the switch on, a reserve from a session that is not bound to
    /// any of the author's devices is refused with `dm` and stores no row.
    /// Control: the same reserve from a bound session is stored.
    ///
    /// Killing controls: the mark rule absent from `plain_write_allowed`
    /// (the refusal fails), or the route passing `None` for the session
    /// (the bound control is refused too).
    #[test]
    fn reserve_in_a_marked_dm_needs_a_bound_session() {
        crate::util::test::rt().block_on(async {
            dm_mark_on().await;
            Box::pin(reserve_in_a_marked_dm_needs_a_bound_session_case()).await
        })
    }

    async fn reserve_in_a_marked_dm_needs_a_bound_session_case() {
        let harness = TestHarness::new().await;
        let (author_session, author, _, _, dm) = e2ee_dm(&harness).await;
        // Created while the conversation is not marked yet
        let message = create_sheet(
            &harness,
            &author_session.token,
            dm.id(),
            json!({ "title": "Sunday MC", "edition": "classic", "raids": ["mc"] }),
        )
        .await;
        let sheet_id = message.softres.expect("softres").id;
        mark_with_unbound_author(&harness, &author, &dm).await;
        let path = format!("/channels/{}/softres/{}/reserve", dm.id(), sheet_id);
        let row = json!({ "character_name": "Leeroy", "class": "paladin", "items": [17204] });

        let answer = e2ee_request(&harness, Method::Put, &path, &author_session, Some(&row)).await;
        assert_encryption_required(&answer, "dm", "an unbound session in a marked DM");
        let rows = harness
            .db
            .fetch_reserves_for_sheet(&sheet_id)
            .await
            .expect("reserves");
        assert!(
            rows.is_empty(),
            "a refused reserve stored a row: {}",
            rows.len()
        );

        bind_author(&harness, &author, &author_session).await;
        let answer = e2ee_request(&harness, Method::Put, &path, &author_session, Some(&row)).await;
        assert_accepted(&answer, "a bound session");
        assert_eq!(answer.1["total_reserves"], 1, "{}", answer.1);
    }

    /// With the switch off (the default) the stored mark refuses nothing:
    /// the same unbound reserve is stored
    #[test]
    fn reserve_in_a_marked_dm_with_the_switch_off() {
        crate::util::test::rt()
            .block_on(Box::pin(reserve_in_a_marked_dm_with_the_switch_off_case()))
    }

    async fn reserve_in_a_marked_dm_with_the_switch_off_case() {
        assert!(
            !config().await.features.e2ee.dm_mark,
            "precondition: dm_mark off"
        );

        let harness = TestHarness::new().await;
        let (author_session, author, _, _, dm) = e2ee_dm(&harness).await;
        let message = create_sheet(
            &harness,
            &author_session.token,
            dm.id(),
            json!({ "title": "Sunday MC", "edition": "classic", "raids": ["mc"] }),
        )
        .await;
        let sheet_id = message.softres.expect("softres").id;
        mark_with_unbound_author(&harness, &author, &dm).await;

        let answer = e2ee_request(
            &harness,
            Method::Put,
            &format!("/channels/{}/softres/{}/reserve", dm.id(), sheet_id),
            &author_session,
            Some(&json!({ "character_name": "Leeroy", "class": "paladin", "items": [17204] })),
        )
        .await;
        assert_accepted(&answer, "an unbound session, switch off");
        assert_eq!(answer.1["total_reserves"], 1, "{}", answer.1);
    }
}
