//! Protected servers: every route that could put readable content into one.
//!
//! A Protected server holds no readable text, file name, drawing or speech:
//! its text channels are protected and its voice channels have no text chat.
//! Each route that touches a channel or a server therefore either refuses
//! there, or has a reason why it need not. This scan keeps both lists in one
//! reviewed place.
//!
//! The routes come from the code: the mount list in `routes/mod.rs`, and the
//! route list of each area it names. What Rocket really mounts is compared
//! with that, so a route the parsing misses fails the test. Of those, a
//! route that is not a `GET` counts when it is in one of the [`AREAS`], or
//! when its handler, or a function of the same file it calls, names one of
//! the [`REACH`] tokens: it reads a channel, a server, a webhook, an
//! interaction, an event, an invite or a message, writes a message or an
//! audit entry, or publishes an event. A route that counts must be
//!
//! - in [`REFUSES`], and its code must then ask `refuse_no_text` or read the
//!   server's `protected_mode`; or
//! - in [`OTHERWISE`], under a reason.
//!
//! A route in neither list fails the build, so do a route in both, a row
//! without a route and a reason left empty.
//!
//! The scan is textual. It sees that a refusal is there, not that it comes
//! before every write: `protected_server_tests` checks that. A route outside
//! the areas that reaches a channel only through a helper in another file is
//! not seen.
//!
//! Adding a row to [`OTHERWISE`] is a decision about what may be stored in
//! the clear, not a way to make this test pass.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::e2ee_only_scan_tests::{is_test_only, without_test_modules};
use crate::util::test::{rt, without_comments, without_whitespace};

/// Areas whose routes all count
const AREAS: &[&str] = &[
    "channels",
    "customisation",
    "events",
    "interactions",
    "invites",
    "mls",
    "prot",
    "servers",
    "softres",
    "webhooks",
];

/// What a handler that can reach a channel or a server names
const REACH: &[&str] = &[
    "as_channel(",
    "fetch_channel(",
    "fetch_channels(",
    "as_server(",
    "fetch_server(",
    "fetch_servers(",
    "as_webhook(",
    "fetch_webhook(",
    "fetch_interaction(",
    "fetch_event(",
    "fetch_invite(",
    "as_message(",
    "Channel::",
    "Server::",
    "EventV1::",
    "AuditLogEntry::",
    "Message::",
];

/// What a route that refuses contains, in its handler or in a function of
/// the same file it calls
const REFUSALS: &[&str] = &["refuse_no_text()", ".protected_mode"];

/// The routes that refuse, each `<file>::<handler>`
const REFUSES: &[&str] = &[
    "bots/commands::create_command",
    "bots/invite::invite_bot",
    "channels/annotations_consent::annotation_allow",
    "channels/annotations_send::send_annotation",
    // Recording is allowed; what stops there is the message about it
    "channels/call_recording::recording_start",
    "channels/call_recording::recording_stop",
    "channels/captions_send::send_caption",
    "channels/channel_edit::edit",
    "channels/control_request::control_request",
    "channels/follow_create::follow_channel",
    "channels/interaction_autocomplete::interaction_autocomplete",
    "channels/interaction_create::interaction_create",
    "channels/message_crosspost::message_crosspost",
    "channels/message_edit::edit",
    "channels/message_forward::message_forward",
    "channels/message_interact::message_interact",
    "channels/message_roll::message_roll",
    "channels/message_schedule::message_schedule",
    "channels/message_send::message_send",
    "channels/poll_create::poll_create",
    "channels/protected_entitlement_grant::grant_entitlement",
    "channels/remote_control::control_offer",
    "channels/remote_control::control_respond",
    "channels/softres_create::softres_create",
    "channels/softres_manage::softres_edit",
    "channels/softres_manage::softres_lock",
    "channels/softres_manage::softres_unlock",
    "channels/softres_reserve::softres_reserve",
    "channels/softres_reserve::softres_unreserve",
    "channels/thread_create::create_thread",
    "channels/thread_create::create_thread_from_message",
    "channels/watch::watch_create",
    "channels/watch::watch_host",
    "channels/watch::watch_update",
    "channels/webhook_create::create_webhook",
    "events/events_crud::create_event",
    "events/events_crud::edit_event",
    "events/import::import_legacy_events",
    "guest/create::create",
    "import/stickers_start::import_discord_stickers",
    "interactions/modal::interaction_modal",
    "interactions/modal_submit::interaction_modal_submit",
    "interactions/respond::interaction_respond",
    "servers/channel_create::create_server_channel",
    "servers/server_create::create_server",
    "servers/server_edit::edit",
    "webhooks/webhook_edit_message::webhook_edit_message",
    "webhooks/webhook_execute::webhook_execute",
    "webhooks/webhook_execute_github::webhook_execute_github",
];

/// The routes that need no refusal of their own, by reason
const OTHERWISE: &[(&str, &[&str])] = &[
    (
        "the database refuses: a post is a thread, and no thread is stored in a \
         Protected server",
        &["channels/forum_post_create::create_forum_post"],
    ),
    (
        "names a channel, a message or a person by id and carries no text: read \
         state, joining, leaving, deleting, pinning, voting on a poll that \
         cannot exist there",
        &[
            "channels/channel_ack::ack",
            "channels/channel_delete::delete",
            "channels/dm_delivered::delivered",
            "channels/dm_opened::opened",
            "channels/follow_delete::unfollow_channel",
            "channels/history_wipe::wipe_history",
            "channels/invite_create::create_invite",
            "channels/message_bulk_delete::bulk_delete_messages",
            "channels/message_delete::delete",
            "channels/message_pin::message_pin",
            "channels/message_unpin::message_unpin",
            "channels/poll_end::poll_end",
            "channels/poll_vote::poll_unvote",
            "channels/poll_vote::poll_vote",
            "channels/protected_storage::release_pending_protected_uploads",
            "channels/scheduled_message_delete::scheduled_message_delete",
            "channels/thread_members::join_thread",
            "channels/thread_members::leave_thread",
            "invites/invite_delete::delete",
            "invites/invite_join::join",
            "servers/ban_remove::unban",
            "servers/boost_add::boost_add",
            "servers/boost_remove::boost_remove",
            "servers/server_ack::ack",
            "servers/server_delete::delete",
            "servers/server_join::join",
        ],
    ),
    (
        "a Protected server's own routes that carry no words: an id reserved for \
         a channel, asking for a seat, how many seats the server has, and ending \
         it, where the reason given goes to the staff log only",
        &[
            "admin/server_terminate::terminate_server",
            "servers/protected_channel_reserve::reserve_channel",
            "servers/protected_grant::put_grant",
            "servers/protected_seat_request::request_seat",
        ],
    ),
    (
        "makes a text channel that is protected from the start, with its first \
         signed list; the channel's name and description are readable, as \
         everywhere",
        &["servers/protected_channel_create::create_channel"],
    ),
    (
        "a read with its arguments in a body; nothing is written",
        &[
            "channels/message_search::search",
            "channels/poll_fetch::polls_fetch_bulk",
            "channels/softres_fetch::softres_fetch_bulk",
            "e2ee/device_ledger_fetch::fetch_device_ledgers",
        ],
    ),
    (
        "call state: who is in the call, ringing, the idle and watching flags, \
         ending or handing back what is running; no words and no media",
        &[
            "channels/afk_idle::afk_idle_clear",
            "channels/afk_idle::afk_idle_set",
            "channels/annotations_consent::annotation_revoke",
            "channels/rc_capable::rc_capable_announce",
            "channels/remote_control::control_heartbeat",
            "channels/remote_control::control_release",
            "channels/soundboard_trigger::trigger_sound",
            "channels/voice_decline::decline_call",
            "channels/voice_join::call",
            "channels/voice_screen_leg::screen_leg",
            "channels/voice_stop_ring::stop_ring",
            "channels/watch::watch_end",
            "channels/watch::watching_set",
        ],
    ),
    (
        "a reaction, on a message that has to exist; a voice channel without a \
         text chat has none",
        &[
            "channels/message_clear_reactions::clear_reactions",
            "channels/message_react::react_message",
            "channels/message_unreact::unreact_message",
        ],
    ),
    (
        "a group, which is in no server",
        &[
            "channels/group_add_member::add_member",
            "channels/group_create::create_group",
            "channels/group_remove_member::remove_member",
        ],
    ),
    (
        "server management, the same in a Protected server: names of roles, \
         nicknames, reasons for a ban or a kick, and permissions are readable \
         there too",
        &[
            "channels/permissions_set::set_role_permissions",
            "channels/permissions_set_default::set_default_channel_permissions",
            "servers/ban_create::ban",
            "servers/member_edit::edit",
            "servers/member_remove::kick",
            "servers/permissions_set::set_role_permission",
            "servers/permissions_set_default::set_default_server_permissions",
            "servers/roles_create::create",
            "servers/roles_delete::delete",
            "servers/roles_edit::edit",
            "servers/roles_edit_positions::edit_role_ranks",
        ],
    ),
    (
        "the server's emoji, stickers and sounds, which stay readable in a \
         Protected server",
        &[
            "customisation/emoji_create::create_emoji",
            "customisation/emoji_delete::delete_emoji",
            "customisation/emoji_edit::edit_emoji",
            "customisation/sound_create::create_sound",
            "customisation/sound_delete::delete_sound",
            "customisation/sound_edit::edit_sound",
            "customisation/sticker_create::create_sticker",
            "customisation/sticker_delete::delete_sticker",
            "customisation/sticker_edit::edit_sticker",
        ],
    ),
    (
        "keys, seats and encrypted payloads for devices",
        &[
            "channels/channel_protect::protect_channel",
            "channels/seats_put::put_seats",
            "e2ee/publish_keys::publish_keys",
            "e2ee/send_messages::send_control_messages",
            "e2ee/send_messages::send_messages",
            "mls/commits_submit::submit_commit",
            "mls/groups_create::create_group",
            "mls/history_links::put_history_link",
            "mls/join_intent::join_intent",
            "mls/key_packages_claim::claim_key_packages",
            "mls/key_packages_publish::publish_key_packages",
            "mls/messages_send::send_message",
        ],
    ),
    (
        "works on an event that has to exist, and names people only; a \
         Protected server has no calendar, and one left there can be cancelled",
        &[
            "events/events_crud::cancel_event",
            "events/rsvp::invite_to_event",
            "events/rsvp::set_rsvp",
            "events/rsvp::uninvite_from_event",
        ],
    ),
    (
        "answers an autocomplete that has to exist; none is made there \
         (`interaction_autocomplete` refuses)",
        &["interactions/autocomplete::interaction_autocomplete_respond"],
    ),
    (
        "deletes a webhook or its message, or changes a webhook's own name and \
         picture; a Protected server has no webhook, and one left there posts \
         nothing",
        &[
            "webhooks/webhook_delete::webhook_delete",
            "webhooks/webhook_delete_message::webhook_delete_message",
            "webhooks/webhook_delete_token::webhook_delete_token",
            "webhooks/webhook_edit::webhook_edit",
            "webhooks/webhook_edit_token::webhook_edit_token",
        ],
    ),
    (
        "sizes, amounts and ids for a protected channel's storage tank; no text \
         field",
        &[
            "prot/goals::cancel_prot_goal",
            "prot/goals::create_prot_launch_goal",
            "prot/goals::create_prot_upgrade_goal",
            "prot/goals::launch_prot_goal",
            "prot/goals::pledge_prot",
            "prot/goals::withdraw_prot_pledge",
            "prot/prefs::set_prot_contributor_prefs",
            "prot/tank::change_prot_tier",
            "prot/tank::contribute_prot",
        ],
    ),
    (
        "about one account or a direct message, and writes into no \
         server",
        &[
            "e2ee/device_ledger_put::put_device_ledger",
            "e2ee/dm_marks::clear_dm_mark",
            "onboard/complete::complete",
            "session/logout::logout",
        ],
    ),
    (
        "a report goes to the moderators, not into the server",
        &["safety/report_content::report_content"],
    ),
];

/// A mounted route that is not a `GET`
#[derive(Clone, Debug)]
struct Handler {
    /// `<file>::<handler>`, the file without `.rs`
    key: String,
    method: String,
    /// The whole path, as [`tidy`] writes it
    path: String,
    /// The handler's code and that of the functions of its file it calls,
    /// directly or through each other
    code: String,
}

impl Handler {
    fn counts(&self) -> bool {
        AREAS
            .iter()
            .any(|area| self.key.starts_with(&format!("{}/", area)))
            || REACH.iter().any(|token| self.code.contains(token))
    }

    fn refuses(&self) -> bool {
        REFUSALS.iter().any(|token| self.code.contains(token))
    }
}

fn tidy(path: &str) -> String {
    path.split('?')
        .next()
        .unwrap_or_default()
        .split('/')
        .filter(|part| !part.is_empty())
        .map(|part| format!("/{}", part))
        .collect()
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Where `fn <name>` starts in `code`, which has no whitespace
fn definition(code: &str, name: &str) -> Option<usize> {
    ["(", "<"]
        .iter()
        .filter_map(|open| code.find(&format!("fn{}{}", name, open)))
        .min()
}

/// The function `name` of `code`, up to its closing brace
fn function<'a>(code: &'a str, name: &str) -> Option<&'a str> {
    let rest = &code[definition(code, name)?..];
    let mut depth = 0usize;
    for (at, c) in rest.char_indices() {
        match c {
            '{' => depth += 1,
            '}' if depth == 1 => return Some(&rest[..=at]),
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Some(rest)
}

/// The names of the functions `code` defines
fn functions(code: &str) -> BTreeSet<&str> {
    code.match_indices("fn")
        .filter_map(|(at, _)| {
            let rest = &code[at + 2..];
            let end = rest.find(|c: char| !is_ident(c))?;
            (end > 0 && rest[end..].starts_with(|c: char| c == '(' || c == '<'))
                .then(|| &rest[..end])
        })
        .collect()
}

/// Whether `body` calls the free function `name`. Without whitespace a
/// keyword runs into the name that follows it.
fn calls(body: &str, name: &str) -> bool {
    body.match_indices(&format!("{}(", name)).any(|(at, _)| {
        let before = &body[..at];
        let word = before
            .rsplit(|c: char| !is_ident(c))
            .next()
            .unwrap_or_default();
        !before.ends_with('.')
            && ["", "if", "elseif", "in", "match", "return", "while"].contains(&word)
    })
}

/// The code of `name` and of every function of the file it leads to
fn reachable(code: &str, name: &str) -> String {
    let known = functions(code);
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut pending = vec![name];
    let mut out = String::new();

    while let Some(next) = pending.pop() {
        if !seen.insert(next) {
            continue;
        }
        if let Some(body) = function(code, next) {
            out.push_str(body);
            pending.extend(known.iter().copied().filter(|name| calls(body, name)));
        }
    }

    out
}

/// The route files below `root`, by path, as code: no comments, no
/// whitespace, no test modules
fn route_files(root: &Path) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];

    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("read {}: {}", dir.display(), error));
        for entry in entries {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let relative = path
                .strip_prefix(root)
                .expect("under the routes directory")
                .to_string_lossy()
                .replace('\\', "/");
            if !relative.ends_with(".rs") || is_test_only(&relative) {
                continue;
            }

            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {}", path.display(), error));
            found.insert(relative, code_of(&source));
        }
    }

    found
}

fn code_of(source: &str) -> String {
    without_test_modules(&without_whitespace(&without_comments(source)))
}

/// Every route the mount list leads to that is not a `GET`
fn handlers(files: &BTreeMap<String, String>) -> Vec<Handler> {
    let mut found = Vec::new();

    // `"/channels" => channels::routes()`, once per mount list
    let root = &files["mod.rs"];
    let mut areas: BTreeMap<&str, &str> = BTreeMap::new();
    for (at, _) in root.match_indices("::routes()") {
        let entry = root[..at].rsplit(',').next().unwrap_or_default();
        let mut parts = entry.rsplit("=>");
        if let (Some(area), Some(base)) = (parts.next(), parts.next()) {
            if let Some(base) = base.rsplit('"').nth(1) {
                areas.insert(area, base);
            }
        }
    }

    for (area, base) in areas {
        let list = files
            .get(&format!("{}/mod.rs", area))
            .unwrap_or_else(|| panic!("no routes/{}/mod.rs", area));

        for block in list.split("openapi_get_routes_spec![").skip(1) {
            let names = block.split(']').next().unwrap_or_default();
            for name in names.split(',').filter(|name| !name.is_empty()) {
                let mut segments: Vec<&str> = name.split("::").collect();
                let handler = segments.pop().unwrap_or_default();
                segments.insert(0, area);
                let module = segments.join("/");

                let (file, code) = [module.clone(), format!("{}/mod", module)]
                    .iter()
                    .find_map(|file| {
                        files
                            .get(&format!("{}.rs", file))
                            .map(|code| (file.clone(), code))
                    })
                    .unwrap_or_else(|| panic!("no file for {} in {}", name, area));
                let at = definition(code, handler)
                    .unwrap_or_else(|| panic!("no fn {} in {}.rs", handler, file));

                // The last method attribute before it: `#[post("/<target>/x"`
                let (method, rest) = ["get", "post", "put", "patch", "delete", "head", "options"]
                    .iter()
                    .filter_map(|method| {
                        let mark = format!("#[{}(\"", method);
                        code[..at]
                            .rfind(&mark)
                            .map(|found| (found, *method, &code[found + mark.len()..]))
                    })
                    .max_by_key(|(found, _, _)| *found)
                    .map(|(_, method, rest)| (method, rest))
                    .unwrap_or_else(|| panic!("no method on {} in {}.rs", handler, file));
                if method == "get" {
                    continue;
                }

                found.push(Handler {
                    key: format!("{}::{}", file, handler),
                    method: method.to_uppercase(),
                    path: tidy(&format!(
                        "{}/{}",
                        base,
                        rest.split('"').next().unwrap_or_default()
                    )),
                    code: reachable(code, handler),
                });
            }
        }
    }

    found
}

/// What is wrong with the two lists for these routes
fn problems(handlers: &[Handler], refuses: &[&str], otherwise: &[(&str, &[&str])]) -> Vec<String> {
    let mut found = Vec::new();

    let mut rows: Vec<&str> = refuses.to_vec();
    for (reason, keys) in otherwise {
        if reason.trim().is_empty() {
            found.push(format!("no reason for {:?}", keys));
        }
        rows.extend(keys.iter().copied());
    }

    let mut seen = BTreeSet::new();
    for row in &rows {
        if !seen.insert(*row) {
            found.push(format!("{}: listed twice", row));
        }
        match handlers.iter().find(|handler| handler.key == *row) {
            None => found.push(format!("{}: listed, but no such route is mounted", row)),
            Some(handler) if !handler.counts() => found.push(format!(
                "{}: listed, but reaches no channel and no server",
                row
            )),
            Some(_) => {}
        }
    }

    for handler in handlers.iter().filter(|handler| handler.counts()) {
        if !seen.contains(handler.key.as_str()) {
            found.push(format!(
                "{} ({} {}): in neither list. Can it put readable content into a Protected \
                 server? Then refuse there and add it to REFUSES; else add it to OTHERWISE \
                 with the reason",
                handler.key, handler.method, handler.path
            ));
        }
        if refuses.contains(&handler.key.as_str()) && !handler.refuses() {
            found.push(format!(
                "{}: in REFUSES, but asks neither `refuse_no_text` nor `protected_mode`",
                handler.key
            ));
        }
    }

    found
}

fn routes_root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes"))
}

/// Fails if a route that can reach a channel or a server is in neither list,
/// if a listed route is gone, or if one in `REFUSES` no longer refuses.
#[test]
fn every_route_into_a_protected_server_is_reviewed() {
    let handlers = handlers(&route_files(routes_root()));
    let found = problems(&handlers, REFUSES, OTHERWISE);
    assert!(found.is_empty(), "{:#?}", found);
}

/// The routes read from the code are the ones Rocket mounts, with the
/// webhooks switch on and off.
///
/// Fails if a route is mounted in a way `handlers` does not read.
#[test]
fn the_scan_sees_every_mounted_route() {
    let read: BTreeSet<(String, String)> = handlers(&route_files(routes_root()))
        .into_iter()
        .map(|handler| (handler.method, handler.path))
        .collect();

    let mut all = BTreeSet::new();
    for webhooks_enabled in [true, false].iter().copied() {
        let mut config = rt().block_on(revolt_config::config());
        config.features.webhooks_enabled = webhooks_enabled;
        let mounted: BTreeSet<(String, String)> = super::mount(config, rocket::build())
            .routes()
            .map(|route| {
                let path = tidy(route.uri.path());
                (route.method.as_str().to_string(), path)
            })
            .filter(|(method, _)| method != "GET")
            .collect();
        assert_eq!(
            mounted
                .iter()
                .any(|(_, path)| path.starts_with("/webhooks/")),
            webhooks_enabled,
            "the control: the switch picks the mount list"
        );

        let missed: Vec<_> = mounted.difference(&read).collect();
        assert!(missed.is_empty(), "mounted, but not read: {:#?}", missed);
        all.extend(mounted);
    }

    let unmounted: Vec<_> = read.difference(&all).collect();
    assert!(
        unmounted.is_empty(),
        "read, but not mounted: {:#?}",
        unmounted
    );
}

/// The scan on made-up routes: a new one that sends into a channel fails it
/// until it refuses and is listed, and every kind of bad row fails it.
#[test]
fn a_new_content_route_fails_the_scan() {
    fn files(handler: &str) -> BTreeMap<String, String> {
        [
            (
                "mod.rs",
                r#"fn mount() { x! { "/" => (vec![], spec()), "/notes" => notes::routes() } }"#,
            ),
            (
                "notes/mod.rs",
                "mod new; fn routes() { openapi_get_routes_spec![
                    // the new route
                    new::write,
                    new::read,
                 ] }",
            ),
            ("notes/new.rs", handler),
        ]
        .iter()
        .map(|(file, source)| (file.to_string(), code_of(source)))
        .collect()
    }

    const OPEN: &str = r#"
        #[post("/<target>/note", data = "<data>")]
        pub async fn write(target: Reference<'_>) -> Result<()> { store(target).await }
        async fn store(target: Reference<'_>) -> Result<()> {
            let channel = target.as_channel(db).await?;
            // channel.refuse_no_text()?;
            db.insert(&channel).await
        }
        #[get("/<target>/note")]
        pub async fn read(target: Reference<'_>) { target.as_channel(db).await }
        #[cfg(test)]
        mod tests { fn t() { channel.refuse_no_text() } }
    "#;
    let closed = OPEN.replace("// channel", "channel");
    let elsewhere = OPEN.replace("target.as_channel(db)", "target.as_user(db)");
    const ROW: &str = "notes/new::write";

    let open = handlers(&files(OPEN));
    assert_eq!(open.len(), 1, "the GET is left out: {:#?}", open);
    assert_eq!(open[0].key, ROW);
    assert_eq!(open[0].method, "POST");
    assert_eq!(open[0].path, "/notes/<target>/note");

    let found = |handler: &str, refuses: &[&str], otherwise: &[(&str, &[&str])]| {
        problems(&handlers(&files(handler)), refuses, otherwise).join("\n")
    };

    // The dummy route, in no list
    assert!(found(OPEN, &[], &[]).contains("in neither list"));
    // Listed as refusing, with the refusal only in a comment and a test
    assert!(found(OPEN, &[ROW], &[]).contains("in REFUSES, but"));
    // Refusing, and not listed
    assert!(found(&closed, &[], &[]).contains("in neither list"));
    // Bad rows
    assert!(found(&closed, &[ROW], &[("why", &[ROW])]).contains("listed twice"));
    assert!(found(OPEN, &[], &[(" ", &[ROW])]).contains("no reason"));
    assert!(found(&closed, &[ROW, "notes/new::gone"], &[]).contains("no such route"));
    assert!(found(&elsewhere, &[ROW], &[]).contains("reaches no channel"));

    // The control: good lists pass
    assert_eq!(found(&closed, &[ROW], &[]), "");
    assert_eq!(found(OPEN, &[], &[("why", &[ROW])]), "");
    assert_eq!(found(&elsewhere, &[], &[]), "");
}

/// `announce` leaves before the recording message in a voice channel without
/// a text chat, and after the roster update. Both drivers refuse that
/// message and the route only logs a refused one, so no request shows it.
///
/// Fails if: the early return is dropped, or moved in front of the state
/// write or the event, or behind the message.
#[test]
fn recording_ends_before_its_notice() {
    let files = route_files(routes_root());
    let body = function(&files["channels/call_recording.rs"], "announce").expect("`announce`");
    let at = |needle: &str| {
        assert_eq!(body.matches(needle).count(), 1, "`{}`: {}", needle, body);
        body.find(needle).expect("counted")
    };

    let state = at("update_voice_state(");
    let event = at(".p(channel.id().to_string()).await;");
    let end = at("ifchannel.refuse_no_text().is_err(){returnOk(());}");
    let message = at("SystemMessage::CallRecordingStarted{");
    let send = at(".into_message(");
    assert!(
        state < event && event < end && end < message && message < send,
        "{}",
        body
    );
}
