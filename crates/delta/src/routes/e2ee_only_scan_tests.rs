//! Encrypted-only chats: every route that can write plain user content into
//! a DM or a group calls the guard, or is listed in `EXEMPT` with a reason.
//!
//! A route file is a writer when its code (comments and inline `#[cfg(test)]`
//! modules cut) contains a trigger. A writer passes when it calls one of
//! `GUARDS`. An `EXEMPT` row fails when its file is gone, no longer has a
//! trigger, or now calls a guard, so the table cannot go stale.
//!
//! Some gated routes write without a trigger (a watch URL, a caption, a
//! reservation note, a modal answer). `MUST_GUARD` names them: each must
//! still call a guard, and a row for a missing file fails.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::util::test::{without_comments, without_whitespace};

/// Plain triggers, matched on code with every whitespace character removed.
/// `triggers` adds two computed ones: "message send" and "message update".
const PLAIN_TRIGGERS: &[&str] = &[
    "is_protected()",
    "dm_send_allowed",
    "create_from_api",
    "insert_poll",
    "insert_sheet",
    "insert_scheduled_message",
    "insert_interaction",
];

/// Calls that count as the guard. The group join funnel and group creation
/// apply the group rules themselves.
const GUARDS: &[&str] = &[
    "plain_write_allowed(",
    "plain_write_allowed_unauthored(",
    "ensure_interactions_allowed_in(",
    "add_user_to_group(",
    "Channel::create_group(",
    "Channel::create_group_from_session(",
];

/// Route files that match a trigger but write no plain user content into a
/// DM or a group, each with the reason.
const EXEMPT: &[(&str, &str)] = &[
    (
        "channels/call_recording.rs",
        "server-written system row only (recording started / stopped)",
    ),
    (
        "channels/channel_edit.rs",
        "server-written system rows only (renamed, description, icon, owner, and the notice \
         that a server voice channel's call settings were loosened, which no DM or group \
         gets); group name and description are metadata",
    ),
    (
        "channels/follow_create.rs",
        "server channels only: source and target must be server text channels",
    ),
    (
        "channels/forum_post_create.rs",
        "server channels only: posts need a forum channel, DMs and groups are refused",
    ),
    ("channels/message_clear_reactions.rs", "reactions only"),
    (
        "channels/message_crosspost.rs",
        "server channels only: announcement source and follower targets are server text channels",
    ),
    (
        "channels/message_pin.rs",
        "pin flag and its server-written system row",
    ),
    (
        "channels/message_unpin.rs",
        "unpin flag and its server-written system row",
    ),
    (
        "channels/poll_end.rs",
        "closes a poll, writes no message; the protected check refuses a protected channel",
    ),
    (
        "channels/poll_vote.rs",
        "a ballot, writes no message; the protected check refuses a protected channel",
    ),
    (
        "channels/protected_storage.rs",
        "server channels only: storage numbers for a protected channel, and the owner's \
         release of its uploads under way; writes no message",
    ),
    (
        "channels/seats_put.rs",
        "server channels only: seat lists exist on protected server channels",
    ),
    (
        "channels/thread_create.rs",
        "server channels only: a thread parent must be a server text channel",
    ),
    ("channels/voice_join.rs", "joins a call, writes no message"),
    (
        "events/events_crud.rs",
        "server channels only: calendar events belong to a server and its channels",
    ),
    (
        "events/import.rs",
        "server channels only: imports events from a server channel",
    ),
    (
        "mls/groups_create.rs",
        "server channels only: needs a protected server channel, carries no plaintext",
    ),
    (
        "servers/member_remove.rs",
        "server channels only: the protected check decides whether a kick or ban needs a \
         reason; the server-written system row goes to the server's system channel, the \
         reason to the audit log",
    ),
    (
        "servers/protected_state.rs",
        "server channels only: reads what protects a server and its channels, writes nothing",
    ),
    (
        "servers/server_edit.rs",
        "server channels only: server settings, writes no message",
    ),
];

/// Gated route files that must keep calling a guard whether or not they
/// match a trigger, each with what it writes
const MUST_GUARD: &[(&str, &str)] = &[
    ("channels/watch.rs", "watch-together media URL and title"),
    ("channels/captions_send.rs", "live caption text"),
    ("channels/softres_reserve.rs", "reservation note"),
    ("channels/softres_manage.rs", "sheet edits"),
    ("interactions/modal_submit.rs", "modal answers relayed to a bot"),
];

/// What the scan saw in one route file
#[derive(Debug)]
struct Scanned {
    triggers: Vec<&'static str>,
    guarded: bool,
}

/// Test-only files: `tests.rs`, `test.rs`, `*_tests.rs`, and anything under
/// a `tests` directory. This file is one of them. Shared with the account
/// flag writer scan in `e2ee/tests.rs`.
pub(super) fn is_test_only(relative: &str) -> bool {
    let mut parts: Vec<&str> = relative.split('/').collect();
    let file = parts.pop().unwrap_or_default();
    file == "tests.rs"
        || file == "test.rs"
        || file.ends_with("_tests.rs")
        || parts.contains(&"tests")
}

/// `code` (no comments, no whitespace) without its inline `#[cfg(test)]`
/// modules, each cut to its closing brace by depth. Braces inside string
/// literals count as well, which balanced format strings survive. Shared
/// with `e2ee/tests.rs`.
pub(super) fn without_test_modules(code: &str) -> String {
    const MARK: &str = "#[cfg(test)]";

    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(at) = rest.find(MARK) {
        let mut item = &rest[at + MARK.len()..];
        // Further attributes on the same item
        while item.starts_with("#[") {
            match item.find(']') {
                Some(close) => item = &item[close + 1..],
                None => break,
            }
        }

        let is_module = ["mod", "pubmod", "pub(crate)mod", "pub(super)mod"]
            .iter()
            .any(|prefix| item.starts_with(*prefix));
        let body = item
            .find(|c: char| c == '{' || c == ';')
            .filter(|&open| item[open..].starts_with('{'));

        match (is_module, body) {
            (true, Some(open)) => {
                out.push_str(&rest[..at]);
                let mut depth = 0usize;
                let mut end = item.len();
                for (offset, c) in item[open..].char_indices() {
                    if c == '{' {
                        depth += 1;
                    } else if c == '}' {
                        depth -= 1;
                        if depth == 0 {
                            end = open + offset + 1;
                            break;
                        }
                    }
                }
                rest = &item[end..];
            }
            _ => {
                out.push_str(&rest[..at + MARK.len()]);
                rest = &rest[at + MARK.len()..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// A message send: `.send(` with arguments (`Message::send` always takes
/// some; an HTTP builder's `.send()` takes none), or the two lower-level
/// send methods by name.
fn sends_a_message(code: &str) -> bool {
    code.match_indices(".send(")
        .any(|(at, call)| !code[at + call.len()..].starts_with(')'))
        || code.contains(".send_with_ack_author(")
        || code.contains(".send_without_notifications(")
}

/// A message update: `.update(` in a file that names `PartialMessage` or
/// `FieldsMessage` (what `Message::update` takes), or the driver's
/// `update_message(`.
fn updates_a_message(code: &str) -> bool {
    (code.contains(".update(")
        && (code.contains("PartialMessage") || code.contains("FieldsMessage")))
        || code.contains("update_message(")
}

/// The triggers and the guard in `source`, comments and test modules cut
fn scanned(source: &str) -> Scanned {
    let code = without_test_modules(&without_whitespace(&without_comments(source)));

    let mut triggers: Vec<&'static str> = PLAIN_TRIGGERS
        .iter()
        .copied()
        .filter(|trigger| code.contains(trigger))
        .collect();
    if sends_a_message(&code) {
        triggers.push("message send");
    }
    if updates_a_message(&code) {
        triggers.push("message update");
    }

    Scanned {
        triggers,
        guarded: GUARDS.iter().any(|guard| code.contains(guard)),
    }
}

/// Every non-test route file under `root`, relative and `/`-separated
fn route_files(root: &Path) -> BTreeMap<String, Scanned> {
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
            if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
                continue;
            }

            let relative = path
                .strip_prefix(root)
                .expect("under the routes directory")
                .to_string_lossy()
                .replace('\\', "/");
            if is_test_only(&relative) {
                continue;
            }

            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {}", path.display(), error));
            found.insert(relative, scanned(&source));
        }
    }

    found
}

/// Every ungated writer missing from `exempt`, and every bad `exempt` row
fn problems(files: &BTreeMap<String, Scanned>, exempt: &[(&str, &str)]) -> Vec<String> {
    let mut found = Vec::new();
    let mut listed = BTreeSet::new();

    for (file, reason) in exempt {
        if !listed.insert(*file) {
            found.push(format!("{}: listed in EXEMPT twice", file));
        }
        if reason.trim().is_empty() {
            found.push(format!("{}: EXEMPT row without a reason", file));
        }
        match files.get(*file) {
            None => found.push(format!(
                "{}: EXEMPT row for a route file that does not exist: drop it",
                file
            )),
            Some(scan) if scan.triggers.is_empty() => found.push(format!(
                "{}: EXEMPT row, but the file no longer matches any trigger: drop it",
                file
            )),
            Some(scan) if scan.guarded => found.push(format!(
                "{}: EXEMPT row, but the file now calls the guard: drop it",
                file
            )),
            Some(_) => {}
        }
    }

    for (file, scan) in files {
        if !scan.triggers.is_empty() && !scan.guarded && !listed.contains(file.as_str()) {
            found.push(format!(
                "{}: matches {:?} but calls none of {:?}: gate it, or add an EXEMPT row with a reason",
                file, scan.triggers, GUARDS
            ));
        }
    }

    found
}

/// Every `must_guard` row whose file is gone or no longer calls a guard
fn must_guard_problems(
    files: &BTreeMap<String, Scanned>,
    must_guard: &[(&str, &str)],
) -> Vec<String> {
    let mut found = Vec::new();

    for (file, writes) in must_guard {
        match files.get(*file) {
            None => found.push(format!(
                "{}: MUST_GUARD row for a route file that does not exist: fix the path or drop it",
                file
            )),
            Some(scan) if !scan.guarded => found.push(format!(
                "{}: writes {} but calls none of {:?}",
                file, writes, GUARDS
            )),
            Some(_) => {}
        }
    }

    found
}

#[test]
fn every_plain_writer_is_gated_or_exempt() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes"));
    let files = route_files(root);

    // The scan reads the real tree: known gated writers show as writers
    for file in [
        "channels/message_send.rs",
        "channels/poll_create.rs",
        "webhooks/webhook_execute.rs",
        "interactions/respond.rs",
    ] {
        let scan = files
            .get(file)
            .unwrap_or_else(|| panic!("{}: not scanned", file));
        assert!(
            !scan.triggers.is_empty() && scan.guarded,
            "{}: expected a gated writer, got {:?}",
            file,
            scan
        );
    }

    let mut found = problems(&files, EXEMPT);
    found.extend(must_guard_problems(&files, MUST_GUARD));
    assert!(
        found.is_empty(),
        "Encrypted-only scan:\n{}",
        found.join("\n")
    );
}

#[test]
fn scan_catches_an_ungated_writer_and_stale_rows() {
    // A guard named only in a comment is not a guard
    let ungated = scanned(concat!(
        "async fn route(db: &Database, channel: &Channel) -> Result<()> {\n",
        "    // plain_write_allowed(db, cfg, user, channel, None, session.as_ref()).await?;\n",
        "    let mut message = Message::default();\n",
        "    message\n",
        "        .send(db, None, author, None, None, channel, true)\n",
        "        .await\n",
        "}\n",
    ));
    assert_eq!(ungated.triggers, ["message send"]);
    assert!(!ungated.guarded);

    let gated = scanned(concat!(
        "async fn route(db: &Database, cfg: &E2EEFeatures, user: &User, channel: &Channel) -> Result<()> {\n",
        "    e2ee_only::plain_write_allowed(db, cfg, user, channel, None, session.as_ref()).await?;\n",
        "    if channel.is_protected() {\n",
        "        return Err(create_error!(ChannelProtected));\n",
        "    }\n",
        "    db.insert_poll(&poll).await\n",
        "}\n",
    ));
    assert_eq!(gated.triggers, ["is_protected()", "insert_poll"]);
    assert!(gated.guarded);

    let edit = scanned(concat!(
        "async fn edit(db: &Database, message: &mut Message, text: String) -> Result<()> {\n",
        "    let partial = PartialMessage { content: Some(text), ..Default::default() };\n",
        "    message.update(db, partial, vec![]).await\n",
        "}\n",
    ));
    assert_eq!(edit.triggers, ["message update"]);
    assert!(!edit.guarded);

    // Comments, inline test modules and an HTTP builder's `.send()` are not
    // writers
    let quiet = scanned(concat!(
        "async fn fetch(client: &Client) -> Result<()> {\n",
        "    // message.send(db, None, author, None, None, channel, true).await?;\n",
        "    /* db.insert_sheet(&sheet).await?; */\n",
        "    client.get(URL).send().await?;\n",
        "    Ok(())\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn f() { db.insert_poll(&poll); message.update(db, PartialMessage::default(), vec![]); }\n",
        "}\n",
    ));
    assert!(quiet.triggers.is_empty(), "{:?}", quiet);

    let files: BTreeMap<String, Scanned> = vec![
        ("channels/ungated.rs", ungated),
        ("channels/gated.rs", gated),
        ("channels/edit.rs", edit),
        ("channels/quiet.rs", quiet),
    ]
    .into_iter()
    .map(|(file, scan)| (file.to_string(), scan))
    .collect();

    let found = problems(
        &files,
        &[
            ("channels/edit.rs", "a real exemption"),
            ("channels/quiet.rs", "no trigger left"),
            ("channels/gone.rs", "file removed"),
            ("channels/gated.rs", "now gated"),
        ],
    );
    let expected = [
        "channels/ungated.rs: matches",
        "channels/quiet.rs: EXEMPT row, but the file no longer matches any trigger",
        "channels/gone.rs: EXEMPT row for a route file that does not exist",
        "channels/gated.rs: EXEMPT row, but the file now calls the guard",
    ];
    assert_eq!(found.len(), expected.len(), "{:#?}", found);
    for start in expected {
        assert!(
            found.iter().any(|problem| problem.starts_with(start)),
            "`{}` not reported: {:#?}",
            start,
            found
        );
    }

    let found = problems(
        &files,
        &[
            ("channels/edit.rs", ""),
            ("channels/edit.rs", "twice"),
            ("channels/ungated.rs", "a real exemption"),
        ],
    );
    assert_eq!(found.len(), 2, "{:#?}", found);
    assert!(found
        .iter()
        .any(|problem| problem.ends_with("listed in EXEMPT twice")));
    assert!(found
        .iter()
        .any(|problem| problem.ends_with("EXEMPT row without a reason")));

    // Control: every writer gated or exempt with a reason, no stale rows
    let found = problems(
        &files,
        &[
            ("channels/ungated.rs", "a real exemption"),
            ("channels/edit.rs", "a real exemption"),
        ],
    );
    assert!(found.is_empty(), "{:#?}", found);
}

#[test]
fn scan_catches_a_must_guard_file_without_a_guard() {
    // No trigger, and the only guard call sits in an inline test module
    let unguarded = scanned(concat!(
        "async fn caption(text: String) -> Result<()> {\n",
        "    broadcast(text).await\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn f() { e2ee_only::plain_write_allowed(db, cfg, user, channel, None, None); }\n",
        "}\n",
    ));
    assert!(unguarded.triggers.is_empty(), "{:?}", unguarded);
    assert!(!unguarded.guarded);

    let guarded = scanned(concat!(
        "async fn caption(db: &Database, cfg: &E2EEFeatures, user: &User, channel: &Channel, text: String) -> Result<()> {\n",
        "    e2ee_only::plain_write_allowed(db, cfg, user, channel, None, session.as_ref()).await?;\n",
        "    broadcast(text).await\n",
        "}\n",
    ));
    assert!(guarded.triggers.is_empty(), "{:?}", guarded);
    assert!(guarded.guarded);

    let files: BTreeMap<String, Scanned> = vec![
        ("channels/unguarded.rs", unguarded),
        ("channels/guarded.rs", guarded),
    ]
    .into_iter()
    .map(|(file, scan)| (file.to_string(), scan))
    .collect();

    // A writer with no trigger is not a problem for the trigger scan
    assert!(problems(&files, &[]).is_empty());

    let found = must_guard_problems(
        &files,
        &[
            ("channels/unguarded.rs", "caption text"),
            ("channels/gone.rs", "file removed"),
            ("channels/guarded.rs", "caption text"),
        ],
    );
    let expected = [
        "channels/unguarded.rs: writes caption text but calls none of",
        "channels/gone.rs: MUST_GUARD row for a route file that does not exist",
    ];
    assert_eq!(found.len(), expected.len(), "{:#?}", found);
    for start in expected {
        assert!(
            found.iter().any(|problem| problem.starts_with(start)),
            "`{}` not reported: {:#?}",
            start,
            found
        );
    }

    // Control: a listed file that calls a guard passes
    let found = must_guard_problems(&files, &[("channels/guarded.rs", "caption text")]);
    assert!(found.is_empty(), "{:#?}", found);
}

#[test]
fn without_test_modules_cuts_test_modules_only() {
    let code = without_whitespace(concat!(
        "fn a() { x(e2ee_only: Some(true)); }\n",
        "#[cfg(test)]\n",
        "#[allow(dead_code)]\n",
        "mod tests {\n",
        "    fn b() { if c { d(\"{}\") } y(e2ee_only: Some(true)); }\n",
        "}\n",
        "#[cfg(test)]\n",
        "use z;\n",
        "fn after() { w(e2ee_only: Some(false)); }\n",
        "#[cfg(test)]\n",
        "pub(crate) mod more { fn e() { v(e2ee_only: Some(true)); } }\n",
        "#[cfg(test)]\n",
        "pub(super) mod fixture { fn f() { u(e2ee_only: Some(true)); } }\n",
    ));
    let kept = without_test_modules(&code);
    assert_eq!(kept.matches("e2ee_only:Some(").count(), 2, "{}", kept);
    assert!(kept.contains("fna()"), "{}", kept);
    assert!(kept.contains("fnafter()"), "{}", kept);
    assert!(kept.contains("#[cfg(test)]usez;"), "{}", kept);
    assert!(!kept.contains("fnb()"), "{}", kept);
    assert!(!kept.contains("fne()"), "{}", kept);
    assert!(!kept.contains("fnf()"), "{}", kept);
}

/// Calls that carry the caller's session to the guard's direct message mark
/// rule, each with the position of the session argument (1-based, the last
/// one). A route passes the session it was called with, so a marked direct
/// message can tell an app session bound to a device from everything else.
/// A route-file helper that takes a session and hands it to the guard is
/// listed too (the watch-together media helper), so its callers are read.
const SESSION_CALLS: &[(&str, usize)] = &[
    ("plain_write_allowed(", 6),
    ("ensure_interactions_allowed_in(", 5),
    ("require_plain_media_allowed(", 4),
];

/// Route calls that pass no session, each with the reason: (file, call,
/// reason). A row fails when its file is gone or that call no longer passes
/// `None`, so the table cannot go stale. Every other route a person calls
/// passes its session; crond is outside delta and passes `None`.
const SESSIONLESS: &[(&str, &str, &str)] = &[
    (
        "channels/message_schedule.rs",
        "plain_write_allowed(",
        "delivery is sessionless (crond), so a marked direct message would always drop \
         the row: decided at schedule time without a session, refused whatever session asks",
    ),
    (
        "interactions/modal.rs",
        "ensure_interactions_allowed_in(",
        "bot-authenticated: a bot holds no session",
    ),
    (
        "interactions/respond.rs",
        "ensure_interactions_allowed_in(",
        "bot-authenticated: a bot holds no session",
    ),
];

/// One occurrence of a call name in code without comments or whitespace
#[derive(Debug, PartialEq)]
enum CallSite {
    /// A call, its arguments split at top-level commas
    Call(Vec<String>),
    /// The name right after an identifier the scan cannot tell from a call
    /// (`return name(` reads `returnname(`), with that identifier
    Unreadable(String),
}

/// Every occurrence of `name` (ending in `(`) in `code` (no comments, no
/// whitespace). One right after `fn` is a definition and one right after
/// `_` is part of a longer name: both are skipped. Any other identifier
/// right before it makes it `Unreadable`, so a call the scan cannot read is
/// reported, never passed over.
fn call_sites(code: &str, name: &str) -> Vec<CallSite> {
    let mut sites = Vec::new();

    for (at, _) in code.match_indices(name) {
        let before = &code[..at];
        let start = before
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_alphanumeric() || *c == '_'))
            .map_or(0, |(end, c)| end + c.len_utf8());
        let identifier = &before[start..];
        if identifier.ends_with("fn") || identifier.ends_with('_') {
            continue;
        }
        if !identifier.is_empty() {
            sites.push(CallSite::Unreadable(identifier.to_string()));
            continue;
        }

        let mut arguments = vec![String::new()];
        let mut depth = 0usize;
        for c in code[at + name.len()..].chars() {
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' if depth == 0 => break,
                ')' | ']' | '}' => depth -= 1,
                ',' if depth == 0 => {
                    arguments.push(String::new());
                    continue;
                }
                _ => {}
            }
            arguments.last_mut().expect("never empty").push(c);
        }
        // rustfmt's trailing comma
        if arguments.len() > 1 && arguments.last().is_some_and(String::is_empty) {
            arguments.pop();
        }
        sites.push(CallSite::Call(arguments));
    }

    sites
}

/// Whether `argument` (no whitespace) is the literal `None`, path and
/// turbofish forms included (`Option::None`, `None::<&Session>`)
fn is_literal_none(argument: &str) -> bool {
    let mut path = String::new();
    let mut depth = 0usize;
    for c in argument.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => path.push(c),
            _ => {}
        }
    }

    let path = path.trim_end_matches("::");
    path.chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == ':')
        && (path == "None" || path.ends_with("::None"))
}

/// Every call in `SESSION_CALLS` across `files` (code without comments,
/// whitespace or test modules) that passes no session and has no row in
/// `sessionless`, every such call the scan cannot read, and every bad
/// `sessionless` row
fn session_problems(
    files: &BTreeMap<String, String>,
    sessionless: &[(&str, &str, &str)],
) -> Vec<String> {
    let mut found = Vec::new();
    let mut listed = BTreeSet::new();

    for (file, call, reason) in sessionless {
        if !listed.insert((*file, *call)) {
            found.push(format!("{}: {} listed in SESSIONLESS twice", file, call));
        }
        if reason.trim().is_empty() {
            found.push(format!("{}: SESSIONLESS row without a reason", file));
        }
        let position = SESSION_CALLS
            .iter()
            .find(|(name, _)| name == call)
            .map(|(_, position)| *position);
        match (files.get(*file), position) {
            (_, None) => found.push(format!(
                "{}: SESSIONLESS row for {}, which is not in SESSION_CALLS",
                file, call
            )),
            (None, _) => found.push(format!(
                "{}: SESSIONLESS row for a route file that does not exist: drop it",
                file
            )),
            (Some(code), Some(position)) => {
                let passes_none = call_sites(code, call).iter().any(|site| {
                    matches!(site, CallSite::Call(arguments)
                        if arguments.len() == position
                            && is_literal_none(&arguments[position - 1]))
                });
                if !passes_none {
                    found.push(format!(
                        "{}: SESSIONLESS row, but {}..) no longer passes None: drop it",
                        file, call
                    ));
                }
            }
        }
    }

    for (file, code) in files {
        for (call, position) in SESSION_CALLS {
            for site in call_sites(code, call) {
                let arguments = match site {
                    CallSite::Call(arguments) => arguments,
                    CallSite::Unreadable(identifier) => {
                        found.push(format!(
                            "{}: {}..) follows `{}`, which the scan cannot read: call it by its path",
                            file, call, identifier
                        ));
                        continue;
                    }
                };
                if arguments.len() != *position {
                    found.push(format!(
                        "{}: {}..) has {} arguments, the session is argument {}",
                        file,
                        call,
                        arguments.len(),
                        position
                    ));
                    continue;
                }

                let session = &arguments[position - 1];
                if is_literal_none(session) {
                    if !listed.contains(&(file.as_str(), *call)) {
                        found.push(format!(
                            "{}: {}..) passes None as the session: pass the caller's session, \
                             or add a SESSIONLESS row with a reason",
                            file, call
                        ));
                    }
                } else if !session.to_lowercase().contains("session") {
                    found.push(format!(
                        "{}: {}..) passes `{}` as the session: pass the caller's session",
                        file, call, session
                    ));
                }
            }
        }
    }

    found
}

/// Code (no comments, no whitespace, no test modules) of every non-test
/// route file under `root`, relative and `/`-separated
fn route_code(root: &Path) -> BTreeMap<String, String> {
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
            if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
                continue;
            }

            let relative = path
                .strip_prefix(root)
                .expect("under the routes directory")
                .to_string_lossy()
                .replace('\\', "/");
            if is_test_only(&relative) {
                continue;
            }

            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {}", path.display(), error));
            found.insert(
                relative,
                without_test_modules(&without_whitespace(&without_comments(&source))),
            );
        }
    }

    found
}

/// Every plain-write route passes its caller's session to the guard; the
/// bot-authenticated interaction routes and the schedule route (its
/// delivery has no session) are the listed exceptions.
///
/// Controls: any route's `session.as_ref()` argument replaced with `None`
/// (or a call left at five arguments) → a problem for that file; a
/// `require_plain_media_allowed(..)` call in `watch.rs` passing `None` → a
/// problem for `watch.rs`; the schedule route passing its session while its
/// row stays → a stale row.
#[test]
fn every_plain_write_passes_the_callers_session() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes"));
    let files = route_code(root);

    // The scan reads the real tree: known callers show their calls
    for (file, call) in [
        ("channels/message_send.rs", "plain_write_allowed("),
        (
            "channels/interaction_create.rs",
            "ensure_interactions_allowed_in(",
        ),
        ("interactions/respond.rs", "ensure_interactions_allowed_in("),
        ("channels/watch.rs", "require_plain_media_allowed("),
    ] {
        let code = files
            .get(file)
            .unwrap_or_else(|| panic!("{}: not scanned", file));
        assert!(
            call_sites(code, call)
                .iter()
                .any(|site| matches!(site, CallSite::Call(_))),
            "{}: no {}..) call seen",
            file,
            call
        );
    }

    let found = session_problems(&files, SESSIONLESS);
    assert!(found.is_empty(), "Session scan:\n{}", found.join("\n"));
}

/// The interaction helper hands the route's session on: the outer form to
/// the inner one, the inner one to the guard.
///
/// Control: either `session` argument in `util/interactions.rs` replaced
/// with `None` → the assertion for that call fails.
#[test]
fn the_interaction_helper_passes_the_session_on() {
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/util/interactions.rs"
    ))
    .expect("read util/interactions.rs");
    let code = without_test_modules(&without_whitespace(&without_comments(&source)));

    for call in ["plain_write_allowed(", "interactions_allowed_in("] {
        let sites = call_sites(&code, call);
        assert!(
            !sites.is_empty(),
            "util/interactions.rs: no {}..) call",
            call
        );
        for site in sites {
            assert!(
                matches!(&site, CallSite::Call(arguments)
                    if arguments.len() == 6 && arguments[5] == "session"),
                "util/interactions.rs: {}..) must pass `session` as argument 6, got {:?}",
                call,
                site
            );
        }
    }
}

#[test]
fn session_scan_catches_a_missing_session_and_stale_rows() {
    let code = |source: &str| without_test_modules(&without_whitespace(&without_comments(source)));

    let passes = code(concat!(
        "async fn route(db: &Database, session: Option<Session>) -> Result<()> {\n",
        "    // e2ee_only::plain_write_allowed(db, cfg, user, channel, None, None).await?;\n",
        "    e2ee_only::plain_write_allowed(db, cfg, &user, &channel, None, session.as_ref())\n",
        "        .await?;\n",
        "    crate::util::interactions::ensure_interactions_allowed_in(\n",
        "        db,\n",
        "        &user,\n",
        "        &channel,\n",
        "        &permission_channel,\n",
        "        session.as_ref(),\n",
        "    )\n",
        "    .await?;\n",
        "    e2ee_only::plain_write_allowed_unauthored(cfg, &channel)\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn f() { e2ee_only::plain_write_allowed(db, cfg, user, channel, None, None); }\n",
        "}\n",
    ));
    assert_eq!(
        call_sites(&passes, "plain_write_allowed("),
        [CallSite::Call(
            ["db", "cfg", "&user", "&channel", "None", "session.as_ref()"]
                .map(String::from)
                .to_vec()
        )]
    );
    assert_eq!(
        call_sites(&passes, "ensure_interactions_allowed_in(").len(),
        1
    );

    let bot = code(concat!(
        "async fn respond(db: &Database) -> Result<()> {\n",
        "    crate::util::interactions::ensure_interactions_allowed_in(\n",
        "        db,\n",
        "        &user,\n",
        "        &channel,\n",
        "        &permission_channel,\n",
        "        None,\n",
        "    )\n",
        "    .await\n",
        "}\n",
    ));
    let none = code(
        "fn route() { e2ee_only::plain_write_allowed(db, cfg, user, channel, None, None).await }\n",
    );
    let typed_none = code(concat!(
        "fn route() {\n",
        "    e2ee_only::plain_write_allowed(db, cfg, user, channel, None, Option::<&Session>::None)\n",
        "        .await\n",
        "}\n",
    ));
    let five =
        code("fn route() { e2ee_only::plain_write_allowed(db, cfg, user, channel, None).await }\n");
    let unnamed = code(
        "fn route() { e2ee_only::plain_write_allowed(db, cfg, user, channel, None, Default::default()).await }\n",
    );
    let unreadable = code(
        "fn route() { return plain_write_allowed(db, cfg, user, channel, None, session.as_ref()); }\n",
    );

    for literal in [
        "None",
        "Option::None",
        "None::<&Session>",
        "Option::<&Session>::None",
    ] {
        assert!(is_literal_none(literal), "{}", literal);
    }
    for session in ["session.as_ref()", "session", "Some(&session)"] {
        assert!(!is_literal_none(session), "{}", session);
    }

    let files: BTreeMap<String, String> = vec![
        ("channels/passes.rs", passes),
        ("channels/bot.rs", bot),
        ("channels/none.rs", none),
        ("channels/typed_none.rs", typed_none),
        ("channels/five.rs", five),
        ("channels/unnamed.rs", unnamed),
        ("channels/unreadable.rs", unreadable),
    ]
    .into_iter()
    .map(|(file, code)| (file.to_string(), code))
    .collect();

    let found = session_problems(
        &files,
        &[
            (
                "channels/bot.rs",
                "ensure_interactions_allowed_in(",
                "a bot holds no session",
            ),
            ("channels/passes.rs", "plain_write_allowed(", "now passes"),
            ("channels/gone.rs", "plain_write_allowed(", "file removed"),
        ],
    );
    let expected = [
        "channels/none.rs: plain_write_allowed(..) passes None as the session",
        "channels/typed_none.rs: plain_write_allowed(..) passes None as the session",
        "channels/five.rs: plain_write_allowed(..) has 5 arguments",
        "channels/unnamed.rs: plain_write_allowed(..) passes `Default::default()`",
        "channels/unreadable.rs: plain_write_allowed(..) follows `return`",
        "channels/passes.rs: SESSIONLESS row, but plain_write_allowed(..) no longer passes None",
        "channels/gone.rs: SESSIONLESS row for a route file that does not exist",
    ];
    assert_eq!(found.len(), expected.len(), "{:#?}", found);
    for start in expected {
        assert!(
            found.iter().any(|problem| problem.starts_with(start)),
            "`{}` not reported: {:#?}",
            start,
            found
        );
    }

    let bot_only: BTreeMap<String, String> = files
        .iter()
        .filter(|(file, _)| file.as_str() == "channels/bot.rs")
        .map(|(file, code)| (file.clone(), code.clone()))
        .collect();

    // Without its row, the bot route's `None` is reported
    let found = session_problems(&bot_only, &[]);
    assert_eq!(found.len(), 1, "{:#?}", found);
    assert!(found[0].starts_with(
        "channels/bot.rs: ensure_interactions_allowed_in(..) passes None as the session"
    ));

    let found = session_problems(
        &bot_only,
        &[
            ("channels/bot.rs", "ensure_interactions_allowed_in(", ""),
            (
                "channels/bot.rs",
                "ensure_interactions_allowed_in(",
                "twice",
            ),
            ("channels/bot.rs", "insert_poll(", "not a session call"),
        ],
    );
    assert_eq!(found.len(), 3, "{:#?}", found);
    assert!(found
        .iter()
        .any(|problem| problem.ends_with("listed in SESSIONLESS twice")));
    assert!(found
        .iter()
        .any(|problem| problem.ends_with("SESSIONLESS row without a reason")));
    assert!(found
        .iter()
        .any(|problem| problem.ends_with("which is not in SESSION_CALLS")));

    // Control: every call passes a session or has a row, no stale rows
    let mut clean = bot_only;
    clean.insert(
        "channels/passes.rs".to_string(),
        files["channels/passes.rs"].clone(),
    );
    let found = session_problems(
        &clean,
        &[(
            "channels/bot.rs",
            "ensure_interactions_allowed_in(",
            "a bot holds no session",
        )],
    );
    assert!(found.is_empty(), "{:#?}", found);
}
