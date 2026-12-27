//! Guest access: which route files may let a guest in.
//!
//! Every ordinary request guard (`User`, `Session`, `Account`) refuses a
//! guest. Two guards let a guest through: `GuestOrUser`, and
//! `GuestOrUserSession`, which applies the same rules and hands the route
//! the session as well as the user. A route is open to guests exactly when
//! it takes one of them. The second name contains the first, which is what
//! the scans look for, so "the guard" below means either. This scan keeps
//! the list of such routes in one reviewed place:
//!
//! - a route file whose code (comments and inline `#[cfg(test)]` modules
//!   cut) names the guard must have a row in `GUEST_ROUTES`, with the reason;
//! - a row whose file is gone, or no longer names the guard, fails, so the
//!   table cannot go stale;
//! - outside the route files, nothing in the workspace may name the guard
//!   except the files in `GUARD_HOME` that define and export it. That covers
//!   the other Rocket service (voice-ingress) and any helper or type alias
//!   that would let a route take the guard under another name.
//!
//! One more rule covers a route that is open to guests. Permission checks on
//! a thread are made against its parent channel, so a route file that takes
//! the guard and calls `permission_target` must call
//! `refuse_guest_in_thread` before it does; otherwise a guest would get the
//! parent's permissions inside a thread. A route that fetches the parent by
//! hand is not seen by this rule (see `thread_rule` for its limits).
//!
//! The guard that hands over the session is held to a shorter list of its
//! own. A route that takes it holds a guest's session, so
//! `SESSION_GUARD_ROUTES` names the route files that may, and fails the same
//! two ways.
//!
//! Under the guards sit five layers that hand over a session without
//! refusing a guest, each safe only because of the few files that use it:
//! the `RawSession` lookup guard, the two lookups beneath it that also
//! check the account, the `fetch_session_by_token` call beneath those, the
//! writing of a session row, and the call that makes a guest's session.
//! `RAW_SESSION_HOME`, `SESSION_GATE_HOME`, `SESSION_LOOKUP_HOME`,
//! `SESSION_MINT_HOME` and `GUEST_MINT_HOME` list those files, over every crate, and fail the
//! same two ways: on a file that uses the layer without a row, and on a row
//! whose file no longer does.
//!
//! The scans above read code with comments and inline test modules cut, and
//! the two cutters can be fooled (a brace left open in a string, a test
//! module marked in a way they do not know). So one more scan trusts
//! neither: a route file that so much as mentions the guard, anywhere in
//! its text, has a row in `GUEST_ROUTES` or in `GUARD_ONLY_MENTIONED`.
//!
//! Guest access ships switched off: while it is off the guard refuses every
//! guest, so the routes listed here are open to nobody new.
//!
//! Adding a row is a security decision, not a way to make this test pass.
//! The routes a guest may reach are an allowlist in the guest access plan;
//! a file belongs here only if the plan lists its route, and the route still
//! has to check for itself what a guest may do there.
//!
//! The scan is textual, so it catches a new file. What a guest token really
//! gets on each mounted route is checked by `guest_walk_tests`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::e2ee_only_scan_tests::{is_test_only, without_test_modules};
use crate::util::test::{without_comments, without_whitespace};

/// The guard's name. A use, an import, an alias and a qualified path all
/// contain it. So does `GuestOrUserSession`, the guard that hands over the
/// session too: every scan here counts both.
const GUARD: &str = "GuestOrUser";

/// The guard that hands the route the session as well as the user. It is
/// counted wherever the guard is, and the route files that take it are
/// listed a second time, in `SESSION_GUARD_ROUTES`.
const SESSION_GUARD: &str = "GuestOrUserSession";

/// Route files that take the guard, relative to the routes directory, each
/// with the reason a guest is let in there. In path order.
///
/// A file is listed, not a route: `channels/poll_fetch.rs` holds two routes
/// and opens one. `guest_walk_tests` has the list by route, and checks that
/// its files are these.
pub(super) const GUEST_ROUTES: &[(&str, &str)] = &[
    (
        "channels/channel_ack.rs",
        "marks a channel the guest can view as read; refused in a thread",
    ),
    (
        "channels/channel_fetch.rs",
        "a channel the guest can view; refused in a thread",
    ),
    (
        "channels/message_delete.rs",
        "the guest's own message, in a channel it can still view; refused in a thread",
    ),
    (
        "channels/message_edit.rs",
        "the guest's own message, under the same guest chat checks as a send; refused in a thread",
    ),
    (
        "channels/message_fetch.rs",
        "one message of a channel the guest can view; refused in a thread",
    ),
    (
        "channels/message_query.rs",
        "history of a channel the guest can read; refused in a thread",
    ),
    (
        "channels/message_react.rs",
        "unicode and own-server emoji, rate limited per guest; refused in a thread",
    ),
    (
        "channels/message_send.rs",
        "plain text in a channel open to the guest, under the guest chat checks; refused in a \
         thread",
    ),
    (
        "channels/message_unreact.rs",
        "the guest's own reaction only; refused in a thread",
    ),
    (
        "channels/poll_fetch.rs",
        "the single poll read only, so poll cards render; the bulk fetch in this file stays on \
         `User`",
    ),
    (
        "channels/voice_join.rs",
        "`call`, the call join: only a voice channel of the guest's own server that is Open and \
         has guests turned on, and only without a device; the route refuses a guest in every \
         other channel, a thread included",
    ),
    (
        "guest/upgrade.rs",
        "a guest turns its own account into a full one; refuses a caller that is not a guest; \
         touches no channel",
    ),
    (
        "onboard/hello.rs",
        "tells a guest it needs no onboarding, and answers 401 once the guest has expired or is \
         being removed",
    ),
    (
        "policy/acknowledge_policy_changes.rs",
        "the guest's own acknowledgement",
    ),
    (
        "safety/report_content.rs",
        "a guest may report content of its own server, five times an hour, with the server's copy \
         as the only evidence",
    ),
    (
        "servers/emoji_list.rs",
        "the emoji of the guest's own server",
    ),
    (
        "servers/member_fetch.rs",
        "a member of the guest's own server, to show names in chat",
    ),
    (
        "servers/member_fetch_all.rs",
        "the member list of the guest's own server",
    ),
    (
        "servers/roles_fetch.rs",
        "a role of the guest's own server, to show role colors",
    ),
    (
        "servers/server_ack.rs",
        "marks the guest's own server as read; threads are skipped for a guest",
    ),
    (
        "servers/server_delete.rs",
        "lets a guest leave its server, which removes the guest; a guest never deletes a server",
    ),
    (
        "servers/server_fetch.rs",
        "the one server the guest is a member of, while it takes guests; channels are filtered by \
         the guest's permissions",
    ),
    (
        "session/logout.rs",
        "a guest that logs out is removed; everyone else is unchanged",
    ),
    (
        "sync/get_unreads.rs",
        "the guest's own unread rows; the client cannot start without them",
    ),
    (
        "users/fetch_self.rs",
        "the guest's own user; the client needs it to start",
    ),
    (
        "users/fetch_user.rs",
        "resolves the guest's own id; any other user is refused by the user permission check",
    ),
];

/// Route files that mention the guard only where it opens nothing (a
/// comment, a string, an inline test module), relative to the routes
/// directory, each with what the mention is
const GUARD_ONLY_MENTIONED: &[(&str, &str)] = &[(
    "guest/create.rs",
    "its tests pin that the creation route takes no session guard, this one included",
)];

/// Route files that take `GuestOrUserSession`, relative to the routes
/// directory, each with what the route needs a guest's session for. Every
/// file here has a row in `GUEST_ROUTES` as well.
const SESSION_GUARD_ROUTES: &[(&str, &str)] = &[(
    "channels/voice_join.rs",
    "a seat in a call is recorded against the session that joined, and a device seat is \
     checked against it",
)];

/// The files outside the route files that name the guard, relative to
/// `crates/`, each with why
const GUARD_HOME: &[(&str, &str)] = &[
    (
        "core/database/src/models/users/guest_guard.rs",
        "defines both guards",
    ),
    (
        "core/database/src/models/users/mod.rs",
        "exports both guards from the database crate",
    ),
];

/// Where the route files sit under `crates/`
const ROUTES_PREFIX: &str = "delta/src/routes/";

/// Whether `source` names the guard in code: comments and inline
/// `#[cfg(test)]` modules do not count
fn uses_guard(source: &str) -> bool {
    // The plain search first, so the comment cutter only ever runs on the
    // few files that mention the guard at all
    source.contains(GUARD)
        && without_test_modules(&without_whitespace(&without_comments(source))).contains(GUARD)
}

/// Whether `source` names the guard that hands over the session in code
fn uses_session_guard(source: &str) -> bool {
    source.contains(SESSION_GUARD) && code_of(source).contains(SESSION_GUARD)
}

/// Everything wrong between the route files that take the guard that hands
/// over the session (`files`, each with whether it does) and `table`: a file
/// that takes it without a row, and every bad row (listed twice, no reason,
/// file gone, the file no longer takes it, or no row in `open`, the list of
/// every route file a guest may reach)
fn session_guard_problems(
    files: &BTreeMap<String, bool>,
    table: &[(&str, &str)],
    open: &[(&str, &str)],
) -> Vec<String> {
    let open: BTreeSet<&str> = open.iter().map(|(file, _)| *file).collect();
    let mut found = Vec::new();
    let mut listed = BTreeSet::new();

    for (file, reason) in table {
        if !listed.insert(*file) {
            found.push(format!("{}: listed in SESSION_GUARD_ROUTES twice", file));
        }
        if reason.trim().is_empty() {
            found.push(format!("{}: SESSION_GUARD_ROUTES row without a reason", file));
        }
        match files.get(*file) {
            None => found.push(format!(
                "{}: SESSION_GUARD_ROUTES row for a file that does not exist: drop it",
                file
            )),
            Some(false) => found.push(format!(
                "{}: SESSION_GUARD_ROUTES row, but the file no longer takes `{}`: drop it",
                file, SESSION_GUARD
            )),
            Some(true) => {}
        }
        if !open.contains(*file) {
            found.push(format!(
                "{}: SESSION_GUARD_ROUTES row without a GUEST_ROUTES row",
                file
            ));
        }
    }

    for (file, uses) in files {
        if *uses && !listed.contains(file.as_str()) {
            found.push(format!(
                "{}: takes `{}` but has no row in SESSION_GUARD_ROUTES: the route would hold a \
                 guest's session. Take `{}` instead, or add a row with the reason if the guest \
                 access plan gives this route the session",
                file, SESSION_GUARD, GUARD
            ));
        }
    }

    found
}

/// The call that swaps a channel for the one its permissions come from: for
/// a thread, its parent. Matched on code with every whitespace character
/// removed, like the guard.
const RESOLVES_PARENT: &str = "permission_target(";

/// The call that refuses a guest on a thread, matched the same way
const REFUSES_THREAD: &str = "refuse_guest_in_thread(";

/// What the thread rule makes of one route file
#[derive(Debug, PartialEq)]
enum ThreadRule {
    /// Does not take the guard, so no guest gets in: not examined
    ClosedToGuests,
    /// Takes the guard and never resolves a parent channel
    NoParent,
    /// Refuses a guest in a thread before it first resolves a parent
    Refuses,
    /// Resolves a parent and never refuses a guest in a thread
    NeverRefuses,
    /// Refuses a guest in a thread only after it has resolved a parent
    RefusesTooLate,
}

/// The thread rule for one route file, on its code (comments and inline
/// `#[cfg(test)]` modules cut).
///
/// Permission checks on a thread are made against its parent channel, which
/// a route gets from `Channel::permission_target`. The parent alone does not
/// say that the request was for a thread, so a guest would get whatever the
/// parent allows. `Channel::refuse_guest_in_thread` closes that, and it has
/// to run on the channel the request named, before the parent is resolved.
/// So a file that takes the guard and calls `permission_target` must call
/// `refuse_guest_in_thread`, and its first call must come first.
///
/// Known limits, because the scan is textual:
///
/// - a route that fetches a thread's parent by hand (reads `parent_channel`
///   and fetches that channel) instead of calling `permission_target` is not
///   seen at all;
/// - only the first call of each kind is compared, over the whole file. A
///   file that resolves two parents (a source and a destination), or holds
///   two routes, passes with a single refusal at the top;
/// - a call made inside a helper in another file is not seen.
///
/// Review still has to cover those; `guest_walk_tests` checks what a guest
/// token really gets.
fn thread_rule(source: &str) -> ThreadRule {
    let code = without_test_modules(&without_whitespace(&without_comments(source)));
    if !code.contains(GUARD) {
        return ThreadRule::ClosedToGuests;
    }

    match (code.find(RESOLVES_PARENT), code.find(REFUSES_THREAD)) {
        (None, _) => ThreadRule::NoParent,
        (Some(_), None) => ThreadRule::NeverRefuses,
        (Some(resolved), Some(refused)) if refused < resolved => ThreadRule::Refuses,
        (Some(_), Some(_)) => ThreadRule::RefusesTooLate,
    }
}

/// What is wrong with route file `file` under the thread rule, if anything
fn thread_problem(file: &str, source: &str) -> Option<String> {
    let wrong = match thread_rule(source) {
        ThreadRule::ClosedToGuests | ThreadRule::NoParent | ThreadRule::Refuses => return None,
        ThreadRule::NeverRefuses => "never calls `refuse_guest_in_thread`",
        ThreadRule::RefusesTooLate => "calls `refuse_guest_in_thread` only after it",
    };

    Some(format!(
        "{}: takes `{}` and calls `permission_target`, but {}. Permission checks on a thread \
         are made against its parent channel, so a guest would get the parent's permissions \
         inside a thread. Add `channel.refuse_guest_in_thread(&user)?;` on the channel the \
         request named, before the first `permission_target` call",
        file, GUARD, wrong
    ))
}

/// Every non-test `.rs` file under `root`, relative and `/`-separated, with
/// what `uses` makes of its source
fn source_files(root: &Path, uses: fn(&str) -> bool) -> BTreeMap<String, bool> {
    let mut found = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];

    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("read {}: {}", dir.display(), error));
        for entry in entries {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                let name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                // Build output and tool directories hold no source of ours
                if name != "target" && name != "node_modules" && !name.starts_with('.') {
                    pending.push(path);
                }
                continue;
            }
            if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
                continue;
            }

            let relative = path
                .strip_prefix(root)
                .expect("under the scanned directory")
                .to_string_lossy()
                .replace('\\', "/");
            if is_test_only(&relative) {
                continue;
            }

            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {}", path.display(), error));
            found.insert(relative, uses(&source));
        }
    }

    found
}

/// Every file that names the guard and has no row in `table`
fn unlisted(files: &BTreeMap<String, bool>, table: &[(&str, &str)], name: &str) -> Vec<String> {
    let listed: BTreeSet<&str> = table.iter().map(|(file, _)| *file).collect();

    files
        .iter()
        .filter(|(file, uses)| **uses && !listed.contains(file.as_str()))
        .map(|(file, _)| {
            format!(
                "{}: names `{}` but has no row in {}: a guest could reach it. Take `User` \
                 instead, or add a row with the reason if the guest access plan lists this route",
                file, GUARD, name
            )
        })
        .collect()
}

/// Every bad row of `table`: listed twice, no reason, file gone, or the file
/// no longer names the guard
fn bad_rows(files: &BTreeMap<String, bool>, table: &[(&str, &str)], name: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut listed = BTreeSet::new();

    for (file, reason) in table {
        if !listed.insert(*file) {
            found.push(format!("{}: listed in {} twice", file, name));
        }
        if reason.trim().is_empty() {
            found.push(format!("{}: {} row without a reason", file, name));
        }
        match files.get(*file) {
            None => found.push(format!(
                "{}: {} row for a file that does not exist: drop it",
                file, name
            )),
            Some(false) => found.push(format!(
                "{}: {} row, but the file no longer names `{}`: drop it",
                file, name, GUARD
            )),
            Some(true) => {}
        }
    }

    found
}

/// The lookup guard under `Session`, `User` and `Account`: the session a
/// request's token belongs to, a guest's included. A use, an import, an
/// alias and a qualified path all contain the name.
const RAW_SESSION: &str = "RawSession";

/// The database call under every guard, which returns a guest session like
/// any other. Matched on code with every whitespace character removed.
const LOOKS_UP_SESSION: &str = "fetch_session_by_token(";

/// The two calls built on that lookup. Each reads the account as well and
/// refuses a session whose account may not sign in; neither looks at the
/// guest mark. Matched the same way
const PASSES_SESSION_GATE: [&str; 2] = ["fetch_live_session_by_token(", "fetch_session_gate("];

/// The database call that writes a session row, matched the same way
const SAVES_SESSION: &str = "save_session(";

/// The database call that stores a new session row, matched the same way
const INSERTS_SESSION: &str = "insert_session(";

/// How a struct literal of a type called `Session` starts, matched the same
/// way
const SESSION_LITERAL: &str = "Session{";

/// The field the stored session has and the API session does not; see
/// `builds_session`
const SESSION_ONLY_FIELD: &str = "guest";

/// The files that name `RawSession`, relative to `crates/`, each with why a
/// guest session is safe there
const RAW_SESSION_HOME: &[(&str, &str)] = &[
    (
        "core/database/src/models/sessions/rocket.rs",
        "defines it, and builds the `Session` guard on it, which refuses a guest session",
    ),
    (
        "core/database/src/models/sessions/mod.rs",
        "exports it from the database crate",
    ),
    (
        "core/database/src/models/users/guest_guard.rs",
        "the `GuestOrUser` and `GuestOrUserSession` guards: each loads the user and applies \
         the guest rules itself",
    ),
    (
        "core/ratelimits/src/rocket.rs",
        "the rate limiter: reads the session id to pick a bucket, and nothing else",
    ),
];

/// The files that contain `fetch_session_by_token(`, relative to `crates/`,
/// each with why a guest session is safe there
const SESSION_LOOKUP_HOME: &[(&str, &str)] = &[
    (
        "core/database/src/models/sessions/ops.rs",
        "declares the call",
    ),
    (
        "core/database/src/models/sessions/ops/mongodb.rs",
        "the MongoDB driver's lookup",
    ),
    (
        "core/database/src/models/sessions/ops/reference.rs",
        "the reference driver's lookup",
    ),
    (
        "core/database/src/models/sessions/live.rs",
        "the one lookup under every guard: reads the session, then its account, and \
         refuses a session whose account may not sign in; SESSION_GATE_HOME lists who \
         may call it",
    ),
];

/// The files that contain `fetch_live_session_by_token(` or
/// `fetch_session_gate(`, relative to `crates/`, each with why a guest
/// session is safe there
const SESSION_GATE_HOME: &[(&str, &str)] = &[
    (
        "core/database/src/models/sessions/live.rs",
        "defines both calls",
    ),
    (
        "core/database/src/models/sessions/rocket.rs",
        "the one lookup behind `RawSession`; RAW_SESSION_HOME lists who may take that",
    ),
    (
        "core/database/src/models/sessions/axum.rs",
        "the one lookup behind the axum guards, and the axum `Session` guard, which \
         refuses a guest session right after it; the lookup helper is private to the \
         database crate, where the axum `User` and `Account` guards refuse a guest too",
    ),
    (
        "core/database/src/models/users/model.rs",
        "two lookups. `User::from_token` refuses a guest session, then a guest user. \
         `User::from_token_for_events` (the events server, its only caller) is the one \
         lookup that admits a guest: both marks, time left, and guest access on",
    ),
];

/// The files that build a `Session` or contain `save_session(` or
/// `insert_session(`, relative to `crates/`, each with why no guest gets a
/// session there
const SESSION_MINT_HOME: &[(&str, &str)] = &[
    (
        "core/database/src/models/accounts/model.rs",
        "`Account::create_session`, where every ordinary session is made: refuses a guest \
         account and writes `guest: false`; and `Account::create_guest_session`, the one \
         place a guest's session is made: writes `guest: true` only for a stored, unexpired \
         guest user whose account has no email and no password. GUEST_MINT_HOME lists who \
         may call that: `routes/guest/create.rs` alone",
    ),
    (
        "core/database/src/models/sessions/model.rs",
        "`Session::save`: writes back a session the caller already holds, and builds none",
    ),
    (
        "core/database/src/models/sessions/ops.rs",
        "declares both calls",
    ),
    (
        "core/database/src/models/sessions/ops/mongodb.rs",
        "the MongoDB driver's two writes",
    ),
    (
        "core/database/src/models/sessions/ops/reference.rs",
        "the reference driver's two writes",
    ),
];

/// The call that makes a guest's session, matched on code with every
/// whitespace character removed
const MINTS_GUEST_SESSION: &str = "create_guest_session(";

/// The files that call `create_guest_session(`, relative to `crates/`, each
/// with why it may. The definition in the account model is not a call and
/// has no row.
const GUEST_MINT_HOME: &[(&str, &str)] = &[(
    "delta/src/routes/guest/create.rs",
    "guest creation, the one place a guest is made: the call comes after the switch, the \
     caps, the captcha, the invite and the Welcome refusal",
)];

/// One of the layers under the guards that hand over a session without
/// refusing a guest, as the messages describe it
struct Layer {
    /// The name of its table
    table: &'static str,
    /// What a file that uses it does, to follow "the file"
    does: &'static str,
    /// Why the files that use it are listed, and what to do instead
    why: &'static str,
}

const RAW_SESSION_LAYER: Layer = Layer {
    table: "RAW_SESSION_HOME",
    does: "names `RawSession`",
    why: "`RawSession` is the token lookup that accepts a guest session; the `Session`, \
          `User` and `Account` guards are closed to guests only because they refuse one \
          after it. Take `Session` or `User` instead",
};

const SESSION_LOOKUP_LAYER: Layer = Layer {
    table: "SESSION_LOOKUP_HOME",
    does: "calls `fetch_session_by_token`",
    why: "The call returns a guest session like any other, so each caller has to refuse a \
          guest itself, and one that forgets lets a guest token in. Go through a guard \
          (`Session`, `User`) or `User::from_token` instead; \
          `User::from_token_for_events` is the lookup that admits a live guest, and it is \
          for the events server only",
};

const SESSION_GATE_LAYER: Layer = Layer {
    table: "SESSION_GATE_HOME",
    does: "calls `fetch_live_session_by_token` or `fetch_session_gate`",
    why: "Both calls check the account behind a session and neither checks the guest mark: \
          they hand back a guest session like any other, so each caller has to refuse a \
          guest itself, and one that forgets lets a guest token in. Go through a guard \
          (`Session`, `User`) or `User::from_token` instead",
};

const SESSION_MINT_LAYER: Layer = Layer {
    table: "SESSION_MINT_HOME",
    does: "builds a `Session` or calls `save_session` or `insert_session`",
    why: "The `Session` and `Account` guards trust a session row without loading its user, \
          which is safe only while every session is made in `accounts/model.rs`: by \
          `Account::create_session`, which refuses a guest account, or by \
          `Account::create_guest_session`, which marks the session and refuses everyone but \
          a live guest (its only caller is `routes/guest/create.rs`). To sign an account \
          in, call `Account::create_session`; to change a session that exists, call the \
          write for the one field that changes (`rename_session`, \
          `set_session_subscription`), which cannot bring back a row that is gone",
};

const GUEST_MINT_LAYER: Layer = Layer {
    table: "GUEST_MINT_HOME",
    does: "calls `create_guest_session`",
    why: "The call marks a session as a guest's for any stored, live guest user. The \
          switch on the server, the creation caps, the captcha, the invite and the \
          Welcome refusal all sit in the creation route in front of it, so a second \
          caller would make guests past every one of them. Go through `POST /auth/guest` \
          instead",
};

/// The code of `source`: comments and inline `#[cfg(test)]` modules cut,
/// every whitespace character removed
fn code_of(source: &str) -> String {
    without_test_modules(&without_whitespace(&without_comments(source)))
}

/// Whether `source` names `RawSession` in code
fn names_raw_session(source: &str) -> bool {
    source.contains(RAW_SESSION) && code_of(source).contains(RAW_SESSION)
}

/// Whether `source` looks a session up by its token in code. The trait's
/// declaration and the drivers' definitions of the call count as well.
fn looks_up_session(source: &str) -> bool {
    source.contains("fetch_session_by_token") && code_of(source).contains(LOOKS_UP_SESSION)
}

/// Whether `source` calls one of the two lookups that check the account, in
/// code. Their definitions count as well.
fn passes_session_gate(source: &str) -> bool {
    source.contains("fetch_") && {
        let code = code_of(source);
        PASSES_SESSION_GATE.iter().any(|call| code.contains(call))
    }
}

/// Whether `source` creates a session in code: it calls `save_session` or
/// `insert_session` (the trait's declarations and the drivers' definitions
/// count as well), or it builds the stored session (see `builds_session`)
fn mints_session(source: &str) -> bool {
    // The plain search first, so the comment cutter only runs on the files
    // that mention a session at all. Each call is looked for by its own
    // name: a file can make one without the type's name anywhere in it.
    if !source.contains("Session")
        && !source.contains("save_session")
        && !source.contains("insert_session")
    {
        return false;
    }

    let code = code_of(source);
    code.contains(SAVES_SESSION) || code.contains(INSERTS_SESSION) || builds_session(&code)
}

/// How many times `code` (comments, whitespace and inline test modules cut)
/// calls `create_guest_session`. The definition (`fn create_guest_session(`)
/// is not a call, and `create_guest_session_with(` is another name.
fn guest_mint_calls(code: &str) -> usize {
    code.match_indices(MINTS_GUEST_SESSION)
        .filter(|(at, _)| !code[..*at].ends_with("fn"))
        .count()
}

/// Whether `source` calls `create_guest_session` in code
fn mints_guest_session(source: &str) -> bool {
    source.contains("create_guest_session") && guest_mint_calls(&code_of(source)) > 0
}

/// Whether `source` holds the guard's name anywhere at all: code, comments,
/// strings and test modules alike
fn mentions_guard(source: &str) -> bool {
    source.contains(GUARD)
}

/// The code of one workspace file, given relative to `crates/`
fn code_at(file: &str) -> String {
    let path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/..")).join(file);
    let source = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {}", path.display(), error));
    code_of(&source)
}

/// Whether `code` (comments, whitespace and inline test modules cut) holds a
/// struct literal of the stored session, `revolt_database::Session`.
///
/// Many things are called `Session`, and with the whitespace gone a keyword
/// runs into the name, so `Session{` alone says little. An occurrence counts
/// when all three hold:
///
/// 1. The name is `Session` on its own. The letters, digits and `_` right
///    before it are read as one word, and that word must be empty or one of
///    the keywords an expression can follow: `return`, `break`, `mut` (as in
///    `&mut Session { .. }`). So `RawSession {`, `MFASession {` and
///    `EventV1::DeleteSession {` are other names, and `struct Session {`,
///    `impl Session {`, `impl X for Session {` and the pattern of
///    `let Session { .. } = ..` or `if let Session { .. } = ..` are not
///    literals.
/// 2. It is not written `v0::Session {`, which is the API model.
/// 3. Between its braces, at the top level, there is a field named `guest`
///    (`guest: ..` or the shorthand `guest`), or the rest is filled in from
///    another value (`..other`; the bare `..` of a pattern is not that). A
///    literal has to name every field or fill the rest in, and only the
///    stored session has that field. This is what tells it from the API
///    model built as a bare `Session { .. }` where the two are converted,
///    from an enum variant called `Session`, and from the body of a function
///    that returns one (`-> Session { .. }`).
///
/// Known limits, because the scan is textual. Not seen: a session built as
/// `Self { .. }` inside `impl Session`, under an alias (`use .. Session as
/// S`), by a macro, or decoded from JSON or BSON, and a row put in the
/// `sessions` collection by anything but `save_session` and
/// `insert_session`. Counted
/// though it builds no session: a pattern that binds `guest` outside a `let`
/// (a match arm, a function argument), and a literal of another type called
/// `Session` that has a `guest` field or fills the rest in from another
/// value. Those fail loudly and want a look.
fn builds_session(code: &str) -> bool {
    code.match_indices(SESSION_LITERAL).any(|(at, literal)| {
        names_the_session_type(&code[..at]) && has_session_fields(&code[at + literal.len()..])
    })
}

/// Rules 1 and 2 of `builds_session`, on the code before a `Session{`
fn names_the_session_type(before: &str) -> bool {
    let word_len: usize = before
        .chars()
        .rev()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .map(char::len_utf8)
        .sum();

    match &before[before.len() - word_len..] {
        "" => !before.ends_with("v0::"),
        "return" | "break" | "mut" => true,
        _ => false,
    }
}

/// Rule 3 of `builds_session`, on the code after a `Session{`
fn has_session_fields(body: &str) -> bool {
    // The fields: what the top-level commas separate, up to the brace that
    // closes the literal
    let mut fields = vec![String::new()];
    let mut depth = 0usize;
    for c in body.chars() {
        match c {
            '{' | '(' | '[' => depth += 1,
            '}' | ')' | ']' if depth == 0 => break,
            '}' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                fields.push(String::new());
                continue;
            }
            _ => {}
        }
        fields.last_mut().expect("never empty").push(c);
    }

    fields.iter().any(|field| {
        let named = field
            .strip_prefix(SESSION_ONLY_FIELD)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'));
        let filled_in = field.starts_with("..") && field.as_str() != "..";
        named || filled_in
    })
}

/// Everything wrong between one layer and its table: a file that uses the
/// layer without a row, and every bad row (listed twice, no reason, file
/// gone, or the file no longer uses the layer)
fn layer_problems(
    files: &BTreeMap<String, bool>,
    table: &[(&str, &str)],
    layer: &Layer,
) -> Vec<String> {
    let mut found = Vec::new();
    let mut listed = BTreeSet::new();

    for (file, reason) in table {
        if !listed.insert(*file) {
            found.push(format!("{}: listed in {} twice", file, layer.table));
        }
        if reason.trim().is_empty() {
            found.push(format!("{}: {} row without a reason", file, layer.table));
        }
        match files.get(*file) {
            None => found.push(format!(
                "{}: {} row for a file that does not exist: drop it",
                file, layer.table
            )),
            Some(false) => found.push(format!(
                "{}: {} row, but the file no longer {}: drop it",
                file, layer.table, layer.does
            )),
            Some(true) => {}
        }
    }

    for (file, uses) in files {
        if *uses && !listed.contains(file.as_str()) {
            found.push(format!(
                "{}: {} but has no row in {}. {}. Adding a row is a security decision, not a \
                 way to make this test pass: a guest session reaches whatever is listed, so \
                 the file has to be reviewed for what it does with one",
                file, layer.does, layer.table, layer.why
            ));
        }
    }

    found
}

/// The route files, relative to the routes directory, with whether each
/// names the guard
fn route_files() -> BTreeMap<String, bool> {
    let files = source_files(
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes")),
        uses_guard,
    );

    // The scan reads the real tree
    for file in ["users/fetch_self.rs", "channels/message_send.rs", "mod.rs"] {
        assert!(files.contains_key(file), "{}: not scanned", file);
    }
    assert!(
        files.len() > 200,
        "only {} route files scanned",
        files.len()
    );

    files
}

/// Every source file of the workspace's crates, relative to `crates/`, with
/// whether it names the guard
fn workspace_files() -> BTreeMap<String, bool> {
    workspace_files_where(uses_guard)
}

/// Every source file of the workspace's crates, relative to `crates/`, with
/// what `uses` makes of its source
fn workspace_files_where(uses: fn(&str) -> bool) -> BTreeMap<String, bool> {
    let files = source_files(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/..")), uses);

    // The scan reads the real tree: this crate, the crate that owns the
    // guards, and the other service that mounts Rocket routes
    for file in [
        "delta/src/main.rs",
        "delta/src/routes/users/fetch_self.rs",
        "core/database/src/models/users/rocket.rs",
        "daemons/voice-ingress/src/main.rs",
    ] {
        assert!(files.contains_key(file), "{}: not scanned", file);
    }
    assert!(
        files.len() > 500,
        "only {} workspace files scanned",
        files.len()
    );

    files
}

#[test]
fn every_route_file_that_takes_the_guest_guard_is_listed() {
    let found = unlisted(&route_files(), GUEST_ROUTES, "GUEST_ROUTES");
    assert!(found.is_empty(), "Guest route scan:\n{}", found.join("\n"));
}

#[test]
fn every_listed_guest_route_file_still_takes_the_guard() {
    let found = bad_rows(&route_files(), GUEST_ROUTES, "GUEST_ROUTES");
    assert!(found.is_empty(), "Guest route scan:\n{}", found.join("\n"));
}

#[test]
fn every_guest_route_that_resolves_a_parent_refuses_guests_in_threads() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes"));
    let read = |file: &str| -> String {
        let path = root.join(file);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {}", path.display(), error))
    };
    let files = route_files();

    // The rule matches two calls by name. Both names are still the real
    // ones: route files call the first, and the channel model defines both.
    // A rename has to be made here as well, or the rule goes quiet.
    let resolving = files
        .keys()
        .filter(|file| read(file.as_str()).contains(RESOLVES_PARENT))
        .count();
    assert!(
        resolving > 10,
        "only {} route files call `{}`: was it renamed?",
        resolving,
        RESOLVES_PARENT
    );
    let model_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../core/database/src/models/channels/model.rs"
    );
    let model = without_whitespace(
        &std::fs::read_to_string(model_path)
            .unwrap_or_else(|error| panic!("read {}: {}", model_path, error)),
    );
    for definition in ["pubasyncfnpermission_target<", "pubfnrefuse_guest_in_thread("] {
        assert!(
            model.contains(definition),
            "the channel model no longer has `{}`: was it renamed?",
            definition
        );
    }

    let mut found = Vec::new();
    for (file, uses) in &files {
        if !*uses {
            continue;
        }

        let source = read(file.as_str());
        assert_ne!(
            thread_rule(&source),
            ThreadRule::ClosedToGuests,
            "{}: the two scans disagree on whether it takes the guard",
            file
        );
        found.extend(thread_problem(file, &source));
    }
    assert!(found.is_empty(), "Guest thread scan:\n{}", found.join("\n"));
}

#[test]
fn nothing_outside_the_route_files_names_the_guest_guard() {
    let outside: BTreeMap<String, bool> = workspace_files()
        .into_iter()
        .filter(|(file, _)| !file.starts_with(ROUTES_PREFIX))
        .collect();

    let mut found = unlisted(&outside, GUARD_HOME, "GUARD_HOME");
    found.extend(bad_rows(&outside, GUARD_HOME, "GUARD_HOME"));
    assert!(found.is_empty(), "Guest guard scan:\n{}", found.join("\n"));
}

#[test]
fn no_other_route_file_so_much_as_mentions_the_guest_guard() {
    // Which files take the guard is decided on code with comments and
    // inline test modules cut. This reads the text as it is, so a file the
    // cutters got wrong still has to be listed by hand, in one table or the
    // other.
    let takes = route_files();
    let mentions = source_files(
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes")),
        mentions_guard,
    );
    let open: BTreeSet<&str> = GUEST_ROUTES.iter().map(|(file, _)| *file).collect();
    let quiet: BTreeSet<&str> = GUARD_ONLY_MENTIONED
        .iter()
        .map(|(file, _)| *file)
        .collect();

    let mut found = Vec::new();
    for (file, mentioned) in &mentions {
        if *mentioned && !open.contains(file.as_str()) && !quiet.contains(file.as_str()) {
            found.push(format!(
                "{}: mentions `{}` and has no row in GUEST_ROUTES or GUARD_ONLY_MENTIONED. If \
                 the route is not meant for guests, word the comment or the test without the \
                 name; if the mention has to stay, add a GUARD_ONLY_MENTIONED row saying what \
                 it is, after checking by eye that no route in the file takes the guard",
                file, GUARD
            ));
        }
    }

    found.extend(bad_rows(
        &mentions,
        GUARD_ONLY_MENTIONED,
        "GUARD_ONLY_MENTIONED",
    ));
    for (file, _) in GUARD_ONLY_MENTIONED {
        if takes.get(*file) == Some(&true) {
            found.push(format!(
                "{}: GUARD_ONLY_MENTIONED row, but the file takes `{}` in code: it belongs in \
                 GUEST_ROUTES, with the reason a guest is let in",
                file, GUARD
            ));
        }
        if open.contains(*file) {
            found.push(format!(
                "{}: listed in both GUEST_ROUTES and GUARD_ONLY_MENTIONED",
                file
            ));
        }
    }
    assert!(found.is_empty(), "Guest guard mention scan:\n{}", found.join("\n"));

    // Every file that takes the guard mentions it, so the two readings of
    // the tree agree where they must
    for (file, uses) in &takes {
        assert!(
            !*uses || mentions.get(file) == Some(&true),
            "{}: takes the guard without mentioning it",
            file
        );
    }
}

/// Fails if: a route file other than the listed ones takes the guard that
/// hands over a guest's session, a listed file stops taking it, or the two
/// guards are no longer the only ones the guard's home defines.
#[test]
fn only_the_listed_route_files_take_the_guard_that_hands_over_the_session() {
    let files = source_files(
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes")),
        uses_session_guard,
    );
    let found = session_guard_problems(&files, SESSION_GUARD_ROUTES, GUEST_ROUTES);
    assert!(
        found.is_empty(),
        "Guest session guard scan:\n{}",
        found.join("\n")
    );

    // Both guards are still defined under these names, where GUARD_HOME says
    // they are, and there is no third. A rename has to be made here as well,
    // or the scans go quiet.
    let home = code_at("core/database/src/models/users/guest_guard.rs");
    assert!(
        home.contains("pubstructGuestOrUser(pubUser);"),
        "`GuestOrUser` is no longer defined in `guest_guard.rs`: was it renamed or moved?"
    );
    assert!(
        home.contains("pubstructGuestOrUserSession{"),
        "`GuestOrUserSession` is no longer defined in `guest_guard.rs`: was it renamed or moved?"
    );
    assert_eq!(
        home.matches("pubstructGuestOrUser").count(),
        2,
        "`guest_guard.rs` no longer defines exactly two guards that take a guest: a third \
         wants a look, and a list of the routes that may take it"
    );
}

#[test]
fn only_the_listed_files_name_the_raw_session_lookup() {
    let files = workspace_files_where(names_raw_session);
    let found = layer_problems(&files, RAW_SESSION_HOME, &RAW_SESSION_LAYER);
    assert!(found.is_empty(), "Raw session scan:\n{}", found.join("\n"));
}

#[test]
fn only_the_listed_files_look_a_session_up_by_token() {
    let files = workspace_files_where(looks_up_session);
    let found = layer_problems(&files, SESSION_LOOKUP_HOME, &SESSION_LOOKUP_LAYER);
    assert!(found.is_empty(), "Session lookup scan:\n{}", found.join("\n"));
}

#[test]
fn only_the_listed_files_call_the_session_gate() {
    let files = workspace_files_where(passes_session_gate);
    let found = layer_problems(&files, SESSION_GATE_HOME, &SESSION_GATE_LAYER);
    assert!(found.is_empty(), "Session gate scan:\n{}", found.join("\n"));

    // The old lookup has one home left outside the drivers, and that home is
    // the gate. A guard that went back to it would skip the account check.
    for (file, _) in SESSION_LOOKUP_HOME {
        assert!(
            file.starts_with("core/database/src/models/sessions/ops")
                || *file == "core/database/src/models/sessions/live.rs",
            "{} looks a session up without the account check",
            file
        );
    }
}

#[test]
fn only_the_listed_files_create_a_session() {
    let files = workspace_files_where(mints_session);
    let found = layer_problems(&files, SESSION_MINT_HOME, &SESSION_MINT_LAYER);
    assert!(found.is_empty(), "Session creation scan:\n{}", found.join("\n"));

    let code = |file: &str| -> String {
        let path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/..")).join(file);
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {}", path.display(), error));
        code_of(&source)
    };

    // A renamed call makes a row go stale, which fails above, but only for a
    // row that leans on that call alone. `Session::save` is such a row for
    // `save_session`. `insert_session` has none: every file that holds it
    // holds the other call or a literal too. So pin that both names are
    // still the real ones, where the trait declares them.
    let ops = code("core/database/src/models/sessions/ops.rs");
    for call in [SAVES_SESSION, INSERTS_SESSION] {
        assert!(
            ops.contains(&format!("asyncfn{}&self,", call)),
            "the session ops no longer declare `{}`: was it renamed?",
            call
        );
    }

    // The literal half of the rule has nothing like a stale row either:
    // `insert_session` alone keeps the one row with a literal alive. So pin
    // what that half leans on: the stored session has the field, the API
    // session does not, and the real literals are seen as literals.
    let stored = code("core/database/src/models/sessions/model.rs");
    assert!(
        stored.contains("pubstructSession{") && stored.contains("pubguest:bool,"),
        "the stored session no longer has a `{}: bool` field: was it renamed?",
        SESSION_ONLY_FIELD
    );
    assert!(
        !code("core/models/src/v0/sessions.rs").contains("pubguest:"),
        "the API session has a `{}` field as well now, so the field no longer tells the \
         stored session from it: `builds_session` needs another way",
        SESSION_ONLY_FIELD
    );
    let accounts = code("core/database/src/models/accounts/model.rs");
    assert!(
        builds_session(&accounts),
        "the literals in `Account::create_session` and `Account::create_guest_session` are \
         no longer seen as literals"
    );
    // The account model builds two sessions: one that is never a guest's,
    // and one that always is. A third, or a mark that is computed, wants a
    // look.
    assert_eq!(
        accounts.matches("guest:false,").count(),
        1,
        "`accounts/model.rs` no longer writes `guest: false` in exactly one place"
    );
    assert_eq!(
        accounts.matches("guest:true,").count(),
        1,
        "`accounts/model.rs` no longer writes `guest: true` in exactly one place"
    );
    // Each of the two is stored as a new row. The insert refuses an id or a
    // token that is taken; the whole-row save would write over that session.
    assert_eq!(
        accounts.matches(INSERTS_SESSION).count(),
        2,
        "`accounts/model.rs` no longer calls `insert_session` in exactly two places, one for \
         each session it builds"
    );
    assert!(
        !accounts.contains(SAVES_SESSION),
        "`accounts/model.rs` calls `save_session`: a session made there is a new row, and \
         `insert_session` is the write for one"
    );
}

#[test]
fn only_the_guest_creation_route_makes_a_guest_session() {
    let files = workspace_files_where(mints_guest_session);
    let found = layer_problems(&files, GUEST_MINT_HOME, &GUEST_MINT_LAYER);
    assert!(found.is_empty(), "Guest session scan:\n{}", found.join("\n"));

    // A renamed call leaves the row stale, which fails above. The rest is
    // pinned here: the call is still defined under this name, where the
    // session tables say it is, and the creation route calls it once.
    assert!(
        code_at("core/database/src/models/accounts/model.rs")
            .contains("pubasyncfncreate_guest_session("),
        "`Account::create_guest_session` is no longer defined in `accounts/model.rs`: was it \
         renamed or moved?"
    );
    for (file, _) in GUEST_MINT_HOME {
        assert_eq!(
            guest_mint_calls(&code_at(file)),
            1,
            "{}: calls `create_guest_session` more than once",
            file
        );
    }
}

#[test]
fn scan_sees_the_guard_in_code_and_nowhere_else() {
    // As a route argument, split over lines the way rustfmt may leave it
    assert!(uses_guard(concat!(
        "#[get(\"/@me\")]\n",
        "pub async fn fetch(\n",
        "    user:\n",
        "        GuestOrUser,\n",
        ") -> Result<Json<v0::User>> {\n",
        "    Ok(Json(user.0.into_self(false).await))\n",
        "}\n",
    )));

    // Under a qualified path, an alias or a type alias: the name is still there
    assert!(uses_guard(
        "pub async fn fetch(user: revolt_database::GuestOrUser) -> Result<()> { Ok(()) }\n"
    ));
    assert!(uses_guard(concat!(
        "use revolt_database::GuestOrUser as Anyone;\n",
        "pub async fn fetch(user: Anyone) -> Result<()> { Ok(()) }\n",
    )));
    assert!(uses_guard("pub type Anyone = revolt_database::GuestOrUser;\n"));

    // Code after a test module still counts
    assert!(uses_guard(concat!(
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn f() {}\n",
        "}\n",
        "pub async fn fetch(user: GuestOrUser) -> Result<()> { Ok(()) }\n",
    )));

    // Comments and inline test modules do not
    assert!(!uses_guard(concat!(
        "//! Closed to guests: takes `User`, not `GuestOrUser`.\n",
        "/// See GuestOrUser for the guard that lets a guest in.\n",
        "#[get(\"/@me\")]\n",
        "pub async fn fetch(user: User) -> Result<Json<v0::User>> {\n",
        "    // user: GuestOrUser\n",
        "    /* user: GuestOrUser */\n",
        "    Ok(Json(user.into_self(false).await))\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    use revolt_database::GuestOrUser;\n",
        "    fn f(_user: GuestOrUser) {}\n",
        "}\n",
    )));
    assert!(!uses_guard(
        "pub async fn fetch(user: User) -> Result<()> { Ok(()) }\n"
    ));

    // The mention scan reads the text as it is: a comment and a test module
    // count, and only a file without the name is quiet
    assert!(mentions_guard("// takes `User`, not `GuestOrUser`\nfn f() {}\n"));
    assert!(mentions_guard(concat!(
        "fn f() {}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    const ABSENT: &str = \"GuestOrUser\";\n",
        "}\n",
    )));
    assert!(!mentions_guard(
        "pub async fn fetch(user: User) -> Result<()> { Ok(()) }\n"
    ));

    // The guard that hands over the session is the guard too, as an
    // argument and where the route takes it apart
    let with_session = concat!(
        "#[post(\"/<target>/join_call\")]\n",
        "pub async fn call(\n",
        "    guard:\n",
        "        GuestOrUserSession,\n",
        ") -> Result<()> {\n",
        "    let GuestOrUserSession { user, session } = guard;\n",
        "    seat(&user, &session).await\n",
        "}\n",
    );
    assert!(uses_guard(with_session));
    assert!(uses_session_guard(with_session));
    assert!(mentions_guard(with_session));
    assert!(uses_session_guard(
        "pub async fn call(guard: revolt_database::GuestOrUserSession) -> Result<()> { Ok(()) }\n"
    ));

    // The plain guard hands over no session, and comments and inline test
    // modules do not count here either
    assert!(!uses_session_guard(
        "pub async fn fetch(user: GuestOrUser) -> Result<()> { Ok(()) }\n"
    ));
    let closed_with_session = concat!(
        "/// Takes `User` and `Session`, not `GuestOrUserSession`.\n",
        "pub async fn call(user: User, session: Session) -> Result<()> {\n",
        "    // guard: GuestOrUserSession\n",
        "    /* let GuestOrUserSession { user, session } = guard; */\n",
        "    seat(&user, &session).await\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn f(_guard: GuestOrUserSession) {}\n",
        "}\n",
    );
    assert!(!uses_session_guard(closed_with_session));
    assert!(!uses_guard(closed_with_session));
    assert!(mentions_guard(closed_with_session));

    let files: BTreeMap<String, bool> = vec![
        ("users/open.rs", true),
        ("users/listed.rs", true),
        ("users/closed.rs", false),
        ("users/was_open.rs", false),
    ]
    .into_iter()
    .map(|(file, uses)| (file.to_string(), uses))
    .collect();

    // A file that names the guard without a row
    let found = unlisted(&files, &[("users/listed.rs", "a real reason")], "TABLE");
    assert_eq!(found.len(), 1, "{:#?}", found);
    assert!(
        found[0].starts_with("users/open.rs: names `GuestOrUser` but has no row in TABLE"),
        "{:#?}",
        found
    );

    // The empty table lists nothing, so both files that name the guard fail
    assert_eq!(unlisted(&files, &[], "TABLE").len(), 2);

    // Stale and malformed rows
    let found = bad_rows(
        &files,
        &[
            ("users/listed.rs", "a real reason"),
            ("users/was_open.rs", "no longer names the guard"),
            ("users/gone.rs", "file removed"),
            ("users/open.rs", " "),
            ("users/open.rs", "twice"),
        ],
        "TABLE",
    );
    let expected = [
        "users/was_open.rs: TABLE row, but the file no longer names `GuestOrUser`",
        "users/gone.rs: TABLE row for a file that does not exist",
        "users/open.rs: TABLE row without a reason",
        "users/open.rs: listed in TABLE twice",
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

    // Control: every file that names the guard listed with a reason, no
    // stale row, and an empty table has no bad row
    let table = [
        ("users/open.rs", "a real reason"),
        ("users/listed.rs", "a real reason"),
    ];
    assert!(unlisted(&files, &table, "TABLE").is_empty());
    assert!(bad_rows(&files, &table, "TABLE").is_empty());
    assert!(bad_rows(&files, &[], "TABLE").is_empty());

    // The list of the routes that may take the guard that hands over the
    // session, with `files` read as which files take that guard. A file
    // that takes it without a row:
    let found = session_guard_problems(&files, &[("users/listed.rs", "a real reason")], &table);
    assert_eq!(found.len(), 1, "{:#?}", found);
    assert!(
        found[0].starts_with(
            "users/open.rs: takes `GuestOrUserSession` but has no row in SESSION_GUARD_ROUTES"
        ),
        "{:#?}",
        found
    );

    // Stale and malformed rows, and a row for a file guests may not reach
    let found = session_guard_problems(
        &files,
        &[
            ("users/open.rs", "a real reason"),
            ("users/listed.rs", "a real reason"),
            ("users/was_open.rs", "no longer takes the guard"),
            ("users/gone.rs", "file removed"),
            ("users/open.rs", " "),
        ],
        &table,
    );
    let expected = [
        "users/was_open.rs: SESSION_GUARD_ROUTES row, but the file no longer takes",
        "users/was_open.rs: SESSION_GUARD_ROUTES row without a GUEST_ROUTES row",
        "users/gone.rs: SESSION_GUARD_ROUTES row for a file that does not exist",
        "users/gone.rs: SESSION_GUARD_ROUTES row without a GUEST_ROUTES row",
        "users/open.rs: SESSION_GUARD_ROUTES row without a reason",
        "users/open.rs: listed in SESSION_GUARD_ROUTES twice",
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

    // Control: every file that takes it listed with a reason, each of them
    // a file guests may reach
    assert!(session_guard_problems(&files, &table, &table).is_empty());
}

#[test]
fn thread_scan_wants_the_refusal_before_the_parent_is_resolved() {
    // Takes the guard, resolves the parent, never refuses
    let never = concat!(
        "#[get(\"/<target>\")]\n",
        "pub async fn fetch(db: &State<Database>, user: GuestOrUser, target: Reference<'_>) -> Result<()> {\n",
        "    let channel = target.as_channel(db).await?;\n",
        "    let permission_channel = channel.permission_target(db).await?.into_owned();\n",
        "    check(db, &user, &permission_channel).await\n",
        "}\n",
    );
    assert_eq!(thread_rule(never), ThreadRule::NeverRefuses);

    // Refuses, but only once the parent is in hand
    let late = concat!(
        "pub async fn fetch(db: &State<Database>, user: GuestOrUser, target: Reference<'_>) -> Result<()> {\n",
        "    let channel = target.as_channel(db).await?;\n",
        "    let permission_channel = channel.permission_target(db).await?.into_owned();\n",
        "    channel.refuse_guest_in_thread(&user)?;\n",
        "    check(db, &user, &permission_channel).await\n",
        "}\n",
    );
    assert_eq!(thread_rule(late), ThreadRule::RefusesTooLate);

    // Refuses first, split over lines the way rustfmt may leave it
    let first = concat!(
        "pub async fn fetch(db: &State<Database>, user: GuestOrUser, target: Reference<'_>) -> Result<()> {\n",
        "    let channel = target.as_channel(db).await?;\n",
        "    channel\n",
        "        .refuse_guest_in_thread(&user)?;\n",
        "    let permission_channel = channel\n",
        "        .permission_target(db)\n",
        "        .await?\n",
        "        .into_owned();\n",
        "    check(db, &user, &permission_channel).await\n",
        "}\n",
    );
    assert_eq!(thread_rule(first), ThreadRule::Refuses);

    // A refusal named only in comments is not a refusal
    let commented = concat!(
        "/// Calls refuse_guest_in_thread(&user) first.\n",
        "pub async fn fetch(db: &State<Database>, user: GuestOrUser, target: Reference<'_>) -> Result<()> {\n",
        "    let channel = target.as_channel(db).await?;\n",
        "    // channel.refuse_guest_in_thread(&user)?;\n",
        "    /* channel.refuse_guest_in_thread(&user)?; */\n",
        "    let permission_channel = channel.permission_target(db).await?.into_owned();\n",
        "    check(db, &user, &permission_channel).await\n",
        "}\n",
    );
    assert_eq!(thread_rule(commented), ThreadRule::NeverRefuses);

    // Nor is one that sits in an inline test module, wherever the module is
    let tested = concat!(
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn f(channel: &Channel, user: &User) { channel.refuse_guest_in_thread(user).unwrap(); }\n",
        "}\n",
        "pub async fn fetch(db: &State<Database>, user: GuestOrUser, target: Reference<'_>) -> Result<()> {\n",
        "    let channel = target.as_channel(db).await?;\n",
        "    let permission_channel = channel.permission_target(db).await?.into_owned();\n",
        "    check(db, &user, &permission_channel).await\n",
        "}\n",
    );
    assert_eq!(thread_rule(tested), ThreadRule::NeverRefuses);

    // A test module's refusal above the route does not make a late one early
    let tested_and_late = concat!(
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn f(channel: &Channel, user: &User) { channel.refuse_guest_in_thread(user).unwrap(); }\n",
        "}\n",
        "pub async fn fetch(db: &State<Database>, user: GuestOrUser, target: Reference<'_>) -> Result<()> {\n",
        "    let channel = target.as_channel(db).await?;\n",
        "    let permission_channel = channel.permission_target(db).await?.into_owned();\n",
        "    channel.refuse_guest_in_thread(&user)?;\n",
        "    check(db, &user, &permission_channel).await\n",
        "}\n",
    );
    assert_eq!(thread_rule(tested_and_late), ThreadRule::RefusesTooLate);

    // A parent resolved only in a comment or a test module asks for nothing
    let no_parent = concat!(
        "pub async fn fetch(user: GuestOrUser) -> Result<Json<v0::User>> {\n",
        "    // channel.permission_target(db).await?;\n",
        "    Ok(Json(user.0.into_self(false).await))\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    async fn f(db: &Database, channel: &Channel) { channel.permission_target(db).await.unwrap(); }\n",
        "}\n",
    );
    assert_eq!(thread_rule(no_parent), ThreadRule::NoParent);

    // A route closed to guests is not examined, whatever it resolves; the
    // guard in a comment or a test module does not open it
    let closed = concat!(
        "// user: GuestOrUser\n",
        "pub async fn fetch(db: &State<Database>, user: User, target: Reference<'_>) -> Result<()> {\n",
        "    let channel = target.as_channel(db).await?;\n",
        "    let permission_channel = channel.permission_target(db).await?.into_owned();\n",
        "    check(db, &user, &permission_channel).await\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn f(_user: GuestOrUser) {}\n",
        "}\n",
    );
    assert_eq!(thread_rule(closed), ThreadRule::ClosedToGuests);
    assert!(!uses_guard(closed));

    // The guard that hands over the session is held to the same rule
    let with_session = concat!(
        "pub async fn call(db: &State<Database>, guard: GuestOrUserSession, target: Reference<'_>) -> Result<()> {\n",
        "    let GuestOrUserSession { user, session } = guard;\n",
        "    let channel = target.as_channel(db).await?;\n",
        "    let permission_channel = channel.permission_target(db).await?.into_owned();\n",
        "    seat(db, &user, &session, &permission_channel).await\n",
        "}\n",
    );
    assert_eq!(thread_rule(with_session), ThreadRule::NeverRefuses);
    assert!(uses_guard(with_session));
    assert!(thread_problem("channels/open.rs", with_session).is_some());

    // The two scans agree on which samples take the guard
    for open in [never, late, first, commented, tested, tested_and_late, no_parent] {
        assert!(uses_guard(open), "{}", open);
    }

    // Only the two failing verdicts are reported, each naming the file, what
    // to add, and why
    for (sample, wrong) in [
        (never, "never calls `refuse_guest_in_thread`"),
        (commented, "never calls `refuse_guest_in_thread`"),
        (tested, "never calls `refuse_guest_in_thread`"),
        (late, "calls `refuse_guest_in_thread` only after it"),
        (tested_and_late, "calls `refuse_guest_in_thread` only after it"),
    ] {
        let problem = thread_problem("channels/open.rs", sample)
            .unwrap_or_else(|| panic!("not reported:\n{}", sample));
        let start = format!(
            "channels/open.rs: takes `GuestOrUser` and calls `permission_target`, but {}. ",
            wrong
        );
        assert!(problem.starts_with(&start), "{}", problem);
        assert!(
            problem.contains("a guest would get the parent's permissions inside a thread"),
            "{}",
            problem
        );
        assert!(
            problem.contains("Add `channel.refuse_guest_in_thread(&user)?;`"),
            "{}",
            problem
        );
    }
    for sample in [first, no_parent, closed] {
        assert_eq!(thread_problem("channels/open.rs", sample), None);
    }
}

#[test]
fn session_layer_scans_see_code_and_nowhere_else() {
    // `RawSession` as a route argument split over lines the way rustfmt may
    // leave it, under a qualified path, under an alias, and in a guard call
    for uses in [
        "pub async fn fetch(\n    session:\n        RawSession,\n) -> Result<()> { Ok(()) }\n",
        "pub async fn fetch(session: revolt_database::RawSession) -> Result<()> { Ok(()) }\n",
        "use revolt_database::RawSession as AnySession;\n",
        "let session = request.guard::<RawSession>().await;\n",
    ] {
        assert!(names_raw_session(uses), "{}", uses);
    }
    // Comments, inline test modules and other names do not count
    for quiet in [
        concat!(
            "/// Takes `Session`, not `RawSession`.\n",
            "pub async fn fetch(session: Session) -> Result<()> {\n",
            "    // session: RawSession\n",
            "    /* session: RawSession */\n",
            "    Ok(())\n",
            "}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    use revolt_database::RawSession;\n",
            "    fn f(_session: RawSession) {}\n",
            "}\n",
        ),
        "pub async fn fetch(session: Session, raw: Raw, other: Raw_Session) -> Result<()> { Ok(()) }\n",
    ] {
        assert!(!names_raw_session(quiet), "{}", quiet);
    }

    // The lookup, called over several lines, and declared
    for uses in [
        "let session = db\n    .fetch_session_by_token(token)\n    .await?;\n",
        "async fn fetch_session_by_token(&self, token: &str) -> Result<Session>;\n",
    ] {
        assert!(looks_up_session(uses), "{}", uses);
    }
    // Comments, inline test modules and the other lookups (by id, by user,
    // a bot's token) do not count
    for quiet in [
        concat!(
            "// db.fetch_session_by_token(token).await?;\n",
            "/* db.fetch_session_by_token(token).await?; */\n",
            "fn f() {}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    async fn g(db: &Database) { db.fetch_session_by_token(\"t\").await.unwrap(); }\n",
            "}\n",
        ),
        "db.fetch_session(id).await?; db.fetch_sessions(user).await?; db.fetch_bot_by_token(token).await?;\n",
    ] {
        assert!(!looks_up_session(quiet), "{}", quiet);
    }

    // The two lookups that check the account: called over several lines,
    // called by a path, and defined
    for uses in [
        "let (session, account) = fetch_live_session_by_token(db, token)\n    .await?;\n",
        "match crate::fetch_session_gate(\n    db,\n    token,\n).await? {}\n",
        "pub async fn fetch_session_gate(db: &Database, token: &str) -> Result<SessionGate> {}\n",
    ] {
        assert!(passes_session_gate(uses), "{}", uses);
        assert!(!looks_up_session(uses), "{}", uses);
    }
    // Comments, inline test modules and the plain lookup do not count
    for quiet in [
        concat!(
            "// fetch_live_session_by_token(db, token).await?;\n",
            "/* fetch_session_gate(db, token).await?; */\n",
            "fn f() {}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    async fn g(db: &Database) { fetch_session_gate(db, \"t\").await.unwrap(); }\n",
            "}\n",
        ),
        "db.fetch_session_by_token(token).await?; db.fetch_session(id).await?;\n",
    ] {
        assert!(!passes_session_gate(quiet), "{}", quiet);
    }

    // A session row written or inserted (called and declared), and a session
    // built. The two calls that are not declarations hold no `Session`: the
    // name of the call has to be enough.
    for uses in [
        "db\n    .save_session(&session)\n    .await?;\n",
        "async fn save_session(&self, session: &Session) -> Result<()>;\n",
        "db\n    .insert_session(&session)\n    .await?;\n",
        "async fn insert_session(&self, session: &Session) -> Result<()>;\n",
        "let session = Session {\n    id,\n    token,\n    guest: false,\n};\n",
    ] {
        assert!(mints_session(uses), "{}", uses);
    }
    // Comments, inline test modules and the other writes (another model, a
    // delete, a session saved through its own method, one field of a session
    // that exists) do not count
    for quiet in [
        concat!(
            "// let session = Session { id, token, guest: false };\n",
            "/* db.save_session(&session).await?; */\n",
            "// db.insert_session(&session).await?;\n",
            "/* db.insert_session(&session).await?; */\n",
            "fn f() {}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    async fn g(db: &Database) {\n",
            "        let session = Session { id: \"a\".to_string(), guest: true };\n",
            "        db.save_session(&session).await.unwrap();\n",
            "        db.insert_session(&session).await.unwrap();\n",
            "    }\n",
            "}\n",
        ),
        "db.save_user(&user).await?; db.delete_session(&id).await?; session.save(db).await?;\n",
        concat!(
            "let held: Session = db.fetch_session(&id).await?;\n",
            "db.insert_account(&account).await?;\n",
            "db.rename_session(&held.id, &user, name).await?;\n",
            "db.set_session_subscription(&held.id, &subscription).await?;\n",
        ),
    ] {
        assert!(!mints_session(quiet), "{}", quiet);
    }

    // A guest's session made, the call split over lines
    for uses in [
        "let session = account\n    .create_guest_session(db, &user, name)\n    .await?;\n",
        "Account::create_guest_session(&account, db, &user, name).await?;\n",
    ] {
        assert!(mints_guest_session(uses), "{}", uses);
    }
    // The definition, the longer name it hands on to, comments, inline test
    // modules and the ordinary call do not count
    for quiet in [
        concat!(
            "pub async fn create_guest_session(\n",
            "    &self,\n",
            "    db: &Database,\n",
            ") -> Result<Session> {\n",
            "    self.create_guest_session_with(db, true, None).await\n",
            "}\n",
        ),
        concat!(
            "// account.create_guest_session(db, &user, name).await?;\n",
            "/* account.create_guest_session(db, &user, name).await?; */\n",
            "fn f() {}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    async fn g(db: &Database, account: &Account, user: &User) {\n",
            "        account.create_guest_session(db, user, name()).await.unwrap();\n",
            "    }\n",
            "}\n",
        ),
        "account.create_session(db, name).await?;\n",
    ] {
        assert!(!mints_guest_session(quiet), "{}", quiet);
    }
    assert_eq!(
        guest_mint_calls(
            "a.create_guest_session(b);fncreate_guest_session(c)->d;e.create_guest_session(f);"
        ),
        2
    );

    let files: BTreeMap<String, bool> = vec![
        ("core/uses.rs", true),
        ("core/listed.rs", true),
        ("core/quiet.rs", false),
        ("core/used_to.rs", false),
    ]
    .into_iter()
    .map(|(file, uses)| (file.to_string(), uses))
    .collect();

    for layer in [
        &RAW_SESSION_LAYER,
        &SESSION_LOOKUP_LAYER,
        &SESSION_GATE_LAYER,
        &SESSION_MINT_LAYER,
        &GUEST_MINT_LAYER,
    ] {
        // A file that uses the layer without a row: named, with why the
        // table exists and what a row means
        let found = layer_problems(&files, &[("core/listed.rs", "a real reason")], layer);
        assert_eq!(found.len(), 1, "{:#?}", found);
        let start = format!(
            "core/uses.rs: {} but has no row in {}. {}. Adding a row is a security decision",
            layer.does, layer.table, layer.why
        );
        assert!(found[0].starts_with(&start), "{:#?}", found);
        assert!(
            found[0].contains("a guest session reaches whatever is listed"),
            "{:#?}",
            found
        );

        // The empty table lists nothing, so both files that use the layer fail
        assert_eq!(layer_problems(&files, &[], layer).len(), 2);

        // Stale and malformed rows
        let found = layer_problems(
            &files,
            &[
                ("core/uses.rs", "a real reason"),
                ("core/listed.rs", "a real reason"),
                ("core/used_to.rs", "no longer uses the layer"),
                ("core/gone.rs", "file removed"),
                ("core/uses.rs", " "),
            ],
            layer,
        );
        let expected = [
            format!(
                "core/used_to.rs: {} row, but the file no longer {}: drop it",
                layer.table, layer.does
            ),
            format!(
                "core/gone.rs: {} row for a file that does not exist: drop it",
                layer.table
            ),
            format!("core/uses.rs: {} row without a reason", layer.table),
            format!("core/uses.rs: listed in {} twice", layer.table),
        ];
        assert_eq!(found.len(), expected.len(), "{:#?}", found);
        for problem in &expected {
            assert!(
                found.contains(problem),
                "`{}` not reported: {:#?}",
                problem,
                found
            );
        }

        // Control: every file that uses the layer listed with a reason, and
        // no stale row
        let table = [
            ("core/uses.rs", "a real reason"),
            ("core/listed.rs", "a real reason"),
        ];
        assert!(layer_problems(&files, &table, layer).is_empty());
    }
}

/// Fails if: a file outside the listed homes that calls `insert_session` or
/// `save_session` is no longer reported by the session creation scan.
#[test]
fn session_creation_scan_reports_either_write_outside_the_homes() {
    // The real table, with every listed file as the scan finds it, and one
    // made-up route file beside them
    let report = |source: &str| -> Vec<String> {
        let mut files: BTreeMap<String, bool> = SESSION_MINT_HOME
            .iter()
            .map(|(file, _)| ((*file).to_string(), true))
            .collect();
        files.insert(
            "delta/src/routes/session/made_up.rs".to_string(),
            mints_session(source),
        );
        layer_problems(&files, SESSION_MINT_HOME, &SESSION_MINT_LAYER)
    };
    let start = format!(
        "delta/src/routes/session/made_up.rs: {} but has no row in {}. ",
        SESSION_MINT_LAYER.does, SESSION_MINT_LAYER.table
    );

    // A route that stores a row it was handed, with each of the two calls.
    // Nothing in it names the type, so the call is all the scan has to go on.
    for source in [
        concat!(
            "#[post(\"/copy\")]\n",
            "pub async fn copy(db: &State<Database>, row: Json<Row>) -> Result<()> {\n",
            "    db.insert_session(&row.into_inner().stored()).await\n",
            "}\n",
        ),
        concat!(
            "#[post(\"/copy\")]\n",
            "pub async fn copy(db: &State<Database>, row: Json<Row>) -> Result<()> {\n",
            "    db.save_session(&row.into_inner().stored()).await\n",
            "}\n",
        ),
    ] {
        assert!(!source.contains("Session"), "{}", source);
        let found = report(source);
        assert_eq!(found.len(), 1, "{}\n{:#?}", source, found);
        assert!(found[0].starts_with(&start), "{:#?}", found);
    }

    // Not reported: the call only in a comment or an inline test module, and
    // a route that changes one field of a session that exists
    for source in [
        concat!(
            "#[post(\"/copy\")]\n",
            "pub async fn copy(db: &State<Database>, row: Json<Row>) -> Result<()> {\n",
            "    // db.insert_session(&row.into_inner().stored()).await\n",
            "    Ok(())\n",
            "}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    async fn plant(db: &Database, row: &Row) {\n",
            "        db.insert_session(&row.stored()).await.unwrap();\n",
            "    }\n",
            "}\n",
        ),
        concat!(
            "#[patch(\"/<id>\")]\n",
            "pub async fn edit(db: &State<Database>, held: Session, id: String) -> Result<()> {\n",
            "    db.rename_session(&id, &held.user_id, \"new\").await.map(|_| ())\n",
            "}\n",
        ),
    ] {
        assert!(report(source).is_empty(), "{}\n{:#?}", source, report(source));
    }
}

#[test]
fn session_literal_rule_tells_a_session_from_its_look_alikes() {
    let builds = |source: &str| builds_session(&code_of(source));

    // The stored session, built: split over lines, with the field in
    // shorthand, under a qualified path, filled in from another session,
    // after a keyword, and with brackets nested ahead of the field
    for literal in [
        "let session = Session {\n    id,\n    token,\n    guest: false,\n};\n",
        "Ok(Session { id, token, guest })\n",
        "let session = crate::Session { guest: true, id, token };\n",
        "let session = revolt_database::Session { id, token, guest: mark() };\n",
        "let session = Session { token: fresh(), ..old };\n",
        "return Session { id, token, guest: false };\n",
        "store(&mut Session { id, token, guest: false });\n",
        "let session = Session { id: make(a, b), origin: Some(Origin { a, b }), guest: false };\n",
    ] {
        assert!(builds(literal), "{}", literal);
    }

    for other in [
        // Other names that end in `Session`
        "let raw = RawSession { inner, guest: true };\n",
        "let ticket = MFASession { id, guest: false };\n",
        "let paid = CheckoutSession { id, ..other };\n",
        "EventV1::DeleteSession { user_id, session_id, guest }.private(id).await;\n",
        // The API model: qualified, and bare where the two are converted
        "let api = v0::Session { id, token, name };\n",
        "let api = v0::Session { id, ..other };\n",
        concat!(
            "impl From<crate::Session> for Session {\n",
            "    fn from(value: crate::Session) -> Self {\n",
            "        Session {\n",
            "            id: value.id,\n",
            "            token: value.token,\n",
            "            name: value.name,\n",
            "        }\n",
            "    }\n",
            "}\n",
        ),
        // The declaration and the impl blocks
        "pub struct Session {\n    pub id: String,\n    pub guest: bool,\n}\n",
        "impl Session {\n    fn marked(&self) -> bool { self.guest }\n}\n",
        "impl<'r> FromRequest<'r> for Session {\n    type Error = Error;\n}\n",
        // An enum variant called `Session`, declared and matched
        concat!(
            "enum MoveDelivery {\n",
            "    Session {\n",
            "        session_id: String,\n",
            "        device_id: Option<String>,\n",
            "    },\n",
            "    Nobody,\n",
            "}\n",
        ),
        "match delivery { MoveDelivery::Session { session_id, device_id } => 1, _ => 2 }\n",
        // Patterns
        "let Session { ref id, guest, .. } = session;\n",
        "if let Session { guest, .. } = &session {}\n",
        "match session { Session { ref id, .. } => id.len() }\n",
        // A function that returns one
        "fn load(guest: bool) -> Session {\n    fetch(guest)\n}\n",
        // The guest guard that carries a session: built, declared and
        // taken apart. Its name ends in `Session` and it is not one.
        "Outcome::Success(GuestOrUserSession { user, session })\n",
        "pub struct GuestOrUserSession {\n    pub user: User,\n    pub session: Session,\n}\n",
        "let GuestOrUserSession { user, session } = guard;\n",
        "let pair = GuestOrUserSession { session, ..other };\n",
        // The field of a nested literal, and longer names that start alike
        "let api = Session { id, inner: Inner { guest: true }, name };\n",
        "let api = Session { id, guest_count: 2, guests, name };\n",
    ] {
        assert!(!builds(other), "{}", other);
    }
}
