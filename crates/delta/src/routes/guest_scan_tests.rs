//! Guest access: which route files may let a guest in.
//!
//! Every ordinary request guard (`User`, `Session`, `Account`) refuses a
//! guest. The one guard that lets a guest through is `GuestOrUser`, so a
//! route is open to guests exactly when it takes that guard. This scan keeps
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
//! `GUEST_ROUTES` is EMPTY for now: guest access ships switched off and no
//! route is open to a guest yet. The first routes are opened by the slice
//! that adds guest creation.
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
/// contain it.
const GUARD: &str = "GuestOrUser";

/// Route files that take the guard, relative to the routes directory, each
/// with the reason a guest is let in there
const GUEST_ROUTES: &[(&str, &str)] = &[];

/// The files outside the route files that name the guard, relative to
/// `crates/`, each with why
const GUARD_HOME: &[(&str, &str)] = &[
    (
        "core/database/src/models/users/guest_guard.rs",
        "defines the guard",
    ),
    (
        "core/database/src/models/users/mod.rs",
        "exports the guard from the database crate",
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
/// whether it names the guard
fn source_files(root: &Path) -> BTreeMap<String, bool> {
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
            found.insert(relative, uses_guard(&source));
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

/// The route files, relative to the routes directory
fn route_files() -> BTreeMap<String, bool> {
    let files = source_files(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes")));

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

/// Every source file of the workspace's crates, relative to `crates/`
fn workspace_files() -> BTreeMap<String, bool> {
    let files = source_files(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/..")));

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
