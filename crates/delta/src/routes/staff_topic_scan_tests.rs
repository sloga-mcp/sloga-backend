//! The staff topic: which files may publish on it, and what.
//!
//! `EventV1::global` publishes on one Redis topic that the gateway of every
//! privileged (moderator) session subscribes to. Whatever is sent there
//! reaches all of them, so it carries new reports and nothing else. This
//! scan keeps the topic to that:
//!
//! - every call of `EventV1::global` sits in a file listed in
//!   `PUBLISHER_HOME`, as many times as its row says, and each one publishes
//!   an `EventV1::ReportCreate`;
//! - the topic's name is written as a literal only in the files listed in
//!   `TOPIC_HOME`, as many times as their rows say, so nothing publishes on
//!   it by name (`.p("global".to_string())`) instead of through that call;
//! - no `EventV1` variant holds an `Account` or a `Session`. Both carry what
//!   signs a person in, and an event goes out whole, on whichever topic.
//!
//! The first two read every crate, with comments, string contents and inline
//! `#[cfg(test)]` modules cut. A row whose file is gone, or whose count is
//! off either way, fails, so the tables cannot go stale.
//!
//! Known limits, because the scan is textual. Not seen: a topic name put
//! together at run time or from pieces, or taken from a constant in a listed
//! file, `EventV1` under another name, and an account or a session inside
//! another type, or under another name, in a variant.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::e2ee_only_scan_tests::{is_test_only, without_test_modules};
use crate::util::test::{without_comments, without_whitespace};

/// The topic's name. Every literal of exactly this text counts, whatever it
/// is used for.
const TOPIC: &str = "global";

/// The call that publishes on the topic, matched on code with every
/// whitespace character removed. `FileKeyring::global()` and
/// `GameData::global()` are other functions, and neither is a method.
const PUBLISHES: &str = ".global(";

/// The same call named by its path
const PUBLISHES_BY_PATH: &str = "EventV1::global";

/// The one event the topic carries
const REPORT: &str = "EventV1::ReportCreate";

/// The types no event may hold, by name. The API's `Session` is held to it
/// as well: it carries the token too. The partial forms hold the same fields,
/// and a ticket signs its holder in.
const RECORDS: [&str; 6] = [
    "Account",
    "PartialAccount",
    "Session",
    "PartialSession",
    "MFATicket",
    "PartialMFATicket",
];

/// Where the events are declared, relative to `crates/`
const EVENTS: &str = "core/database/src/events/client.rs";

/// The files that publish on the topic, relative to `crates/`, each with how
/// many calls it makes and what they are for
const PUBLISHER_HOME: &[(&str, usize, &str)] = &[
    (
        "core/database/src/models/safety_reports/model.rs",
        1,
        "a report the server files itself",
    ),
    (
        "delta/src/routes/safety/report_content.rs",
        1,
        "a report a user files",
    ),
];

/// The files that write the topic's name as a literal, relative to
/// `crates/`, each with how many times and what for
const TOPIC_HOME: &[(&str, usize, &str)] = &[
    (
        "bonfire/src/events/state.rs",
        1,
        "subscribes a privileged session to the topic",
    ),
    (
        "bonfire/src/websocket.rs",
        1,
        "the constant the listener compares a message's topic with",
    ),
    (
        EVENTS,
        1,
        "`EventV1::global`, the one place that publishes on it",
    ),
    (
        "delta/src/routes/import/upstream_throttle.rs",
        2,
        "the label of a request budget, no topic",
    ),
];

/// One of the two tables, as the messages describe it
struct Rule {
    /// The name of the table
    table: &'static str,
    /// What a file that needs a row does
    does: &'static str,
    /// Why such files are listed
    why: &'static str,
}

const PUBLISHER_RULE: Rule = Rule {
    table: "PUBLISHER_HOME",
    does: "calls `EventV1::global`",
    why: "The event reaches every connected moderator whole. Send it to the user or the \
          session it is about (`private`, `private_session`) instead",
};

const TOPIC_RULE: Rule = Rule {
    table: "TOPIC_HOME",
    does: "writes the literal \"global\"",
    why: "It is the name of the topic every connected moderator listens on. Publish a report \
          through `EventV1::global`; for anything else, use another word",
};

/// `code` (no comments) with every string and char literal emptied, so that
/// a call or a brace inside one is not taken for code. A string that is
/// exactly the topic's name stays, written `"global"` however it was quoted.
///
/// Reads the literals `without_comments` does: strings and byte strings with
/// their escapes, raw strings, and char literals, told from a lifetime by
/// their closing quote.
fn without_literals(code: &str) -> String {
    fn is_ident(c: char) -> bool {
        c.is_alphanumeric() || c == '_'
    }
    fn push_string(out: &mut String, value: &[char]) {
        let value: String = value.iter().collect();
        out.push('"');
        if value == TOPIC {
            out.push_str(TOPIC);
        }
        out.push('"');
    }

    let chars: Vec<char> = code.chars().collect();
    let char_at = |at: usize| chars.get(at).copied();
    let mut out = String::with_capacity(code.len());
    let mut at = 0;

    while let Some(c) = char_at(at) {
        // `r`, on its own or after a `b`, may open a raw string
        let starts_word = at == 0
            || !is_ident(chars[at - 1])
            || (chars[at - 1] == 'b' && (at == 1 || !is_ident(chars[at - 2])));
        if c == 'r' && starts_word {
            let hashes = chars[at + 1..].iter().take_while(|c| **c == '#').count();
            if char_at(at + 1 + hashes) == Some('"') {
                let start = at + hashes + 2;
                let mut close = start;
                while !(char_at(close).expect("an unclosed raw string literal") == '"'
                    && (1..=hashes).all(|offset| char_at(close + offset) == Some('#')))
                {
                    close += 1;
                }
                push_string(&mut out, &chars[start..close]);
                at = close + hashes + 1;
                continue;
            }
        }

        match (c, char_at(at + 1)) {
            ('"', _) => {
                let start = at + 1;
                let mut close = start;
                loop {
                    match char_at(close).expect("an unclosed string literal") {
                        '"' => break,
                        '\\' => close += 2,
                        _ => close += 1,
                    }
                }
                push_string(&mut out, &chars[start..close]);
                at = close + 1;
            }
            ('\'', Some('\\')) => {
                let close = (at + 3..chars.len())
                    .find(|&close| chars[close] == '\'')
                    .expect("an unclosed char literal");
                out.push_str("''");
                at = close + 1;
            }
            ('\'', Some(_)) if char_at(at + 2) == Some('\'') => {
                out.push_str("''");
                at += 3;
            }
            _ => {
                out.push(c);
                at += 1;
            }
        }
    }

    out
}

/// The code of `source`: comments, the contents of literals, whitespace and
/// inline `#[cfg(test)]` modules cut. Empty for a file without the topic's
/// name anywhere in it, so the cutters only run on the few that have it.
fn code_of(source: &str) -> String {
    if !source.contains(TOPIC) {
        return String::new();
    }

    // The literals go before the test modules, which are cut by counting
    // braces
    without_test_modules(&without_whitespace(&without_literals(&without_comments(
        source,
    ))))
}

/// The calls of `EventV1::global` in `code`, each with whether the event is
/// a `ReportCreate` built in place. An event held in a variable, and the
/// call named by its path, do not show what they publish, and count as
/// something else.
fn publishes(code: &str) -> Vec<bool> {
    let mut calls: Vec<bool> = code
        .match_indices(PUBLISHES)
        .map(|(at, _)| ends_with_report(&code[..at]))
        .collect();

    let by_path = code
        .match_indices(PUBLISHES_BY_PATH)
        .filter(|(at, name)| {
            !code[*at + name.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
        })
        .count();
    calls.extend(vec![false; by_path]);

    calls
}

/// Whether `before`, the code in front of a call, ends with
/// `EventV1::ReportCreate(..)`
fn ends_with_report(before: &str) -> bool {
    if !before.ends_with(')') {
        return false;
    }

    // Back from the closing bracket to the one that opened it
    let mut depth = 0usize;
    for (at, c) in before.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    return before[..at].ends_with(REPORT);
                }
            }
            _ => {}
        }
    }

    false
}

/// Everything wrong between `counts` (how many times each file does what
/// `rule` describes) and `table`: a file that does it without a row, and
/// every bad row (listed twice, no reason, file gone, another count)
fn count_problems(
    counts: &BTreeMap<String, usize>,
    table: &[(&str, usize, &str)],
    rule: &Rule,
) -> Vec<String> {
    let mut found = Vec::new();
    let mut listed = BTreeSet::new();

    for (file, expected, reason) in table {
        if !listed.insert(*file) {
            found.push(format!("{}: listed in {} twice", file, rule.table));
        }
        if reason.trim().is_empty() {
            found.push(format!("{}: {} row without a reason", file, rule.table));
        }
        match counts.get(*file) {
            None => found.push(format!(
                "{}: {} row for a file that does not exist: drop it",
                file, rule.table
            )),
            Some(count) if count != expected => found.push(format!(
                "{}: {} ({} found), but its {} row says {}. {}",
                file, rule.does, count, rule.table, expected, rule.why
            )),
            Some(_) => {}
        }
    }

    for (file, count) in counts {
        if *count > 0 && !listed.contains(file.as_str()) {
            found.push(format!(
                "{}: {} ({} found) and has no row in {}. {}",
                file, rule.does, count, rule.table, rule.why
            ));
        }
    }

    found
}

/// Everything wrong with the calls of `EventV1::global` in `files`: what
/// `count_problems` finds, and a listed file that publishes another event
fn publisher_problems(
    files: &BTreeMap<String, String>,
    table: &[(&str, usize, &str)],
) -> Vec<String> {
    let calls: BTreeMap<String, Vec<bool>> = files
        .iter()
        .map(|(file, source)| (file.clone(), publishes(&code_of(source))))
        .collect();
    let counts: BTreeMap<String, usize> = calls
        .iter()
        .map(|(file, calls)| (file.clone(), calls.len()))
        .collect();

    let mut found = count_problems(&counts, table, &PUBLISHER_RULE);
    for (file, _, _) in table {
        let others = calls.get(*file).map_or(0, |calls| {
            calls.iter().filter(|is_report| !**is_report).count()
        });
        if others > 0 {
            found.push(format!(
                "{}: {} of its `EventV1::global` calls are not made on an \
                 `EventV1::ReportCreate(..)` built in place. The topic carries new reports only",
                file, others
            ));
        }
    }

    found
}

/// Everything wrong with the literals of the topic's name in `files`
fn topic_problems(files: &BTreeMap<String, String>, table: &[(&str, usize, &str)]) -> Vec<String> {
    let literal = format!("\"{}\"", TOPIC);
    let counts: BTreeMap<String, usize> = files
        .iter()
        .map(|(file, source)| (file.clone(), code_of(source).matches(&literal).count()))
        .collect();

    count_problems(&counts, table, &TOPIC_RULE)
}

/// Every word inside a variant of the `EventV1` enum in `source`, after the
/// variant's name: field names, the parts of a type, attributes. Panics if
/// the enum is not there, or not once.
fn variant_words(source: &str) -> Vec<(String, String)> {
    const HEAD: &str = "pub enum EventV1 {";

    // With whitespace kept, or a lifetime would run into the type after it
    let code = without_literals(&without_comments(source));
    assert_eq!(
        code.matches(HEAD).count(),
        1,
        "`{}` is not declared exactly once: was it renamed or moved?",
        HEAD
    );
    let body = &code[code.find(HEAD).expect("counted above") + HEAD.len()..];

    let mut found = Vec::new();
    let mut variant = String::new();
    let mut word = String::new();
    let mut depth = 0usize;
    for c in body.chars() {
        if c.is_alphanumeric() || c == '_' {
            word.push(c);
            continue;
        }

        // The words outside every bracket are the variants' names
        let ended = std::mem::take(&mut word);
        if !ended.is_empty() && depth == 0 {
            variant = ended;
        } else if !ended.is_empty() {
            found.push((variant.clone(), ended));
        }

        match c {
            '{' | '(' | '[' => depth += 1,
            '}' if depth == 0 => return found,
            '}' | ')' | ']' => depth -= 1,
            _ => {}
        }
    }

    panic!("the `EventV1` enum is not closed");
}

/// Every variant of the `EventV1` enum in `source` that holds one of
/// `RECORDS`, on its own or inside another type (`Vec<Account>`), with which
/// one. The whole word has to match: `WatchSession` is another type.
fn variants_with_records(source: &str) -> Vec<(String, String)> {
    variant_words(source)
        .into_iter()
        .filter(|(_, word)| RECORDS.contains(&word.as_str()))
        .collect()
}

/// Every non-test source file of the workspace's crates, relative to
/// `crates/` and `/`-separated, with its text
fn workspace_sources() -> BTreeMap<String, String> {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
    let mut files = BTreeMap::new();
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
            files.insert(relative, source);
        }
    }

    // The scan reads the real tree: the crate that declares the events, and
    // each service that publishes them
    for file in [
        EVENTS,
        "bonfire/src/websocket.rs",
        "daemons/crond/src/main.rs",
        "daemons/voice-ingress/src/main.rs",
        "delta/src/main.rs",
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

/// Fails if: a file outside `PUBLISHER_HOME` publishes on the staff topic, a
/// listed one makes more or fewer calls than its row says, or a call there
/// publishes anything but a new report.
#[test]
fn only_new_reports_are_published_on_the_staff_topic() {
    let found = publisher_problems(&workspace_sources(), PUBLISHER_HOME);
    assert!(found.is_empty(), "Staff topic scan:\n{}", found.join("\n"));
}

/// Fails if: the topic's name is written as a literal in a file outside
/// `TOPIC_HOME`, or more or fewer times than a row there says.
#[test]
fn only_the_listed_files_write_the_staff_topic_name() {
    let found = topic_problems(&workspace_sources(), TOPIC_HOME);
    assert!(found.is_empty(), "Staff topic scan:\n{}", found.join("\n"));
}

/// Fails if: a variant of `EventV1` holds an `Account` or a `Session`.
#[test]
fn no_event_holds_an_account_or_a_session() {
    let files = workspace_sources();
    let events = &files[EVENTS];

    let found: Vec<String> = variants_with_records(events)
        .into_iter()
        .map(|(variant, record)| {
            format!(
                "{}: `EventV1::{}` holds the type `{}`, which carries what signs a person in. \
                 Send the ids, or the fields a client needs",
                EVENTS, variant, record
            )
        })
        .collect();
    assert!(found.is_empty(), "Event scan:\n{}", found.join("\n"));

    // The enum was read to its end and the variants told apart: a variant
    // with a bare type near the top, one with named fields, and the report
    let words = variant_words(events);
    for (variant, word) in [
        ("Bulk", "EventV1"),
        ("WatchSessionUpdate", "WatchSession"),
        ("ReportCreate", "Report"),
    ] {
        assert!(
            words.iter().any(|(v, w)| v == variant && w == word),
            "`{}` is not seen in `EventV1::{}`",
            word,
            variant
        );
    }

    // The rule goes by name, so both types are still called that
    for (file, declaration) in [
        (
            "core/database/src/models/accounts/model.rs",
            "pub struct Account {",
        ),
        (
            "core/database/src/models/sessions/model.rs",
            "pub struct Session {",
        ),
    ] {
        assert!(
            files[file].contains(declaration),
            "{} no longer has `{}`: was it renamed or moved?",
            file,
            declaration
        );
    }
}

/// Made-up files for the self-tests, as `workspace_sources` hands them over
fn sketches(files: &[(&str, &str)]) -> BTreeMap<String, String> {
    files
        .iter()
        .map(|(file, source)| (file.to_string(), source.to_string()))
        .collect()
}

#[test]
fn publisher_scan_sees_calls_in_code_and_nowhere_else() {
    let report = "EventV1::ReportCreate(report.clone().into()).global().await;\n";

    // The event built in place, the call split over lines the way rustfmt
    // may leave it, a comment in between, and brackets inside a string
    let split = concat!(
        "EventV1::ReportCreate(\n",
        "    report.named(\"a ) (( b\").into(),\n",
        ")\n",
        "// to the moderators\n",
        ".global()\n",
        ".await;\n",
    );
    for source in [report, split] {
        assert_eq!(publishes(&code_of(source)), [true], "{}", source);
    }

    // Another event, a report handed to something else first, an event held
    // in a variable, and the call named by its path
    let other = concat!(
        "EventV1::UserUpdate {\n",
        "    id: id.clone(),\n",
        "}\n",
        ".global()\n",
        ".await;\n",
    );
    let wrapped = "wrap(EventV1::ReportCreate(report)).global().await;\n";
    let held = "let event = EventV1::ReportCreate(report);\nevent.global().await;\n";
    let by_path = "EventV1::global(EventV1::ReportCreate(report)).await;\n";
    for source in [other, wrapped, held, by_path] {
        assert_eq!(publishes(&code_of(source)), [false], "{}", source);
    }

    // Comments, strings, inline test modules (a brace left open in a string
    // of one included), the definition, fields and other functions of the
    // name do not count
    let quiet = concat!(
        "//! Calls event.global() for a report.\n",
        "pub async fn global(self) {}\n",
        "fn f(config: &Config) -> usize {\n",
        "    // event.global().await;\n",
        "    /* event.global().await; */\n",
        "    let calls = [\".private(\", \".p(\", \".global(\"];\n",
        "    let raw = r#\"event.global(\"x\")\"#;\n",
        "    let keyring = FileKeyring::global();\n",
        "    config.limits.global.group_size\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    const OPEN: &str = \"{\";\n",
        "    async fn g(event: EventV1) { event.global().await; }\n",
        "}\n",
    );
    assert!(publishes(&code_of(quiet)).is_empty(), "{}", quiet);

    // Code after a test module still counts, whatever its strings and chars
    // hold
    let after = concat!(
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    const OPEN: &str = \"{\";\n",
        "    const BRACE: char = '{';\n",
        "    fn f<'a>(x: &'a str) -> &'a str { x }\n",
        "}\n",
        "async fn g(event: EventV1) { event.global().await; }\n",
    );
    assert_eq!(publishes(&code_of(after)), [false], "{}", after);

    // Listed, with the count and the event as they should be
    let table = [("core/listed.rs", 1, "a real reason")];
    let files = sketches(&[("core/listed.rs", report), ("core/quiet.rs", quiet)]);
    let found = publisher_problems(&files, &table);
    assert!(found.is_empty(), "{:#?}", found);

    // Not listed, whatever the event
    for source in [report, other] {
        let files = sketches(&[("core/listed.rs", report), ("core/new.rs", source)]);
        let found = publisher_problems(&files, &table);
        assert_eq!(found.len(), 1, "{:#?}", found);
        assert!(
            found[0].starts_with(
                "core/new.rs: calls `EventV1::global` (1 found) and has no row in PUBLISHER_HOME"
            ),
            "{:#?}",
            found
        );
    }

    // Listed, but it publishes another event
    let files = sketches(&[("core/listed.rs", other)]);
    let found = publisher_problems(&files, &table);
    assert_eq!(found.len(), 1, "{:#?}", found);
    assert!(
        found[0].starts_with("core/listed.rs: 1 of its `EventV1::global` calls are not made on"),
        "{:#?}",
        found
    );

    // Listed, with a second report beside the first
    let twice = format!("{}{}", report, report);
    let files = sketches(&[("core/listed.rs", twice.as_str())]);
    let found = publisher_problems(&files, &table);
    assert_eq!(found.len(), 1, "{:#?}", found);
    assert!(
        found[0].starts_with(
            "core/listed.rs: calls `EventV1::global` (2 found), but its PUBLISHER_HOME row says 1"
        ),
        "{:#?}",
        found
    );
}

#[test]
fn topic_scan_sees_the_name_in_code_and_nowhere_else() {
    let count = |source: &str| code_of(source).matches("\"global\"").count();

    // Published on by name, over several lines, in a constant, and raw
    let by_name = "event.p(\"global\".to_string()).await;\n";
    let split = concat!(
        "event\n",
        "    .p(\n",
        "        \"global\"\n",
        "            .to_string(),\n",
        "    )\n",
        "    .await;\n",
    );
    let constant = "const STAFF: &str = \"global\";\n";
    let raw = "event.p(r#\"global\"#.to_string()).await;\n";
    for source in [by_name, split, constant, raw] {
        assert_eq!(count(source), 1, "{}", source);
    }

    // Comments, inline test modules, longer strings and the plain word do
    // not count
    let quiet = concat!(
        "// event.p(\"global\".to_string()).await;\n",
        "/* event.p(\"global\".to_string()).await; */\n",
        "fn f(global: &str) -> String {\n",
        "    let near = [\"global!\", \" global \", \"globals\", \"the \\\"global\\\" topic\"];\n",
        "    format!(\"{}:global\", global)\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    async fn g(harness: &Harness) { harness.wait_for_event(\"global\").await; }\n",
        "}\n",
    );
    assert_eq!(count(quiet), 0, "{}", quiet);

    // A file without a row, and a listed one that writes the name again
    let table = [("core/listed.rs", 1, "a real reason")];
    let files = sketches(&[
        ("core/listed.rs", constant),
        ("core/new.rs", by_name),
        ("core/quiet.rs", quiet),
    ]);
    let found = topic_problems(&files, &table);
    assert_eq!(found.len(), 1, "{:#?}", found);
    assert!(
        found[0].starts_with(
            "core/new.rs: writes the literal \"global\" (1 found) and has no row in TOPIC_HOME"
        ),
        "{:#?}",
        found
    );

    let twice = format!("{}{}", constant, by_name);
    let files = sketches(&[("core/listed.rs", twice.as_str())]);
    let found = topic_problems(&files, &table);
    assert_eq!(found.len(), 1, "{:#?}", found);
    assert!(
        found[0].starts_with(
            "core/listed.rs: writes the literal \"global\" (2 found), but its TOPIC_HOME row \
             says 1"
        ),
        "{:#?}",
        found
    );

    // Control: listed, with the count its row says
    let files = sketches(&[("core/listed.rs", constant), ("core/quiet.rs", quiet)]);
    let found = topic_problems(&files, &table);
    assert!(found.is_empty(), "{:#?}", found);

    // Stale and malformed rows
    let found = topic_problems(
        &files,
        &[
            ("core/listed.rs", 1, "a real reason"),
            ("core/quiet.rs", 1, "no longer writes the name"),
            ("core/gone.rs", 1, "file removed"),
            ("core/listed.rs", 1, " "),
        ],
    );
    let expected = [
        "core/quiet.rs: writes the literal \"global\" (0 found), but its TOPIC_HOME row says 1",
        "core/gone.rs: TOPIC_HOME row for a file that does not exist",
        "core/listed.rs: TOPIC_HOME row without a reason",
        "core/listed.rs: listed in TOPIC_HOME twice",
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
}

#[test]
fn event_scan_tells_an_account_and_a_session_from_their_look_alikes() {
    // As a named field, a bare one, under a path, and inside other types
    let holds = concat!(
        "pub enum EventV1 {\n",
        "    Named { id: String, account: Account },\n",
        "    Bare(Session),\n",
        "    #[serde(rename = \"other\")]\n",
        "    Second(String, crate::Session),\n",
        "    Many { sessions: Vec<Session> },\n",
        "    Maybe { account: Option<Account> },\n",
        "    Boxed(Box<Account>),\n",
        "    Deep {\n",
        "        rows: HashMap<\n",
        "            String,\n",
        "            Vec<Option<revolt_database::Session>>,\n",
        "        >,\n",
        "    },\n",
        "    Borrowed(&'static Account),\n",
        "    Changed { id: String, data: PartialAccount },\n",
        "    Renamed { data: Box<PartialSession> },\n",
        "    Ticket(MFATicket),\n",
        "    TicketChanged(Option<PartialMFATicket>),\n",
        "}\n",
    );
    let found = variants_with_records(holds);
    let expected = [
        ("Named", "Account"),
        ("Bare", "Session"),
        ("Second", "Session"),
        ("Many", "Session"),
        ("Maybe", "Account"),
        ("Boxed", "Account"),
        ("Deep", "Session"),
        ("Borrowed", "Account"),
        ("Changed", "PartialAccount"),
        ("Renamed", "PartialSession"),
        ("Ticket", "MFATicket"),
        ("TicketChanged", "PartialMFATicket"),
    ];
    let found: Vec<(&str, &str)> = found
        .iter()
        .map(|(variant, record)| (variant.as_str(), record.as_str()))
        .collect();
    assert_eq!(found, expected);

    // Longer names, field names, variants' own names, comments, strings, and
    // the same types outside the enum or in an inline test module
    let quiet = concat!(
        "use crate::{Account, Session};\n",
        "pub struct Held { session: Session }\n",
        "pub enum EventV1 {\n",
        "    /// Once held { account: Account }\n",
        "    WatchSessionUpdate { id: String, session: WatchSession },\n",
        "    // Gone { session: Session },\n",
        "    Rows { rows: Vec<AccountSummary>, last: Option<Sessions>, session: String },\n",
        "    #[serde(rename = \"Account\")]\n",
        "    Session,\n",
        "    Account { user_id: String },\n",
        "    DeleteAllSessions { exclude_session_id: Option<String> },\n",
        "}\n",
        "fn f(account: &Account) -> Session { make(account) }\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    const DECLARED: &str = \"pub enum EventV1 {\";\n",
        "    enum Other { Held(Account) }\n",
        "}\n",
    );
    let found = variants_with_records(quiet);
    assert!(found.is_empty(), "{:#?}", found);

    // An enum that is not there, or is there twice, is not an empty one
    let missing = "pub enum EventV2 { Bare(Session) }\n";
    let double = "pub enum EventV1 {}\npub enum EventV1 {}\n";
    for source in [missing, double] {
        let caught = std::panic::catch_unwind(|| variants_with_records(source));
        assert!(caught.is_err(), "{}", source);
    }
}
