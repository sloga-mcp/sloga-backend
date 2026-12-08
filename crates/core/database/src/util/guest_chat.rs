//! Chat rules for guest accounts: the checks that need no database and no
//! Redis.
//!
//! The message routes run these before they spend anything, and
//! `Message::create_from_api_with_id` and `Message::update` run them again
//! for every caller. Slow mode and the repeat detector live in delta.
//!
//! Every refusal here but the length one is `FailedValidation` carrying one
//! of the strings below. Clients match on them, so they never change.
//!
//! The rules:
//!
//! - Mentions. The count is the number of DISTINCT users the server's own
//!   parser finds in the text (`revolt_parser::parse_message`), plus one per
//!   reply that asks to ping its author. More than `GUEST_MAX_MENTIONS` is
//!   refused. The parser decides what counts: a `<@ID>` inside a closed code
//!   span or block is not a mention, one after an unclosed code marker is,
//!   and one right after a backslash is not. Whether the id is a member is
//!   not looked at. A client that counts every `<@...>` in the text plus the
//!   reply pings never counts fewer than this does.
//! - Links. See [`guest_text_has_link`]. The whole text is looked at, code
//!   blocks included.
//! - Fields. A guest sends text, replies and a nonce. Every other field of
//!   the send body is refused when it carries anything; an empty list or
//!   `flags: 0` carries nothing and passes.
//! - Length. `limits.guest.message_length`, in bytes of UTF-8, the unit
//!   `Message::validate_sum` uses. Too long is `PayloadTooLarge`, the answer
//!   the send and edit routes already give.

use revolt_models::v0;
use revolt_result::{Error, Result};

/// The most users one guest message may mention, reply pings included
pub const GUEST_MAX_MENTIONS: usize = 1;

/// Refusal: the message mentions more than `GUEST_MAX_MENTIONS` users
pub const GUEST_ERR_MENTIONS: &str = "guest_too_many_mentions";

/// Refusal: the text holds a link
pub const GUEST_ERR_LINK: &str = "guest_links_not_allowed";

/// Refusal: a field a guest may not set; the field's name follows the colon
/// (`attachments`, `embeds`, `masquerade`, `interactions`, `components`,
/// `sticker_ids`, `encrypted`, `ephemeral`, `blob_ids`, `flags`)
pub const GUEST_ERR_FIELD: &str = "guest_field_not_allowed:";

fn refused(error: String) -> Error {
    create_error!(FailedValidation { error })
}

fn field_refused(field: &str) -> Error {
    refused(format!("{GUEST_ERR_FIELD}{field}"))
}

/// Characters that draw nothing and could be used to split a link apart
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

/// The text as the link rules read it: invisible characters dropped, the
/// look-alikes of `.`, `/` and `:` replaced by the real ones, lowercased
fn link_scan_form(text: &str) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        if is_invisible(c) {
            continue;
        }

        match c {
            '\u{3002}' | '\u{FF0E}' | '\u{FF61}' | '\u{2024}' | '\u{FE52}' => out.push('.'),
            '\u{FF0F}' | '\u{2044}' | '\u{2215}' => out.push('/'),
            '\u{FF1A}' => out.push(':'),
            _ => out.extend(c.to_lowercase()),
        }
    }

    out
}

fn contains(chars: &[char], needle: &str) -> bool {
    let needle: Vec<char> = needle.chars().collect();
    chars
        .windows(needle.len())
        .any(|window| window == needle.as_slice())
}

fn is_host_char(c: char) -> bool {
    c.is_alphanumeric() || c == '-' || c == '.'
}

/// The run of host characters that ends right before `end`
fn host_before(chars: &[char], end: usize) -> &[char] {
    let mut start = end;
    while start > 0 && is_host_char(chars[start - 1]) {
        start -= 1;
    }

    &chars[start..end]
}

/// `host` without the one trailing dot of a fully qualified name
fn without_root_dot(host: &[char]) -> &[char] {
    match host.split_last() {
        Some((&'.', rest)) => rest,
        _ => host,
    }
}

/// Whether `host` ends in `name.tld`: a top-level label of two or more
/// letters, digits or hyphens that starts with a letter, right after a label
/// that ends in a letter or digit
fn is_domain(host: &[char]) -> bool {
    let mut labels = without_root_dot(host).rsplit(|c| *c == '.');
    let (Some(tld), Some(name)) = (labels.next(), labels.next()) else {
        return false;
    };

    tld.len() >= 2
        && tld[0].is_alphabetic()
        && tld.iter().all(|c| c.is_alphanumeric() || *c == '-')
        && name.last().is_some_and(|c| c.is_alphanumeric())
}

/// Whether `host` ends in four dot-separated groups of one to three digits
fn is_ipv4(host: &[char]) -> bool {
    let groups: Vec<&[char]> = without_root_dot(host)
        .rsplit(|c| *c == '.')
        .take(4)
        .collect();

    groups.len() == 4
        && groups.iter().all(|group| {
            !group.is_empty() && group.len() <= 3 && group.iter().all(|c| c.is_ascii_digit())
        })
}

/// Whether a `/` in the text stands right after a host name or address,
/// with or without a port between them
fn has_host_with_path(chars: &[char]) -> bool {
    for (at, c) in chars.iter().enumerate() {
        if *c != '/' {
            continue;
        }

        let mut host = host_before(chars, at);

        // `host:port/`: the host is what stands before the port
        if !host.is_empty() && host.iter().all(|c| c.is_ascii_digit()) {
            let port_start = at - host.len();
            if port_start > 0 && chars[port_start - 1] == ':' {
                host = host_before(chars, port_start - 1);
            }
        }

        if is_domain(host) || is_ipv4(host) {
            return true;
        }
    }

    false
}

/// Whether `text` holds something a guest may not post as a link
///
/// The text is first put in one form: characters that draw nothing
/// (soft hyphen, zero-width and direction marks, U+2060..U+206F, U+FEFF) are
/// removed, the look-alikes of `.` (U+3002, U+FF0E, U+FF61, U+2024, U+FE52),
/// `/` (U+FF0F, U+2044, U+2215) and `:` (U+FF1A) become the real character,
/// and everything is lowercased. Then it is a link when any of these holds:
///
/// 1. it contains `://` (any scheme, a made-up one included);
/// 2. it contains `www.`, anywhere;
/// 3. it contains `](` or `]:` (a markdown link, image or link definition);
/// 4. a `/` stands right after a host: either a name that ends in
///    `<letter or digit>.<tld>` where the tld is two or more letters, digits
///    or hyphens and starts with a letter, or four dot-separated groups of
///    one to three digits. One trailing dot on the host and a `:port`
///    between host and slash are allowed for.
///
/// Letters and digits are Unicode ones. A bare `example.com` with no slash
/// after it, an email address and a number such as `5.30` or `v1.2/alpha`
/// are not links. Rule 4 also catches `file.txt/x` or two sentences run
/// together around a slash; that is accepted.
///
/// A check for `http://`, `https://` and `www.` alone never finds a link
/// this does not.
pub fn guest_text_has_link(text: &str) -> bool {
    let chars = link_scan_form(text);

    contains(&chars, "://")
        || contains(&chars, "www.")
        || contains(&chars, "](")
        || contains(&chars, "]:")
        || has_host_with_path(&chars)
}

/// How many replies ask to ping the author of the message they answer
pub fn guest_reply_pings(replies: Option<&[v0::ReplyIntent]>) -> usize {
    replies
        .unwrap_or_default()
        .iter()
        .filter(|reply| reply.mention)
        .count()
}

/// The mention count of a guest message: the distinct users the server's
/// parser finds in `content`, plus `reply_pings`
///
/// Reply pings are counted one each, without reading who wrote the answered
/// message, so a reply ping of a user the text also mentions counts twice.
pub fn guest_mention_count(content: Option<&str>, reply_pings: usize) -> usize {
    let in_text = content
        .map(|text| revolt_parser::parse_message(text).user_mentions.len())
        .unwrap_or(0);

    in_text.saturating_add(reply_pings)
}

/// The mention and link rules for one text
pub fn validate_guest_text(content: &str, reply_pings: usize) -> Result<()> {
    if guest_mention_count(Some(content), reply_pings) > GUEST_MAX_MENTIONS {
        return Err(refused(GUEST_ERR_MENTIONS.to_string()));
    }

    if guest_text_has_link(content) {
        return Err(refused(GUEST_ERR_LINK.to_string()));
    }

    Ok(())
}

/// The length rule: `content` is at most `max_bytes` bytes of UTF-8
///
/// `max_bytes` is `limits.guest.message_length`. A guest sends no embeds, so
/// this is the sum `Message::validate_sum` checks, with the same answer.
pub fn validate_guest_length(content: Option<&str>, max_bytes: usize) -> Result<()> {
    if content.map_or(0, str::len) > max_bytes {
        return Err(create_error!(PayloadTooLarge));
    }

    Ok(())
}

fn filled<T>(list: &Option<Vec<T>>) -> bool {
    list.as_ref().is_some_and(|list| !list.is_empty())
}

/// Everything about a guest's send that needs no database and no Redis: the
/// fields a guest may not set, then the mention and link rules
///
/// Length is not checked here; see [`validate_guest_length`].
pub fn validate_guest_send(data: &v0::DataMessageSend) -> Result<()> {
    // No rest pattern: a field added to the send body has to be sorted
    // here before this compiles.
    let v0::DataMessageSend {
        nonce: _,
        content,
        attachments,
        replies,
        embeds,
        masquerade,
        interactions,
        components,
        sticker_ids,
        encrypted,
        ephemeral,
        blob_ids,
        flags,
    } = data;

    let set = [
        ("attachments", filled(attachments)),
        ("embeds", filled(embeds)),
        ("masquerade", masquerade.is_some()),
        (
            "interactions",
            interactions
                .as_ref()
                .is_some_and(|interactions| !interactions.is_default()),
        ),
        ("components", filled(components)),
        ("sticker_ids", filled(sticker_ids)),
        ("encrypted", encrypted.is_some()),
        ("ephemeral", ephemeral.is_some()),
        ("blob_ids", blob_ids.is_some()),
        ("flags", flags.is_some_and(|flags| flags != 0)),
    ];

    if let Some((field, _)) = set.iter().find(|(_, is_set)| *is_set) {
        return Err(field_refused(field));
    }

    validate_guest_text(
        content.as_deref().unwrap_or_default(),
        guest_reply_pings(replies.as_deref()),
    )
}

/// The same for a guest's edit: no embeds, and the mention and link rules
/// on the new text
///
/// An edit pings nobody, so the mention rule only keeps the text itself
/// within what a send allows. Length is not checked here; see
/// [`validate_guest_length`].
pub fn validate_guest_edit(data: &v0::DataEditMessage) -> Result<()> {
    let v0::DataEditMessage { content, embeds } = data;

    if filled(embeds) {
        return Err(field_refused("embeds"));
    }

    match content {
        Some(content) => validate_guest_text(content, 0),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use revolt_result::ErrorType;
    use serde_json::json;

    use super::*;

    /// A user id the parser accepts: 26 characters of the ULID alphabet
    fn id(letter: &str) -> String {
        format!("01{}", letter.repeat(24))
    }

    fn at(letter: &str) -> String {
        format!("<@{}>", id(letter))
    }

    fn send(body: serde_json::Value) -> v0::DataMessageSend {
        serde_json::from_value(body).expect("a send body")
    }

    fn edit(body: serde_json::Value) -> v0::DataEditMessage {
        serde_json::from_value(body).expect("an edit body")
    }

    /// The `FailedValidation` string of a refusal, `None` when accepted
    fn reason(result: Result<()>) -> Option<String> {
        match result {
            Ok(()) => None,
            Err(error) => match error.error_type {
                ErrorType::FailedValidation { error } => Some(error),
                other => panic!("refused with {other:?}, not FailedValidation"),
            },
        }
    }

    fn field(name: &str) -> Option<String> {
        Some(format!("guest_field_not_allowed:{name}"))
    }

    const LINKS: &[&str] = &[
        // 1. any scheme
        "http://example.com",
        "see https://example.com/page now",
        "HTTPS://EXAMPLE.COM",
        "ftp://files.example",
        "sloga://invite/abc",
        "hxxp://example.com",
        "x://y",
        "http\u{FF1A}\u{FF0F}\u{FF0F}example.com",
        "http:\u{200B}//example.com",
        // 2. www.
        "www.example.com",
        "go to WWW.Example.Com",
        "w\u{200B}ww.example.com",
        "www\u{3002}example\u{3002}com",
        // 3. markdown
        "[click](example)",
        "![image](x)",
        "[click][1]\n\n[1]: //example.com",
        // 4. a host followed by a slash
        "example.com/x",
        "EXAMPLE.COM/x",
        "example.com/",
        "sub.example.co.uk/a/b",
        "discord.gg/abc",
        "see example.com/x for more",
        "//example.com/x",
        "example.com./x",
        "example.com:8080/x",
        "user@example.com/x",
        "example.xn--p1ai/x",
        "ex\u{00E4}mple.com/x",
        "example\u{3002}com/x",
        "example\u{FF0E}com\u{FF0F}x",
        "example\u{FF61}com/x",
        "exa\u{200B}mple.com/x",
        "example.\u{2060}com/x",
        "192.168.0.1/admin",
        "10.0.0.1:8080/x",
        // caught by rule 4 although no link was meant
        "file.txt/other",
    ];

    const NOT_LINKS: &[&str] = &[
        "",
        "hello there",
        "see you at 5.30",
        "5.30/6.30 works for me",
        "v1.2/alpha",
        "version 1.20/beta",
        "e.g. this",
        "e.g./i.e.",
        "etc./and so on",
        "p.s./x",
        "and/or",
        "w/o",
        "24/7",
        "3.5/5 stars",
        "at 10:30/11:30",
        "a.b/c",
        "ok.../fine",
        "hxxp",
        "hxxp example[.]com/x",
        "example.com",
        "visit example.com today",
        "mail me at user@example.com",
        "1.2.3",
        "[x] done",
        "array[0] (first)",
        "http: //example",
    ];

    /// The table of the link rule. Fails if: a listed link passes, or a
    /// listed ordinary text is refused.
    #[test]
    fn link_rule_table() {
        for text in LINKS {
            assert!(guest_text_has_link(text), "not seen as a link: {text:?}");
        }

        for text in NOT_LINKS {
            assert!(!guest_text_has_link(text), "seen as a link: {text:?}");
        }
    }

    /// The parser decides what a mention is: distinct ids, nothing inside a
    /// closed code span or block, nothing right after a backslash.
    #[test]
    fn mention_count_follows_the_parser() {
        let (ann, bob) = (at("A"), at("B"));
        let cases = [
            ("hello".to_string(), 0),
            (format!("hi {ann}"), 1),
            (format!("{ann} and {ann} again"), 1),
            (format!("{ann} {bob}"), 2),
            (format!("{ann}{bob}"), 2),
            // closed code hides a mention
            (format!("`{ann}` {bob}"), 1),
            (format!("```\n{ann}\n```\n{bob}"), 1),
            (format!("```\n{ann}{bob}\n```"), 0),
            // an unclosed marker hides nothing
            (format!("```\n{ann}{bob}"), 2),
            (format!("`{ann} {bob}"), 2),
            // an escaped mention is not one
            (format!("\\{ann} {bob}"), 1),
            // not an id the parser takes
            ("<@someone> <@else>".to_string(), 0),
        ];
        for (text, expected) in cases {
            assert_eq!(guest_mention_count(Some(&text), 0), expected, "{text:?}");
            assert_eq!(
                guest_mention_count(Some(&text), 2),
                expected + 2,
                "{text:?} with two reply pings"
            );
        }

        assert_eq!(guest_mention_count(None, 0), 0);
        assert_eq!(guest_mention_count(None, 3), 3);
    }

    #[test]
    fn reply_pings_count_only_the_replies_that_ask_for_one() {
        let data = send(json!({
            "content": "hi",
            "replies": [
                { "id": id("C"), "mention": true },
                { "id": id("D"), "mention": false },
                { "id": id("E"), "mention": true, "fail_if_not_exists": false },
            ],
        }));
        assert_eq!(guest_reply_pings(data.replies.as_deref()), 2);
        let none: &[v0::ReplyIntent] = &[];
        assert_eq!(guest_reply_pings(Some(none)), 0);
        assert_eq!(guest_reply_pings(None), 0);
    }

    /// A pre-check that counts every `<@` plus the reply pings, and looks for
    /// `http://`, `https://` and `www.`, is never looser than the server on
    /// mentions and never finds a link the server does not.
    #[test]
    fn a_simple_client_check_nests_with_these_rules() {
        let client_mentions = |text: &str, pings: usize| text.matches("<@").count() + pings;
        let client_link = |text: &str| {
            let text = text.to_lowercase();
            text.contains("http://") || text.contains("https://") || text.contains("www.")
        };

        let (ann, bob) = (at("A"), at("B"));
        let mut corpus: Vec<String> = LINKS
            .iter()
            .chain(NOT_LINKS)
            .map(|text| text.to_string())
            .collect();
        corpus.extend([
            format!("{ann} {bob}"),
            format!("`{ann}` {bob}"),
            format!("\\{ann} {bob} www.example.com"),
            format!("{ann} {ann} https://example.com"),
            "awww. so cute".to_string(),
            "<@someone> <@else>".to_string(),
        ]);

        for text in &corpus {
            for pings in [0, 1, 2] {
                assert!(
                    guest_mention_count(Some(text), pings) <= client_mentions(text, pings),
                    "the server counts more mentions than the client: {text:?}"
                );
            }

            assert!(
                !client_link(text) || guest_text_has_link(text),
                "the client finds a link the server does not: {text:?}"
            );
        }
    }

    /// A plain message passes, with or without the empty fields a client may
    /// send along.
    #[test]
    fn a_plain_send_passes() {
        let ann = at("A");
        let accepted = [
            json!({ "content": "hello" }),
            json!({ "content": "hello", "nonce": "n" }),
            json!({
                "content": "hello",
                "attachments": [],
                "embeds": [],
                "components": [],
                "sticker_ids": [],
                "replies": [],
                "interactions": {},
                "flags": 0,
            }),
            json!({ "content": format!("hi {ann}") }),
            json!({ "content": format!("{ann} {ann}") }),
            json!({ "content": "hi", "replies": [{ "id": id("C"), "mention": true }] }),
            json!({
                "content": format!("hi {ann}"),
                "replies": [{ "id": id("C"), "mention": false }],
            }),
            json!({
                "content": "hi",
                "replies": [
                    { "id": id("C"), "mention": false },
                    { "id": id("D"), "mention": false },
                ],
            }),
            // an empty message is the model's `EmptyMessage`, not a guest rule
            json!({}),
        ];
        for body in accepted {
            let result = validate_guest_send(&send(body.clone()));
            assert!(result.is_ok(), "{body}: {result:?}");
        }
    }

    /// Fails if: a field a guest may not set passes, or its refusal string
    /// changes.
    #[test]
    fn every_other_send_field_is_refused_by_name() {
        let cases = [
            (json!({ "content": "x", "attachments": ["file"] }), "attachments"),
            (json!({ "content": "x", "embeds": [{ "title": "t" }] }), "embeds"),
            (json!({ "content": "x", "masquerade": { "name": "someone" } }), "masquerade"),
            (
                json!({ "content": "x", "interactions": { "reactions": ["x"] } }),
                "interactions",
            ),
            (
                json!({ "content": "x", "interactions": { "restrict_reactions": true } }),
                "interactions",
            ),
            (json!({ "content": "x", "sticker_ids": [id("S")] }), "sticker_ids"),
            (json!({ "sticker_ids": [id("S")] }), "sticker_ids"),
            (json!({ "content": "x", "ephemeral": { "ttl_s": 60 } }), "ephemeral"),
            (json!({ "content": "x", "blob_ids": [id("F")] }), "blob_ids"),
            (json!({ "content": "x", "blob_ids": [] }), "blob_ids"),
            (json!({ "content": "x", "flags": 1 }), "flags"),
            (json!({ "content": "x", "flags": 4 }), "flags"),
        ];
        for (body, name) in cases {
            assert_eq!(
                reason(validate_guest_send(&send(body.clone()))),
                field(name),
                "{body}"
            );
        }
    }

    #[test]
    fn a_send_follows_the_mention_and_link_rules() {
        let (ann, bob) = (at("A"), at("B"));
        let mentions = Some(GUEST_ERR_MENTIONS.to_string());
        let link = Some(GUEST_ERR_LINK.to_string());
        let cases = [
            (json!({ "content": format!("{ann} {bob}") }), mentions.clone()),
            (
                json!({
                    "content": format!("hi {ann}"),
                    "replies": [{ "id": id("C"), "mention": true }],
                }),
                mentions.clone(),
            ),
            (
                json!({
                    "content": "hi",
                    "replies": [
                        { "id": id("C"), "mention": true },
                        { "id": id("D"), "mention": true },
                    ],
                }),
                mentions.clone(),
            ),
            (json!({ "content": "see https://example.com" }), link.clone()),
            (json!({ "content": "example.com/x" }), link.clone()),
            (json!({ "content": "[click](example)" }), link.clone()),
            // both: the mention rule answers first
            (
                json!({ "content": format!("{ann} {bob} https://example.com") }),
                mentions.clone(),
            ),
            // a refused field answers before either
            (
                json!({ "content": format!("{ann} {bob}"), "sticker_ids": [id("S")] }),
                field("sticker_ids"),
            ),
        ];
        for (body, expected) in cases {
            assert_eq!(
                reason(validate_guest_send(&send(body.clone()))),
                expected,
                "{body}"
            );
        }

        assert_eq!(GUEST_ERR_MENTIONS, "guest_too_many_mentions");
        assert_eq!(GUEST_ERR_LINK, "guest_links_not_allowed");
        assert_eq!(GUEST_ERR_FIELD, "guest_field_not_allowed:");
        assert_eq!(GUEST_MAX_MENTIONS, 1);
    }

    #[test]
    fn an_edit_follows_the_same_rules() {
        let (ann, bob) = (at("A"), at("B"));
        let cases = [
            (json!({ "content": "fixed a typo" }), None),
            (json!({ "content": format!("hi {ann}") }), None),
            (json!({ "content": "fixed", "embeds": [] }), None),
            (json!({}), None),
            (
                json!({ "content": format!("{ann} {bob}") }),
                Some(GUEST_ERR_MENTIONS.to_string()),
            ),
            (
                json!({ "content": "now with www.example.com" }),
                Some(GUEST_ERR_LINK.to_string()),
            ),
            (json!({ "content": "x", "embeds": [{ "title": "t" }] }), field("embeds")),
            (json!({ "embeds": [{ "description": "d" }] }), field("embeds")),
        ];
        for (body, expected) in cases {
            assert_eq!(
                reason(validate_guest_edit(&edit(body.clone()))),
                expected,
                "{body}"
            );
        }
    }

    /// Bytes, not characters, and the answer the routes already give.
    #[test]
    fn length_is_counted_in_bytes() {
        assert!(validate_guest_length(None, 0).is_ok());
        assert!(validate_guest_length(Some(""), 0).is_ok());
        assert!(validate_guest_length(Some("12345"), 5).is_ok());

        let error = validate_guest_length(Some("123456"), 5).expect_err("six bytes in five");
        assert!(matches!(error.error_type, ErrorType::PayloadTooLarge), "{error:?}");

        // five characters, ten bytes
        let wide = "\u{00E9}".repeat(5);
        assert_eq!(wide.chars().count(), 5);
        assert!(validate_guest_length(Some(&wide), 10).is_ok());
        let error = validate_guest_length(Some(&wide), 9).expect_err("ten bytes in nine");
        assert!(matches!(error.error_type, ErrorType::PayloadTooLarge), "{error:?}");
    }
}
