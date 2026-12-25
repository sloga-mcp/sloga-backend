use std::collections::HashMap;

use serde_json::Value;

auto_derived!(
    /// How much a user wants to hear from one server or channel: the
    /// client's `NotificationState`
    #[derive(Copy)]
    #[serde(rename_all = "lowercase")]
    pub enum NotifyLevel {
        /// Every message
        All,
        /// Only messages that mention the user (user, role or @everyone)
        Mention,
        /// Nothing, not even a mention
        None,
    }

    /// The push-relevant part of one user's synced `notifications` setting,
    /// rebuilt from that setting on every write. Never the source of truth:
    /// the client owns the setting, this is a server-side copy that push
    /// fan-out can query.
    ///
    /// `all_servers` and `all_channels` repeat the ids whose level is
    /// [`NotifyLevel::All`], so the users who want every message from a
    /// server or channel are found through two multikey indexes instead of
    /// a member scan.
    pub struct NotificationPrefs {
        /// User id
        #[serde(rename = "_id")]
        pub id: String,
        /// Server ids set to "all"
        #[serde(default)]
        pub all_servers: Vec<String>,
        /// Channel ids set to "all"
        #[serde(default)]
        pub all_channels: Vec<String>,
        /// Per-server level
        #[serde(default)]
        pub server: HashMap<String, NotifyLevel>,
        /// Per-channel level (threads, DMs and groups included)
        #[serde(default)]
        pub channel: HashMap<String, NotifyLevel>,
        /// Muted servers: when the mute ends (ms since the epoch), `None`
        /// for a mute without an end
        #[serde(default)]
        pub server_mutes: HashMap<String, Option<i64>>,
        /// Muted channels, as `server_mutes`
        #[serde(default)]
        pub channel_mutes: HashMap<String, Option<i64>>,
    }
);

/// What kind of conversation a message was sent in, as far as notification
/// settings go
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushScopeKind {
    /// Direct message, group or saved notes: defaults to every message
    Private,
    /// Server text channel: defaults to mentions only
    ServerChannel,
    /// Thread under a server text channel: inherits the parent channel
    Thread,
}

/// The conversation one push is about
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushScope {
    pub kind: PushScopeKind,
    /// The channel (or thread) the message was sent in
    pub channel: String,
    /// The thread's parent channel
    pub parent: Option<String>,
    /// The server, for server channels and threads
    pub server: Option<String>,
}

impl PushScope {
    /// The scope of a message in `channel`, read from the push payload's
    /// channel copy. `None` for a channel kind that holds no messages
    pub fn from_channel(channel: &revolt_models::v0::Channel) -> Option<PushScope> {
        use revolt_models::v0::Channel;

        match channel {
            Channel::DirectMessage { id, .. }
            | Channel::Group { id, .. }
            | Channel::SavedMessages { id, .. } => Some(PushScope {
                kind: PushScopeKind::Private,
                channel: id.clone(),
                parent: None,
                server: None,
            }),
            Channel::TextChannel { id, server, .. } => Some(PushScope {
                kind: PushScopeKind::ServerChannel,
                channel: id.clone(),
                parent: None,
                server: Some(server.clone()),
            }),
            Channel::Thread {
                id,
                server,
                parent_channel,
                ..
            } => Some(PushScope {
                kind: PushScopeKind::Thread,
                channel: id.clone(),
                parent: Some(parent_channel.clone()),
                server: Some(server.clone()),
            }),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }
}

/// Whether a stored mute is in force at `now_ms`
fn mute_active(until: &Option<i64>, now_ms: i64) -> bool {
    match until {
        None => true,
        Some(until) => *until > now_ms,
    }
}

impl NotificationPrefs {
    /// Build the copy from the raw JSON string the client stores under the
    /// `notifications` settings key, applying the client's own `clean()`
    /// rules: unknown levels are dropped, a legacy `"muted"` level is a mute
    /// without an end, a mute whose `until` is not a number or has passed
    /// is dropped. `None` when the text is not a JSON object, which the
    /// client also reads as "all defaults".
    pub fn from_settings_json(user_id: &str, raw: &str, now_ms: i64) -> Option<NotificationPrefs> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(raw) else {
            return None;
        };

        let mut prefs = NotificationPrefs {
            id: user_id.to_string(),
            all_servers: vec![],
            all_channels: vec![],
            server: HashMap::new(),
            channel: HashMap::new(),
            server_mutes: HashMap::new(),
            channel_mutes: HashMap::new(),
        };

        levels(
            root.get("server"),
            &mut prefs.server,
            &mut prefs.server_mutes,
        );
        levels(
            root.get("channel"),
            &mut prefs.channel,
            &mut prefs.channel_mutes,
        );
        mutes(root.get("server_mutes"), &mut prefs.server_mutes, now_ms);
        mutes(root.get("channel_mutes"), &mut prefs.channel_mutes, now_ms);

        prefs.all_servers = ids_at(&prefs.server, NotifyLevel::All);
        prefs.all_channels = ids_at(&prefs.channel, NotifyLevel::All);
        Some(prefs)
    }

    /// Whether nothing is stored that differs from the client's defaults
    pub fn is_default(&self) -> bool {
        self.server.is_empty()
            && self.channel.is_empty()
            && self.server_mutes.is_empty()
            && self.channel_mutes.is_empty()
    }

    /// The level in force for `scope`, as the client's `computeForChannel`
    pub fn level(&self, scope: &PushScope) -> NotifyLevel {
        self.level_with_source(scope).0
    }

    /// The level in force for `scope`, and whether it was set on the
    /// scope's own channel (or thread) rather than inherited
    pub fn level_with_source(&self, scope: &PushScope) -> (NotifyLevel, bool) {
        if let Some(level) = self.channel.get(&scope.channel) {
            return (*level, true);
        }

        let inherited = match scope.kind {
            PushScopeKind::Private => Some(NotifyLevel::All),
            PushScopeKind::ServerChannel => None,
            PushScopeKind::Thread => scope
                .parent
                .as_ref()
                .and_then(|parent| self.channel.get(parent).copied()),
        };

        let level = inherited
            .or_else(|| {
                scope
                    .server
                    .as_ref()
                    .and_then(|server| self.server.get(server).copied())
            })
            .unwrap_or(NotifyLevel::Mention);

        (level, false)
    }

    /// Whether `scope` is muted at `now_ms`, as the client's `isMuted`: the
    /// server's mute, the channel's own, and for a thread its parent's
    pub fn is_muted(&self, scope: &PushScope, now_ms: i64) -> bool {
        let server = scope
            .server
            .as_ref()
            .and_then(|server| self.server_mutes.get(server))
            .is_some_and(|until| mute_active(until, now_ms));

        let parent = scope
            .parent
            .as_ref()
            .and_then(|parent| self.channel_mutes.get(parent))
            .is_some_and(|until| mute_active(until, now_ms));

        let own = self
            .channel_mutes
            .get(&scope.channel)
            .is_some_and(|until| mute_active(until, now_ms));

        server || parent || own
    }

    /// Whether a user the message names directly (mentioned, a DM or group
    /// member, a joined thread member) still gets its push, as the client's
    /// `onMessage` would show it: never while muted or at "none"; at
    /// "mention", a DM or group only when mentioned, and a thread when
    /// mentioned or when the "mention" is inherited (joining a thread
    /// follows it, by design). A server channel's named users are its
    /// mentions.
    pub fn allows_named_push(&self, scope: &PushScope, mentioned: bool, now_ms: i64) -> bool {
        if self.is_muted(scope, now_ms) {
            return false;
        }

        match self.level_with_source(scope) {
            (NotifyLevel::All, _) => true,
            (NotifyLevel::None, _) => false,
            (NotifyLevel::Mention, set_here) => match scope.kind {
                PushScopeKind::Private => mentioned,
                PushScopeKind::Thread => mentioned || !set_here,
                PushScopeKind::ServerChannel => true,
            },
        }
    }

    /// Whether an @everyone or role mention reaches the user: anything but a
    /// mute or "none" (the client notifies a mention at "mention")
    pub fn allows_mass_mention_push(&self, scope: &PushScope, now_ms: i64) -> bool {
        !self.is_muted(scope, now_ms) && self.level(scope) != NotifyLevel::None
    }

    /// Whether the user wants a push for every message in `scope`
    pub fn wants_every_message(&self, scope: &PushScope, now_ms: i64) -> bool {
        !self.is_muted(scope, now_ms) && self.level(scope) == NotifyLevel::All
    }
}

/// Read one level map (`server` or `channel`). A legacy `"muted"` level
/// becomes a mute without an end, as the client migrates it
fn levels(
    value: Option<&Value>,
    into: &mut HashMap<String, NotifyLevel>,
    legacy_mutes: &mut HashMap<String, Option<i64>>,
) {
    let Some(Value::Object(map)) = value else {
        return;
    };

    for (id, entry) in map
        .iter()
        .filter(|(id, _)| is_stored_id(id))
        .take(MAX_ENTRIES)
    {
        match entry.as_str() {
            Some("all") => {
                into.insert(id.clone(), NotifyLevel::All);
            }
            Some("mention") => {
                into.insert(id.clone(), NotifyLevel::Mention);
            }
            Some("none") => {
                into.insert(id.clone(), NotifyLevel::None);
            }
            Some("muted") => {
                legacy_mutes.insert(id.clone(), None);
            }
            _ => {}
        }
    }
}

/// Read one mute map as the client's `clean()` does: an entry is kept when
/// it is truthy and its `until` is undefined (a mute without an end) or a
/// number still in the future. A truthy non-object (`true`, `"x"`, `[]`)
/// has no `until`, so it is a mute without an end; `until: null` is
/// neither undefined nor a number, so it is dropped
fn mutes(value: Option<&Value>, into: &mut HashMap<String, Option<i64>>, now_ms: i64) {
    let Some(Value::Object(map)) = value else {
        return;
    };

    for (id, entry) in map
        .iter()
        .filter(|(id, _)| is_stored_id(id))
        .take(MAX_ENTRIES)
    {
        let until = match entry {
            Value::Null | Value::Bool(false) => continue,
            Value::String(text) if text.is_empty() => continue,
            Value::Number(number) if number.as_f64() == Some(0.0) => continue,
            Value::Object(entry) => entry.get("until"),
            _ => None,
        };

        match until {
            None => {
                into.insert(id.clone(), None);
            }
            Some(Value::Number(until)) => {
                let until = until
                    .as_i64()
                    .or_else(|| until.as_f64().map(|until| until as i64));
                if let Some(until) = until {
                    if until > now_ms {
                        into.insert(id.clone(), Some(until));
                    }
                }
            }
            _ => {}
        }
    }
}

/// The most entries kept from one map. The setting is free text a user
/// uploads, and its keys become field names in the stored row
const MAX_ENTRIES: usize = 2_000;

/// Whether a key is a server or channel id (a 26-character ULID). Anything
/// else names nothing push can match, and a key with `$` or `.` could not be
/// stored as a field name, so it is dropped
fn is_stored_id(id: &str) -> bool {
    id.len() == 26 && id.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn ids_at(map: &HashMap<String, NotifyLevel>, level: NotifyLevel) -> Vec<String> {
    let mut ids: Vec<String> = map
        .iter()
        .filter(|(_, entry)| **entry == level)
        .map(|(id, _)| id.clone())
        .collect();
    ids.sort_unstable();
    ids
}
