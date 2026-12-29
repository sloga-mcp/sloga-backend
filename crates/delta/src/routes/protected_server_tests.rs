//! Protected servers: what each content route refuses there, and who may
//! use the routes such a server has of its own.
//!
//! A Protected server holds protected text channels, whose own tests live
//! with the routes, and voice channels without a text chat (`no_text`). Its
//! rows are stored directly here, also those of a channel the driver would
//! refuse in one, the way a damaged database would hold it.
//!
//! Every test runs on whichever driver `TEST_DB` names. "Control" says what
//! has to be taken out of the code for the test to fail.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iso8601_timestamp::Timestamp;
use rand::Rng;
use revolt_database::{
    events::client::EventV1,
    voice::{
        annotations::{add_allowed_annotator, get_allowed_annotators},
        create_voice_state, delete_channel_voice_state, get_voice_state,
        remote_control::{
            create_remote_control_offer, fetch_remote_control_offer, RemoteControlOffer,
        },
        update_voice_state,
        watch::{create_watch_session, fetch_watch_session},
        UserVoiceChannel,
    },
    Account, Bot, CalendarEvent, Channel, ChannelFollow, Database, DiscordImportJob, File,
    ImportStatus, Interaction, InteractionKind, Invite, Message, MessageFilter, MessageQuery,
    MessageTimePeriod, Metadata, MlsHistoryLink, PartialChannel, PartialMessage, PartialServer,
    Server, ServerProtectionState, Session, User, VoiceE2eeMode, Webhook,
};
use revolt_models::v0;
use revolt_permissions::DEFAULT_WEBHOOK_PERMISSIONS;
use rocket::http::{ContentType, Header, Method, Status};
use rocket::tokio::time::timeout;
use serde_json::{json, Value};
use ulid::Ulid;

use super::servers::protected_state::fixture;
use crate::util::prot_gate::closed_by_staff;
use crate::util::test::{guests_on, rt, TestHarness};

/// 32 zero bytes, unpadded standard base64
const KEY32: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// A status and the JSON body (`Null` when there is none)
type Answer = (Status, Value);

struct Person {
    account: Account,
    user: User,
}

impl Person {
    async fn new(harness: &TestHarness) -> Person {
        let (account, _, user) = harness.new_user().await;
        Person { account, user }
    }

    /// A new login. Rate limits are kept per login, so a request sent with
    /// one never meets a limit another request used up.
    async fn login(&self, harness: &TestHarness) -> Session {
        self.account
            .create_session(&harness.db, String::new())
            .await
            .expect("`Session`")
    }
}

/// An ordinary server and a Protected one, both owned by `owner`, with
/// `member` in both and `stranger` in neither
struct World {
    harness: TestHarness,
    owner: Person,
    member: Person,
    stranger: Person,
    ordinary: Server,
    /// An ordinary text channel of `ordinary`
    text: Channel,
    /// An ordinary voice channel of `ordinary`, with a text chat
    lounge: Channel,
    protected: Server,
    /// The voice channel without a text chat of `protected`
    voice: Channel,
}

/// A server text channel (`TextChannel`): the keys every one has, and `more`
fn channel_row(server_id: &str, more: Value) -> Channel {
    let mut row = json!({
        "channel_type": "TextChannel",
        "_id": Ulid::new().to_string(),
        "server": server_id,
        "name": "channel",
    });
    for (key, value) in more.as_object().expect("an object") {
        row[key.as_str()] = value.clone();
    }
    serde_json::from_value(row).expect("`Channel`")
}

/// A complete voice channel of a Protected server
fn voice_row(server_id: &str) -> Channel {
    channel_row(
        server_id,
        json!({
            "no_text": true,
            "voice": { "max_users": 5, "e2ee_mode": "EncryptedOnly" },
        }),
    )
}

/// Put a channel's row in the store without what `insert_channel` asks
async fn store_directly(db: &Database, channel: &Channel) {
    match db {
        Database::Reference(reference) => {
            let id = channel.id().to_string();
            let mut channels = reference.channels.lock().await;
            assert!(channels.insert(id, channel.clone()).is_none());
        }
        Database::MongoDb(mongo) => {
            mongo
                .col::<Channel>("channels")
                .insert_one(channel)
                .await
                .expect("the raw insert");
        }
    }
}

/// Store a Protected server: a copy of `like`'s settings under a new id,
/// owned by `owner`, with one voice channel. `damaged` are channels no
/// driver would store in it, so their rows are written directly.
async fn store_protected_server(
    harness: &TestHarness,
    like: &Server,
    owner: &str,
    server_id: String,
    damaged: &[&Channel],
) -> (Server, Channel) {
    let voice = voice_row(&server_id);
    let server = Server {
        id: server_id,
        owner: owner.to_string(),
        channels: vec![voice.id().to_string()],
        protected_mode: true,
        // Theirs name a channel of the other server
        system_messages: None,
        ..like.clone()
    };
    harness.db.insert_server(&server).await.expect("`Server`");
    harness.db.insert_channel(&voice).await.expect("`Channel`");
    for channel in damaged {
        store_directly(&harness.db, channel).await;
    }

    let server = harness.db.fetch_server(&server.id).await.expect("`Server`");
    assert!(
        server.protected_mode,
        "the fixture: the stored server is Protected"
    );
    let voice = harness
        .db
        .fetch_channel(voice.id())
        .await
        .expect("`Channel`");
    assert!(
        voice.refuse_no_text().is_err(),
        "the fixture: the stored voice channel has no text chat"
    );
    (server, voice)
}

async fn world() -> World {
    world_with(|_| Vec::new()).await.0
}

/// [`world`], with the channels `damaged` makes for the Protected server's
/// id stored in it as well, and handed back
async fn world_with(damaged: impl FnOnce(&str) -> Vec<Channel>) -> (World, Vec<Channel>) {
    let harness = TestHarness::new().await;
    let owner = Person::new(&harness).await;
    let member = Person::new(&harness).await;
    let stranger = Person::new(&harness).await;

    let (ordinary, _) = harness.new_server(&owner.user).await;
    let text = harness.new_channel(&ordinary).await;
    let lounge = harness.new_voice_channel(&ordinary).await;
    let ordinary = harness
        .db
        .fetch_server(&ordinary.id)
        .await
        .expect("`Server`");

    let server_id = Ulid::new().to_string();
    let damaged = damaged(&server_id);
    let rows: Vec<&Channel> = damaged.iter().collect();
    let (protected, voice) =
        store_protected_server(&harness, &ordinary, &owner.user.id, server_id, &rows).await;

    for server in [&ordinary, &protected] {
        for person in [&owner, &member] {
            harness.join_server(server, &person.user).await;
        }
    }

    let world = World {
        harness,
        owner,
        member,
        stranger,
        ordinary,
        text,
        lounge,
        protected,
        voice,
    };
    (world, damaged)
}

impl World {
    /// `method` on `path` with `body`, on a new login of `person`
    async fn ask(&self, person: &Person, method: Method, path: &str, body: &Value) -> Answer {
        let session = person.login(&self.harness).await;
        send(
            &self.harness,
            method,
            path,
            Some(("x-session-token", &session.token)),
            body,
        )
        .await
    }

    /// The owner and the member in the calls of `channels`, both sharing
    /// their screen
    async fn everyone_calls(&self, channels: &[&Channel]) {
        for channel in channels {
            let call = UserVoiceChannel::from_channel(channel);
            for person in [&self.owner, &self.member] {
                create_voice_state(&call, &person.user.id, Timestamp::now_utc())
                    .await
                    .expect("voice state");
                update_voice_state(
                    &call,
                    &person.user.id,
                    &v0::PartialUserVoiceState {
                        screen_video: Some(true),
                        screensharing: Some(true),
                        ..Default::default()
                    },
                )
                .await
                .expect("a shared screen");
            }
        }
    }

    async fn everyone_hangs_up(&self, channels: &[&Channel]) {
        for channel in channels {
            delete_channel_voice_state(
                &UserVoiceChannel::from_channel(channel),
                &[self.owner.user.id.clone(), self.member.user.id.clone()],
            )
            .await
            .expect("teardown");
        }
    }

    /// The stored messages of a channel, newest ten
    async fn messages_in(&self, channel_id: &str) -> Vec<Message> {
        self.harness
            .db
            .fetch_messages(MessageQuery {
                limit: Some(10),
                filter: MessageFilter {
                    channel: Some(channel_id.to_string()),
                    ..Default::default()
                },
                time_period: MessageTimePeriod::Absolute {
                    before: None,
                    after: None,
                    sort: None,
                },
            })
            .await
            .expect("messages")
    }

    /// A file `person` uploaded and nothing uses yet
    async fn upload(&self, person: &Person, tag: &str) -> String {
        let id = Ulid::new().to_string();
        self.harness
            .db
            .insert_attachment(&File {
                id: id.clone(),
                tag: tag.to_string(),
                filename: "plain.png".to_string(),
                hash: None,
                uploaded_at: Some(Timestamp::now_utc()),
                uploader_id: Some(person.user.id.clone()),
                used_for: None,
                deleted: None,
                reported: None,
                metadata: Metadata::File,
                content_type: "image/png".to_string(),
                size: 10,
                message_id: None,
                user_id: None,
                server_id: None,
                object_id: None,
            })
            .await
            .expect("`File`");
        id
    }

    /// Whether nothing uses the uploaded file. The sweep of unused uploads
    /// deletes such a file.
    async fn is_unclaimed(&self, file_id: &str) -> bool {
        self.harness
            .db
            .fetch_attachment_by_id(file_id)
            .await
            .expect("`File`")
            .used_for
            .is_none()
    }
}

async fn send(
    harness: &TestHarness,
    method: Method,
    path: &str,
    token: Option<(&'static str, &str)>,
    body: &Value,
) -> Answer {
    let mut request = harness
        .client
        .req(method, path.to_string())
        .header(ContentType::JSON);
    if let Some((header, token)) = token {
        request = request.header(Header::new(header, token.to_string()));
    }
    let response = request.body(body.to_string()).dispatch().await;
    let status = response.status();
    let body = response.into_string().await.unwrap_or_default();

    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// The error type of an answer, "" for one that is not an error
fn error_of(answer: &Answer) -> &str {
    answer.1["type"].as_str().unwrap_or_default()
}

#[track_caller]
fn assert_refused(answer: &Answer, error: &str, case: &str) {
    assert_eq!(error_of(answer), error, "{}: {:?}", case, answer);
}

#[track_caller]
fn assert_accepted(answer: &Answer, case: &str) {
    assert!(answer.0.class().is_success(), "{}: {:?}", case, answer);
}

/// Now, plus `minutes`, in ms
fn in_minutes(minutes: i64) -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_millis() as i64;
    now + minutes * 60 * 1000
}

/// What a request gets in an ordinary channel
#[derive(Clone, Copy)]
enum Elsewhere {
    /// It goes through
    Works,
    /// It gets past the refusal and fails on something else
    Says(&'static str),
}

struct Case {
    name: &'static str,
    method: Method,
    path: String,
    body: Value,
    /// Sent twice, byte for byte. The body carries a `nonce`, so a route
    /// that takes the nonce before it refuses answers the second one with
    /// something else.
    twice: bool,
    /// Compared with an ordinary voice channel, not an ordinary text channel
    call: bool,
    elsewhere: Elsewhere,
}

/// Every request that writes or relays something in a channel, aimed at
/// `channel`: `other` is a second person in its call, `source` a message of
/// the ordinary channel `from`, `files` two uploads of the caller
fn requests(
    channel: &str,
    other: &str,
    from: &str,
    source: &str,
    files: Option<(&str, &str)>,
) -> Vec<Case> {
    use Elsewhere::{Says, Works};

    let nonce = || Ulid::new().to_string();
    let missing = Ulid::new().to_string();
    let mut cases = Vec::new();
    let mut add = |name, method, path: String, body, elsewhere| {
        cases.push(Case {
            name,
            method,
            path: format!("/channels/{}", path),
            body,
            twice: false,
            call: false,
            elsewhere,
        })
    };

    let mut plain = json!({ "nonce": nonce(), "content": "readable" });
    let mut later = json!({
        "nonce": nonce(),
        "content": "readable, later",
        "scheduled_at": in_minutes(60),
    });
    if let Some((now, then)) = files {
        plain["attachments"] = json!([now]);
        later["attachments"] = json!([then]);
    }

    let post = Method::Post;
    add(
        "a message",
        post,
        format!("{}/messages", channel),
        plain,
        Works,
    );
    add(
        "an encrypted message",
        post,
        format!("{}/messages", channel),
        json!({
            "nonce": nonce(),
            "encrypted": {
                "v": 1,
                "group_id": "0".repeat(64),
                "epoch": 0,
                "sender_device_id": "0".repeat(32),
                "nonce": "A".repeat(32),
                "ciphertext": "A".repeat(64),
                "sig": "A".repeat(86),
            },
        }),
        Says("ProtectedFieldRefused"),
    );
    add(
        "a scheduled message",
        post,
        format!("{}/scheduled_messages", channel),
        later,
        Works,
    );
    add(
        "a poll",
        post,
        format!("{}/polls", channel),
        json!({
            "nonce": nonce(),
            "question": "Lunch?",
            "answers": [{ "text": "Yes" }, { "text": "No" }],
        }),
        Works,
    );
    add(
        "a soft reserve sheet",
        post,
        format!("{}/softres", channel),
        json!({
            "nonce": nonce(),
            "title": "Sunday MC",
            "edition": "classic",
            "raids": ["mc"],
        }),
        Works,
    );
    add(
        "a dice roll",
        post,
        format!("{}/roll", channel),
        json!({ "nonce": nonce(), "notation": "1d20" }),
        Works,
    );
    add(
        "a forward",
        post,
        format!("{}/messages/{}/forward", from, source),
        json!({ "nonce": nonce(), "destination": channel }),
        Works,
    );
    add(
        "a thread",
        post,
        format!("{}/threads", channel),
        json!({ "name": "Thread" }),
        Works,
    );
    add(
        "a webhook",
        post,
        format!("{}/webhooks", channel),
        json!({ "name": "Webhook" }),
        Works,
    );

    // These start from a row that is not there. Past the refusal the route
    // looks for it.
    let not_found = Says("NotFound");
    add(
        "a slash command",
        post,
        format!("{}/interactions", channel),
        json!({ "command_id": missing }),
        not_found,
    );
    add(
        "a command suggestion",
        post,
        format!("{}/interactions/autocomplete", channel),
        json!({ "command_id": missing, "focused_option": "x" }),
        not_found,
    );
    add(
        "a thread from a message",
        post,
        format!("{}/messages/{}/threads", channel, missing),
        json!({ "name": "Thread" }),
        not_found,
    );
    add(
        "a button click",
        post,
        format!("{}/messages/{}/interact", channel, missing),
        json!({ "custom_id": "x" }),
        not_found,
    );
    add(
        "a message edit",
        Method::Patch,
        format!("{}/messages/{}", channel, missing),
        json!({ "content": "edited" }),
        not_found,
    );
    add(
        "a sheet edit",
        Method::Patch,
        format!("{}/softres/{}", channel, missing),
        json!({ "title": "Edited" }),
        not_found,
    );
    add(
        "a sheet reserve",
        Method::Put,
        format!("{}/softres/{}/reserve", channel, missing),
        json!({ "character_name": "Thrall", "class": "shaman", "items": [1] }),
        not_found,
    );
    for (name, method, action) in [
        ("a sheet reserve taken back", Method::Delete, "reserve"),
        ("a sheet lock", post, "lock"),
        ("a sheet unlock", Method::Delete, "lock"),
    ]
    .iter()
    .copied()
    {
        add(
            name,
            method,
            format!("{}/softres/{}/{}", channel, missing, action),
            Value::Null,
            not_found,
        );
    }

    for case in cases.iter_mut() {
        case.twice = case.body.get("nonce").is_some();
    }

    let mut calls = Vec::new();
    let mut add = |name, method, path: String, body| {
        calls.push(Case {
            name,
            method,
            path: format!("/channels/{}", path),
            body,
            twice: false,
            call: true,
            elsewhere: Works,
        })
    };
    add(
        "a caption",
        post,
        format!("{}/captions", channel),
        json!({ "text": "spoken", "lang": "en-US" }),
    );
    add(
        "a drawing",
        post,
        format!("{}/annotations", channel),
        json!({
            "target": other,
            "strokes": [{ "points": [1000, 1000, 5000, 5000], "color": 0, "width": 0 }],
            "seq": 1,
        }),
    );
    add(
        "a drawing permission",
        Method::Put,
        format!("{}/annotations/allow", channel),
        json!({ "user": other }),
    );
    add(
        "a remote control request",
        post,
        format!("{}/control/request", channel),
        json!({ "sharer": other }),
    );
    add(
        "a remote control offer",
        post,
        format!("{}/control/offer", channel),
        json!({ "target": other, "sharer_ephemeral_pub": KEY32, "rc_session_id": KEY32 }),
    );
    add(
        "a watch party",
        post,
        format!("{}/watch", channel),
        json!({ "media": { "provider": "youtube", "video_id": "dQw4w9WgXcQ" } }),
    );

    cases.append(&mut calls);
    cases
}

/// A message in the ordinary text channel, for the forwards
async fn a_message(world: &World, content: &str) -> String {
    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &format!("/channels/{}/messages", world.text.id()),
            &json!({ "content": content }),
        )
        .await;
    assert_accepted(&answer, "the message to start from");
    answer.1["_id"].as_str().expect("an id").to_string()
}

/// No route writes or relays anything into a voice channel without a text
/// chat, for the server's owner, in the call: plain or encrypted, now or
/// later. Nothing is stored, no uploaded file is claimed, no nonce is
/// spent and nobody in the call hears of it.
///
/// Control, one per case: the route's `refuse_no_text` dropped. Then
/// - message, encrypted message, poll, sheet, roll, forward: both drivers
///   refuse the message itself with the same error, but after the nonce is
///   taken, so the second send answers something else;
/// - message and scheduled message: the file is claimed as well;
/// - scheduled message, webhook, every case in a call: it goes through or
///   fails on something else;
/// - thread: refused by the driver with another error;
/// - the rest: the missing row is looked for (`NotFound`).
#[test]
fn nothing_is_written_into_a_voice_channel_without_text() {
    rt().block_on(Box::pin(
        nothing_is_written_into_a_voice_channel_without_text_case(),
    ))
}

async fn nothing_is_written_into_a_voice_channel_without_text_case() {
    let mut world = world().await;
    let voice = world.voice.id().to_string();
    world.everyone_calls(&[&world.voice]).await;
    // The member let the owner draw, so only the refusal is in the way
    add_allowed_annotator(&voice, &world.member.user.id, &world.owner.user.id)
        .await
        .expect("the consent");

    let source = a_message(&world, "forward me").await;
    let now = world.upload(&world.owner, "attachments").await;
    let then = world.upload(&world.owner, "attachments").await;

    for case in requests(
        &voice,
        &world.member.user.id,
        world.text.id(),
        &source,
        Some((&now, &then)),
    ) {
        let times = if case.twice { 2 } else { 1 };
        for _ in 0..times {
            let answer = world
                .ask(&world.owner, case.method, &case.path, &case.body)
                .await;
            assert_refused(&answer, "ChannelProtected", case.name);
        }
    }

    let db = &world.harness.db;
    assert!(world.messages_in(&voice).await.is_empty());
    assert!(db
        .fetch_scheduled_messages_by_author(&voice, &world.owner.user.id)
        .await
        .expect("scheduled messages")
        .is_empty());
    assert!(db
        .fetch_open_polls_for_channel(&voice)
        .await
        .expect("polls")
        .is_empty());
    assert!(db
        .fetch_open_sheet_ids_for_channel(&voice)
        .await
        .expect("sheets")
        .is_empty());
    assert!(db
        .fetch_threads_by_parent(&voice)
        .await
        .expect("threads")
        .is_empty());
    assert!(db
        .fetch_webhooks_for_channel(&voice)
        .await
        .expect("webhooks")
        .is_empty());
    assert!(fetch_watch_session(&voice).await.expect("redis").is_none());
    assert!(get_allowed_annotators(&voice, &world.owner.user.id)
        .await
        .expect("redis")
        .is_empty());
    assert!(world.is_unclaimed(&now).await, "the message's file");
    assert!(
        world.is_unclaimed(&then).await,
        "the scheduled message's file"
    );

    // Published after every refusal on the same FIFO subscription, so
    // anything the refusals sent has been seen by the time this is
    a_message(&world, "marker").await;
    let text = world.text.id().to_string();
    world
        .harness
        .wait_for_event(&text, |event| {
            matches!(
                event,
                EventV1::Message(message) if message.content.as_deref() == Some("marker")
            )
        })
        .await;
    world.harness.assert_no_buffered_event(&voice, |_| true);
    let private = format!("{}!", world.member.user.id);
    world.harness.assert_no_buffered_event(&private, |event| {
        matches!(
            event,
            EventV1::CallCaption { .. }
                | EventV1::CallAnnotation { .. }
                | EventV1::CallAnnotationConsent { .. }
                | EventV1::WatchSessionUpdate { .. }
                | EventV1::RemoteControlOffered { .. }
        )
    });

    // The call itself goes on
    let call = UserVoiceChannel::from_channel(&world.voice);
    for person in [&world.owner, &world.member] {
        assert!(get_voice_state(&call, &person.user.id)
            .await
            .expect("redis")
            .is_some());
    }

    world.everyone_hangs_up(&[&world.voice]).await;
}

/// The same requests in the ordinary server answer as they always did: they
/// go through, or fail on the row that is missing.
///
/// Control: `refuse_no_text` answering for every channel.
#[test]
fn the_same_requests_go_through_in_an_ordinary_server() {
    rt().block_on(Box::pin(
        the_same_requests_go_through_in_an_ordinary_server_case(),
    ))
}

async fn the_same_requests_go_through_in_an_ordinary_server_case() {
    let world = world().await;
    world.everyone_calls(&[&world.lounge]).await;
    add_allowed_annotator(
        world.lounge.id(),
        &world.member.user.id,
        &world.owner.user.id,
    )
    .await
    .expect("the consent");
    let source = a_message(&world, "forward me").await;

    for (channel, call) in [(&world.text, false), (&world.lounge, true)] {
        for case in requests(
            channel.id(),
            &world.member.user.id,
            world.text.id(),
            &source,
            None,
        ) {
            if case.call != call {
                continue;
            }
            let answer = world
                .ask(&world.owner, case.method, &case.path, &case.body)
                .await;
            match case.elsewhere {
                Elsewhere::Works => assert_accepted(&answer, case.name),
                Elsewhere::Says(error) => assert_refused(&answer, error, case.name),
            }
        }
    }

    world.everyone_hangs_up(&[&world.lounge]).await;
}

/// Someone who is not in the server gets the very answer they get for an
/// ordinary channel, so nothing says what kind of channel it is.
///
/// Control, one per case: the refusal moved in front of the route's
/// permission check.
#[test]
fn a_stranger_cannot_tell_the_channel_kinds_apart() {
    rt().block_on(Box::pin(
        a_stranger_cannot_tell_the_channel_kinds_apart_case(),
    ))
}

async fn a_stranger_cannot_tell_the_channel_kinds_apart_case() {
    let world = world().await;
    let member = &world.member.user.id;

    // The stranger may read the message being forwarded, so that request
    // gets as far as its destination
    let (own, channels) = world.harness.new_server(&world.stranger.user).await;
    world.harness.join_server(&own, &world.stranger.user).await;
    let own_channel = &channels[0];
    let own_message = world
        .ask(
            &world.stranger,
            Method::Post,
            &format!("/channels/{}/messages", own_channel.id()),
            &json!({ "content": "mine" }),
        )
        .await;
    assert_accepted(&own_message, "the message to forward");
    let own_message = own_message.1["_id"].as_str().expect("an id").to_string();

    let of =
        |channel: &Channel| requests(channel.id(), member, own_channel.id(), &own_message, None);
    let hidden = of(&world.voice);
    let text = of(&world.text);
    let lounge = of(&world.lounge);

    for ((hidden, text), lounge) in hidden.iter().zip(text.iter()).zip(lounge.iter()) {
        let open = if hidden.call { lounge } else { text };
        let mut answers = Vec::new();
        for case in [hidden, open] {
            answers.push(
                world
                    .ask(&world.stranger, case.method, &case.path, &case.body)
                    .await,
            );
        }
        assert_refused(&answers[0], "MissingPermission", hidden.name);
        assert_eq!(answers[0], answers[1], "{}", hidden.name);
    }
}

/// A thread under a voice channel without a text chat takes no message. No
/// driver stores such a thread; this one is put in as a damaged row.
///
/// Control: `refuse_no_text` asked on the channel and not on its permission
/// channel. Both drivers still refuse the message, after the nonce is
/// taken, so the second send answers something else.
#[test]
fn a_thread_under_it_takes_no_message() {
    rt().block_on(Box::pin(a_thread_under_it_takes_no_message_case()))
}

async fn a_thread_under_it_takes_no_message_case() {
    let world = world().await;

    // A second Protected server, so that the thread can name its parent
    // before either of them is stored
    let server_id = Ulid::new().to_string();
    let parent = voice_row(&server_id);
    let thread = channel_row(
        &server_id,
        json!({
            "channel_type": "Thread",
            "parent_channel": parent.id(),
            "creator": world.owner.user.id,
        }),
    );
    store_protected_server(
        &world.harness,
        &world.ordinary,
        &world.owner.user.id,
        server_id,
        &[&parent, &thread],
    )
    .await;

    let body = json!({ "nonce": Ulid::new().to_string(), "content": "readable" });
    for _ in 0..2 {
        let answer = world
            .ask(
                &world.owner,
                Method::Post,
                &format!("/channels/{}/messages", thread.id()),
                &body,
            )
            .await;
        assert_refused(&answer, "ChannelProtected", "a message in the thread");
    }
    assert!(world.messages_in(thread.id()).await.is_empty());
}

/// Recording a call is allowed. The live roster says who is recording and
/// no line is written; in an ordinary voice channel both happen.
///
/// Control: recording refused, or the roster update dropped. Dropping only
/// the early return is not seen here, since both drivers refuse the line
/// and the route logs that: `recording_ends_before_its_notice` in
/// `protected_server_scan_tests` covers it.
#[test]
fn recording_shows_in_the_roster_and_writes_nothing() {
    rt().block_on(Box::pin(
        recording_shows_in_the_roster_and_writes_nothing_case(),
    ))
}

async fn recording_shows_in_the_roster_and_writes_nothing_case() {
    let mut world = world().await;
    world.everyone_calls(&[&world.voice, &world.lounge]).await;
    let voice = world.voice.id().to_string();
    let call = UserVoiceChannel::from_channel(&world.voice);
    let owner = world.owner.user.id.clone();

    for (method, recording) in [(Method::Put, true), (Method::Delete, false)] {
        let answer = world
            .ask(
                &world.owner,
                method,
                &format!("/channels/{}/recording", voice),
                &Value::Null,
            )
            .await;
        assert_accepted(&answer, "recording in a voice channel without text");
        assert_eq!(
            get_voice_state(&call, &owner)
                .await
                .expect("redis")
                .expect("in the call")
                .recording,
            recording
        );
        world
            .harness
            .wait_for_event(&voice, |event| {
                matches!(
                    event,
                    EventV1::UserVoiceStateUpdate { id, data, .. }
                        if id == &owner && data.recording == Some(recording)
                )
            })
            .await;
    }
    assert!(world.messages_in(&voice).await.is_empty());

    let answer = world
        .ask(
            &world.owner,
            Method::Put,
            &format!("/channels/{}/recording", world.lounge.id()),
            &Value::Null,
        )
        .await;
    assert_accepted(&answer, "recording in an ordinary voice channel");
    assert_eq!(world.messages_in(world.lounge.id()).await.len(), 1);

    world
        .everyone_hangs_up(&[&world.voice, &world.lounge])
        .await;
}

/// A watch party that is somehow running there can be ended and nothing
/// else: no change of what is playing, no new host.
///
/// Control: `refuse_no_text` dropped from `watch_update` or `watch_host`.
#[test]
fn a_stray_watch_party_can_only_be_ended() {
    rt().block_on(Box::pin(a_stray_watch_party_can_only_be_ended_case()))
}

async fn a_stray_watch_party_can_only_be_ended_case() {
    let world = world().await;
    world.everyone_calls(&[&world.voice]).await;
    let voice = world.voice.id();
    create_watch_session(
        voice,
        &world.owner.user.id,
        v0::WatchMedia::YouTube {
            video_id: "dQw4w9WgXcQ".to_string(),
            title: None,
        },
    )
    .await
    .expect("redis")
    .expect("a new party");

    let path = format!("/channels/{}/watch", voice);
    let answer = world
        .ask(
            &world.owner,
            Method::Patch,
            &path,
            &json!({ "playing": true, "position_ms": 5000, "rate_permille": 1000 }),
        )
        .await;
    assert_refused(&answer, "ChannelProtected", "a change");
    let answer = world
        .ask(
            &world.owner,
            Method::Put,
            &format!("{}/host", path),
            &json!({ "user": world.member.user.id }),
        )
        .await;
    assert_refused(&answer, "ChannelProtected", "a new host");

    let session = fetch_watch_session(voice)
        .await
        .expect("redis")
        .expect("still running");
    assert_eq!(session.host_id, world.owner.user.id);
    assert!(!session.playing);

    let answer = world
        .ask(&world.owner, Method::Delete, &path, &Value::Null)
        .await;
    assert_accepted(&answer, "the end");
    assert!(fetch_watch_session(voice).await.expect("redis").is_none());

    world.everyone_hangs_up(&[&world.voice]).await;
}

/// A remote control offer that is somehow pending there cannot be accepted,
/// only declined.
///
/// Control: `refuse_no_text` dropped from `assert_offer_predicate` (the
/// accept goes on to look for the call's voice node).
#[test]
fn a_stray_control_offer_can_only_be_declined() {
    rt().block_on(Box::pin(a_stray_control_offer_can_only_be_declined_case()))
}

async fn a_stray_control_offer_can_only_be_declined_case() {
    let world = world().await;
    world.everyone_calls(&[&world.voice]).await;
    let voice = world.voice.id();
    let offer = RemoteControlOffer {
        id: Ulid::new().to_string(),
        channel_id: voice.to_string(),
        server_id: Some(world.protected.id.clone()),
        sharer_id: world.owner.user.id.clone(),
        target_id: world.member.user.id.clone(),
        sharer_ephemeral_pub: KEY32.to_string(),
        rc_session_id: KEY32.to_string(),
        input_class: "kbm".to_string(),
        protocol_version: None,
    };
    assert!(create_remote_control_offer(&offer).await.expect("redis"));

    let path = format!("/channels/{}/control/offers/{}/respond", voice, offer.id);
    let answer = world
        .ask(
            &world.member,
            Method::Put,
            &path,
            &json!({ "accept": true, "controller_ephemeral_pub": KEY32 }),
        )
        .await;
    assert_refused(&answer, "ChannelProtected", "an accept");
    assert_eq!(
        fetch_remote_control_offer(&offer.id).await.expect("redis"),
        Some(offer.clone())
    );

    let answer = world
        .ask(
            &world.member,
            Method::Put,
            &path,
            &json!({ "accept": false }),
        )
        .await;
    assert_accepted(&answer, "a decline");
    assert!(fetch_remote_control_offer(&offer.id)
        .await
        .expect("redis")
        .is_none());

    world.everyone_hangs_up(&[&world.voice]).await;
}

/// A stored message in such a channel, which only a damaged database holds,
/// cannot be edited.
///
/// Control: `refuse_no_text` dropped from `message_edit`.
#[test]
fn a_stray_message_is_not_edited() {
    rt().block_on(Box::pin(a_stray_message_is_not_edited_case()))
}

async fn a_stray_message_is_not_edited_case() {
    let world = world().await;
    let stray = stray_message(&world, world.voice.id(), &world.owner.user.id).await;

    let answer = world
        .ask(
            &world.owner,
            Method::Patch,
            &format!("/channels/{}/messages/{}", world.voice.id(), stray),
            &json!({ "content": "edited" }),
        )
        .await;
    assert_refused(&answer, "ChannelProtected", "an edit");
    assert_eq!(
        world.messages_in(world.voice.id()).await[0]
            .content
            .as_deref(),
        Some("stray")
    );
}

/// A message stored past every check. Returns its id.
async fn stray_message(world: &World, channel_id: &str, author: &str) -> String {
    let message = Message {
        id: Ulid::new().to_string(),
        channel: channel_id.to_string(),
        author: author.to_string(),
        content: Some("stray".to_string()),
        ..Default::default()
    };
    world.harness.insert_raw_message(&message).await;
    message.id
}

/// A bot answers no interaction there, opens no form, and no filled in form
/// reaches it: not even the answer only the user sees, which is never
/// stored. The interaction's one answer stays unused.
///
/// No bot can be in a Protected server, so the bot here owns it, which is
/// the one way to pass the permission check.
///
/// Control, one per request: `refuse_no_text` dropped from
/// `interaction_respond`, `interaction_modal` or `interaction_modal_submit`.
/// The visible answer is refused by both drivers as well, after the one
/// answer is used up.
#[test]
fn bots_and_forms_answer_nothing_there() {
    rt().block_on(Box::pin(bots_and_forms_answer_nothing_there_case()))
}

async fn bots_and_forms_answer_nothing_there_case() {
    let mut world = world().await;
    let (bot, bot_user) = Bot::create(
        &world.harness.db,
        TestHarness::rand_string(),
        &world.owner.user,
        None,
    )
    .await
    .expect("`Bot`");
    let (server, voice) = store_protected_server(
        &world.harness,
        &world.ordinary,
        &bot_user.id,
        Ulid::new().to_string(),
        &[],
    )
    .await;
    world.harness.join_server(&server, &world.member.user).await;

    let form = json!({
        "custom_id": "report",
        "title": "Report",
        "inputs": [{ "custom_id": "summary", "label": "What?", "style": "Short", "required": true }],
    });
    let interaction = |kind, modal| Interaction {
        id: Ulid::new().to_string(),
        kind,
        token: "tok".to_string(),
        bot_id: bot.id.clone(),
        user_id: world.member.user.id.clone(),
        channel_id: voice.id().to_string(),
        message_id: None,
        command_id: Some("01COMMAND000000000000000000".to_string()),
        command_name: Some("report".to_string()),
        custom_id: None,
        values: Vec::new(),
        options: Default::default(),
        focused_option: None,
        modal,
        submitted_values: Vec::new(),
        submitted: false,
        responded: false,
    };
    let command = interaction(InteractionKind::Command, None);
    let submission = interaction(
        InteractionKind::ModalSubmit,
        Some(serde_json::from_value(form.clone()).expect("`Modal`")),
    );
    for row in [&command, &submission] {
        world
            .harness
            .db
            .insert_interaction(row)
            .await
            .expect("`Interaction`");
    }

    let as_bot = Some(("x-bot-token", bot.token.as_str()));
    for (case, path, body) in [
        (
            "an answer only the user sees",
            "respond",
            json!({ "token": "tok", "content": "readable", "ephemeral": true }),
        ),
        (
            "an answer",
            "respond",
            json!({ "token": "tok", "content": "readable" }),
        ),
        ("a form", "modal", json!({ "token": "tok", "modal": form })),
    ] {
        let path = format!("/interactions/{}/{}", command.id, path);
        let answer = send(&world.harness, Method::Post, &path, as_bot, &body).await;
        assert_refused(&answer, "ChannelProtected", case);
    }

    let answer = world
        .ask(
            &world.member,
            Method::Post,
            &format!("/interactions/{}/modal-submit", submission.id),
            &json!({ "values": { "summary": "readable" } }),
        )
        .await;
    assert_refused(&answer, "ChannelProtected", "a filled in form");

    for row in [&command, &submission] {
        let stored = world
            .harness
            .db
            .fetch_interaction(&row.id)
            .await
            .expect("`Interaction`");
        assert!(!stored.responded);
        assert!(!stored.submitted);
        assert!(stored.submitted_values.is_empty());
    }
    assert!(world.messages_in(voice.id()).await.is_empty());

    a_message(&world, "marker").await;
    let text = world.text.id().to_string();
    world
        .harness
        .wait_for_event(&text, |event| matches!(event, EventV1::Message(_)))
        .await;
    for topic in [
        voice.id().to_string(),
        format!("{}!", world.member.user.id),
        format!("{}!", bot_user.id),
    ] {
        world.harness.assert_no_buffered_event(&topic, |event| {
            matches!(
                event,
                EventV1::Message(_) | EventV1::InteractionCreate { .. }
            )
        });
    }
}

fn webhook_in(channel_id: &str, creator: &str) -> Webhook {
    Webhook {
        id: Ulid::new().to_string(),
        name: "Webhook".to_string(),
        avatar: None,
        creator_id: creator.to_string(),
        channel_id: channel_id.to_string(),
        permissions: *DEFAULT_WEBHOOK_PERMISSIONS,
        token: Some("secret".to_string()),
    }
}

/// A webhook that is somehow in such a channel posts nothing and edits
/// nothing, and a wrong token learns nothing about the channel.
///
/// Control, one per route: its `refuse_no_text` dropped. A post is refused
/// by both drivers too, after the nonce is taken; the unreadable GitHub body
/// answers something else; the edit goes through. For the wrong token: the
/// refusal moved in front of the token check.
#[test]
fn a_stray_webhook_posts_and_edits_nothing() {
    rt().block_on(Box::pin(a_stray_webhook_posts_and_edits_nothing_case()))
}

async fn a_stray_webhook_posts_and_edits_nothing_case() {
    let world = world().await;
    let webhook = webhook_in(world.voice.id(), &world.owner.user.id);
    let elsewhere = webhook_in(world.text.id(), &world.owner.user.id);
    for row in [&webhook, &elsewhere] {
        world
            .harness
            .db
            .insert_webhook(row)
            .await
            .expect("`Webhook`");
    }
    let harness = &world.harness;
    let post = |webhook: &Webhook, token: &str| format!("/webhooks/{}/{}", webhook.id, token);

    let body = json!({ "nonce": Ulid::new().to_string(), "content": "readable" });
    let path = post(&webhook, "secret");
    for _ in 0..2 {
        let answer = send(harness, Method::Post, &path, None, &body).await;
        assert_refused(&answer, "ChannelProtected", "a post");
    }
    let answer = send(harness, Method::Post, &post(&webhook, "wrong"), None, &body).await;
    assert_refused(&answer, "NotAuthenticated", "a wrong token");

    let answer = send(
        harness,
        Method::Post,
        &format!("{}/github", path),
        Some(("X-GitHub-Event", "star")),
        &json!("not an event"),
    )
    .await;
    assert_refused(&answer, "ChannelProtected", "a GitHub event");
    assert!(world.messages_in(world.voice.id()).await.is_empty());

    let stray = stray_message(&world, world.voice.id(), &webhook.id).await;
    let answer = send(
        harness,
        Method::Patch,
        &format!("{}/{}", path, stray),
        None,
        &json!({ "content": "edited" }),
    )
    .await;
    assert_refused(&answer, "ChannelProtected", "an edit");
    assert_eq!(
        world.messages_in(world.voice.id()).await[0]
            .content
            .as_deref(),
        Some("stray")
    );

    let answer = send(
        harness,
        Method::Post,
        &post(&elsewhere, "secret"),
        None,
        &json!({ "content": "readable" }),
    )
    .await;
    assert_accepted(&answer, "a post in an ordinary channel");
}

/// Mark a stored channel as an announcement channel
async fn announce(world: &World, channel: &Channel) {
    world
        .harness
        .db
        .update_channel(
            channel.id(),
            &PartialChannel {
                announcement: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("an announcement channel");
}

/// A Protected server gets no webhook, made directly or by following an
/// announcement channel, even in a channel whose own row does not say what
/// it is; and nothing is followed out of a voice channel without a text
/// chat.
///
/// Control: the server's `protected_mode` not read in `create_webhook` or
/// `follow_channel` (the damaged plain channel gets its webhook); for the
/// follows into and out of the voice channels, `refuse_no_text` dropped on
/// that side.
#[test]
fn no_webhook_and_no_follow_in_a_protected_server() {
    rt().block_on(Box::pin(
        no_webhook_and_no_follow_in_a_protected_server_case(),
    ))
}

async fn no_webhook_and_no_follow_in_a_protected_server_case() {
    let (world, damaged) = world_with(|server_id| {
        vec![
            channel_row(server_id, json!({})),
            channel_row(
                server_id,
                json!({
                    "no_text": true,
                    "announcement": true,
                    "voice": { "e2ee_mode": "EncryptedOnly" },
                }),
            ),
        ]
    })
    .await;
    let (plain, loud) = (&damaged[0], &damaged[1]);
    let news = world.harness.new_channel(&world.ordinary).await;
    announce(&world, &news).await;

    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &format!("/channels/{}/webhooks", plain.id()),
            &json!({ "name": "Webhook" }),
        )
        .await;
    assert_refused(&answer, "InvalidOperation", "a webhook");

    for (case, from, to, server, error) in [
        (
            "a follow into the damaged plain channel",
            &news,
            plain,
            &world.protected,
            "InvalidOperation",
        ),
        (
            "a follow into the voice channel",
            &news,
            &world.voice,
            &world.protected,
            "ChannelProtected",
        ),
        (
            "a follow out of the damaged voice channel",
            loud,
            &world.text,
            &world.ordinary,
            "ChannelProtected",
        ),
    ] {
        let answer = world
            .ask(
                &world.owner,
                Method::Post,
                &format!("/channels/{}/follow", from.id()),
                &json!({ "server": server.id, "channel": to.id() }),
            )
            .await;
        assert_refused(&answer, error, case);
        assert!(
            world
                .harness
                .db
                .fetch_webhooks_for_channel(to.id())
                .await
                .expect("webhooks")
                .is_empty(),
            "{}",
            case
        );
        assert!(
            world
                .harness
                .db
                .fetch_follows_by_source(from.id())
                .await
                .expect("follows")
                .is_empty(),
            "{}",
            case
        );
    }

    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &format!("/channels/{}/follow", news.id()),
            &json!({ "server": world.ordinary.id, "channel": world.text.id() }),
        )
        .await;
    assert_accepted(&answer, "a follow into an ordinary channel");
}

/// Nothing is published out of a voice channel without a text chat, and a
/// publish passes over one that somehow follows: the other followers get
/// their copy and the stray follow is left alone.
///
/// Control: `refuse_no_text` dropped from the source (the message is marked
/// published); the skip in the follower loop dropped (this follow's webhook
/// is missing, so the loop would delete the follow).
#[test]
fn a_publish_neither_leaves_nor_enters_it() {
    rt().block_on(Box::pin(a_publish_neither_leaves_nor_enters_it_case()))
}

async fn a_publish_neither_leaves_nor_enters_it_case() {
    let (world, damaged) = world_with(|server_id| {
        vec![channel_row(
            server_id,
            json!({
                "no_text": true,
                "announcement": true,
                "voice": { "e2ee_mode": "EncryptedOnly" },
            }),
        )]
    })
    .await;
    let loud = &damaged[0];

    let stray = stray_message(&world, loud.id(), &world.owner.user.id).await;
    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &format!("/channels/{}/messages/{}/crosspost", loud.id(), stray),
            &Value::Null,
        )
        .await;
    assert_refused(&answer, "ChannelProtected", "a publish out of it");
    assert_eq!(world.messages_in(loud.id()).await[0].flags, None);

    let news = world.harness.new_channel(&world.ordinary).await;
    announce(&world, &news).await;
    let webhook = webhook_in(world.text.id(), &world.owner.user.id);
    world
        .harness
        .db
        .insert_webhook(&webhook)
        .await
        .expect("`Webhook`");
    let follow = |target: &Channel, server: &Server, webhook_id: &str| ChannelFollow {
        id: Ulid::new().to_string(),
        source_channel: news.id().to_string(),
        source_server: world.ordinary.id.clone(),
        target_channel: target.id().to_string(),
        target_server: server.id.clone(),
        webhook_id: webhook_id.to_string(),
        created_by: world.owner.user.id.clone(),
        created_at: in_minutes(0),
    };
    let into_voice = follow(&world.voice, &world.protected, &Ulid::new().to_string());
    let into_text = follow(&world.text, &world.ordinary, &webhook.id);
    for row in [&into_voice, &into_text] {
        world
            .harness
            .db
            .insert_channel_follow(row)
            .await
            .expect("`ChannelFollow`");
    }

    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &format!("/channels/{}/messages", news.id()),
            &json!({ "content": "news" }),
        )
        .await;
    assert_accepted(&answer, "the news");
    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &format!(
                "/channels/{}/messages/{}/crosspost",
                news.id(),
                answer.1["_id"].as_str().expect("an id")
            ),
            &Value::Null,
        )
        .await;
    assert_accepted(&answer, "the publish");

    assert_eq!(world.messages_in(world.text.id()).await.len(), 1);
    assert!(world.messages_in(world.voice.id()).await.is_empty());
    assert!(
        world.harness.db.fetch_follow(&into_voice.id).await.is_ok(),
        "the stray follow is left alone"
    );
}

/// A forum post in a Protected server, through a forum only a damaged
/// database holds: no post, no message. The refusal is the driver's, the
/// route has none of its own.
///
/// Control: the drivers' `insert_channel` taking a thread in a Protected
/// server.
#[test]
fn a_stray_forum_takes_no_post() {
    rt().block_on(Box::pin(a_stray_forum_takes_no_post_case()))
}

async fn a_stray_forum_takes_no_post_case() {
    let (world, damaged) =
        world_with(|server_id| vec![channel_row(server_id, json!({ "channel_type": "Forum" }))])
            .await;
    let forum = &damaged[0];

    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &format!("/channels/{}/posts", forum.id()),
            &json!({ "title": "Post", "message": { "content": "readable" } }),
        )
        .await;
    assert_refused(&answer, "InvalidOperation", "a post");
    assert!(world
        .harness
        .db
        .fetch_threads_by_parent(forum.id())
        .await
        .expect("threads")
        .is_empty());
}

/// An edit never makes the channel anything but an encrypted voice channel,
/// and a refused edit changes nothing and claims no file. The user limit can
/// still be set and cleared, with a body from before the call mode existed,
/// and the mode stays Encrypted only; so can the name.
///
/// Control: `refuse_edit_on_no_text` dropped from the route (the driver
/// still refuses, but the icon of the Automatic case is claimed by then);
/// `merge_voice_edit` dropped from it (the limit edits are refused).
#[test]
fn an_edit_keeps_it_an_encrypted_voice_channel() {
    rt().block_on(Box::pin(an_edit_keeps_it_an_encrypted_voice_channel_case()))
}

async fn an_edit_keeps_it_an_encrypted_voice_channel_case() {
    let world = world().await;
    let path = format!("/channels/{}", world.voice.id());

    for body in [
        json!({ "voice": { "e2ee_mode": "Automatic" } }),
        json!({ "voice": { "e2ee_mode": "Open" } }),
        json!({ "voice": { "e2ee_mode": "Open", "allow_guests": true } }),
        json!({ "voice": { "allow_guests": true } }),
        json!({ "voice": { "max_users": 9, "e2ee_mode": "Automatic" } }),
        json!({ "remove": ["Voice"] }),
        json!({ "remove": ["Voice"], "voice": { "max_users": 9 } }),
        json!({ "announcement": true }),
    ] {
        let icon = world.upload(&world.owner, "icons").await;
        let mut body = body;
        body["name"] = json!("renamed");
        body["icon"] = json!(icon);

        let answer = world.ask(&world.owner, Method::Patch, &path, &body).await;
        let case = body.to_string();
        assert_refused(&answer, "InvalidOperation", &case);
        assert!(world.is_unclaimed(&icon).await, "{}", case);
        assert_eq!(
            world
                .harness
                .db
                .fetch_channel(world.voice.id())
                .await
                .expect("`Channel`"),
            world.voice,
            "{}",
            case
        );
    }

    let settings = |max_users| {
        let mut voice = world.voice.stored_voice().expect("voice settings").clone();
        voice.max_users = max_users;
        voice
    };
    for (body, max_users) in [
        (json!({ "voice": { "max_users": 7 } }), Some(7)),
        (json!({ "remove": ["VoiceMaxUsers"] }), None),
        (
            json!({ "voice": { "max_users": 8, "e2ee_mode": "EncryptedOnly" } }),
            Some(8),
        ),
        (json!({ "name": "renamed" }), Some(8)),
    ] {
        let answer = world.ask(&world.owner, Method::Patch, &path, &body).await;
        assert_accepted(&answer, &body.to_string());
        let stored = world
            .harness
            .db
            .fetch_channel(world.voice.id())
            .await
            .expect("`Channel`");
        assert_eq!(
            stored.stored_voice(),
            Some(&settings(max_users)),
            "{}",
            body
        );
        assert_eq!(stored.voice_mode(), VoiceE2eeMode::EncryptedOnly);
        assert!(stored.refuse_no_text().is_err(), "{}", body);
    }

    // The same edits in the ordinary server
    let path = format!("/channels/{}", world.lounge.id());
    for body in [
        json!({ "voice": { "max_users": 7 } }),
        json!({ "remove": ["Voice"] }),
        json!({ "announcement": true }),
    ] {
        let answer = world.ask(&world.owner, Method::Patch, &path, &body).await;
        assert_accepted(&answer, &body.to_string());
    }
}

/// While Protected servers can't be made, as the test config has it, asking
/// for one is refused with nothing written: no server, no membership. It is
/// never answered with an ordinary server. Saying no, or nothing, makes an
/// ordinary one.
///
/// Control: the checks dropped from `create_server` and `Server::create`
/// (a server is made and answered). Either alone refuses.
#[test]
fn a_protected_server_cannot_be_created() {
    rt().block_on(Box::pin(a_protected_server_cannot_be_created_case()))
}

async fn a_protected_server_cannot_be_created_case() {
    let world = world().await;
    let memberships = |user_id: String| {
        let db = world.harness.db.clone();
        async move {
            db.fetch_all_memberships(&user_id)
                .await
                .expect("memberships")
                .len()
        }
    };

    let answer = world
        .ask(
            &world.stranger,
            Method::Post,
            "/servers/create",
            &json!({ "name": "Server", "protected_mode": true }),
        )
        .await;
    assert_refused(&answer, "FeatureDisabled", "a Protected server");
    assert_eq!(memberships(world.stranger.user.id.clone()).await, 0);

    for body in [
        json!({ "name": "Server", "protected_mode": false }),
        json!({ "name": "Server" }),
    ] {
        let answer = world
            .ask(&world.stranger, Method::Post, "/servers/create", &body)
            .await;
        assert_accepted(&answer, &body.to_string());
        let id = answer.1["server"]["_id"].as_str().expect("an id");
        let stored = world.harness.db.fetch_server(id).await.expect("`Server`");
        assert!(!stored.protected_mode);
    }
    assert_eq!(memberships(world.stranger.user.id.clone()).await, 2);
}

/// While Protected servers can't be made, as the test config has it, no
/// channel is added to one that is there, whatever its kind, by an old app's
/// request or as the AFK channel; the server stays as it was. Someone
/// without the permission is told only that.
///
/// Control: the check of the switch dropped from `create_server_channel`
/// (the voice channels are made).
#[test]
fn no_channel_is_added_to_a_protected_server() {
    rt().block_on(Box::pin(no_channel_is_added_to_a_protected_server_case()))
}

async fn no_channel_is_added_to_a_protected_server_case() {
    let world = world().await;
    let bodies = [
        json!({ "type": "Text", "name": "New" }),
        json!({ "type": "Voice", "name": "New" }),
        json!({ "type": "Voice", "name": "New", "afk": true }),
        json!({ "type": "Voice", "name": "New", "voice": { "e2ee_mode": "EncryptedOnly" } }),
        json!({ "type": "Forum", "name": "New" }),
        json!({ "type": "Text", "name": "New", "announcement": true }),
    ];
    let path = |server: &Server| format!("/servers/{}/channels", server.id);

    for (index, body) in bodies.iter().enumerate() {
        // The voice channels it could have are held back by the switch alone
        let error = match index {
            1 | 3 => "FeatureDisabled",
            _ => "InvalidOperation",
        };
        let answer = world
            .ask(&world.owner, Method::Post, &path(&world.protected), body)
            .await;
        assert_refused(&answer, error, &body.to_string());
    }
    let answer = world
        .ask(
            &world.member,
            Method::Post,
            &path(&world.protected),
            &bodies[0],
        )
        .await;
    assert_refused(&answer, "MissingPermission", "a member");

    let stored = world
        .harness
        .db
        .fetch_server(&world.protected.id)
        .await
        .expect("`Server`");
    assert_eq!(stored.channels, world.protected.channels);
    assert_eq!(stored.afk_channel_id, None);

    for body in [&bodies[0], &bodies[1], &bodies[2], &bodies[4]] {
        let answer = world
            .ask(&world.owner, Method::Post, &path(&world.ordinary), body)
            .await;
        assert_accepted(&answer, &body.to_string());
    }
}

/// No bot is added to a Protected server and none registers a command for it;
/// the same bot goes into an ordinary one, and so does its command.
///
/// Control for the command: `protected_mode` not read in `create_command`.
/// Control: the check dropped from `invite_bot` and from `Member::create`.
/// Either alone refuses with the same error; the scan in
/// `protected_server_scan_tests` holds the route's own.
#[test]
fn no_bot_joins_a_protected_server() {
    rt().block_on(Box::pin(no_bot_joins_a_protected_server_case()))
}

async fn no_bot_joins_a_protected_server_case() {
    let world = world().await;
    let (bot, _) = Bot::create(
        &world.harness.db,
        TestHarness::rand_string(),
        &world.owner.user,
        None,
    )
    .await
    .expect("`Bot`");
    let path = format!("/bots/{}/invite", bot.id);

    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &path,
            &json!({ "server": world.protected.id }),
        )
        .await;
    assert_refused(&answer, "InvalidOperation", "a bot");
    assert!(world
        .harness
        .db
        .fetch_member(&world.protected.id, &bot.id)
        .await
        .is_err());

    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &path,
            &json!({ "server": world.ordinary.id }),
        )
        .await;
    assert_accepted(&answer, "a bot in an ordinary server");

    let path = format!("/bots/{}/commands", bot.id);
    let command =
        |server: &Server| json!({ "name": "raid", "description": "A raid", "server": server.id });
    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &path,
            &command(&world.protected),
        )
        .await;
    assert_refused(&answer, "InvalidOperation", "a command");
    let stored = world
        .harness
        .db
        .fetch_commands_by_bot(&bot.id)
        .await
        .expect("the commands");
    assert!(stored.is_empty(), "a command was stored");
    let answer = world
        .ask(&world.owner, Method::Post, &path, &command(&world.ordinary))
        .await;
    assert_accepted(&answer, "a command in an ordinary server");
}

/// A Protected server has no calendar: nothing is created, changed or
/// imported. An event that is somehow there can still be cancelled. Someone
/// outside the server is told only that it does not exist.
///
/// Control, one per route: `protected_mode` not read in `create_event`,
/// `edit_event` or `import_legacy_events`.
#[test]
fn a_protected_server_has_no_calendar() {
    rt().block_on(Box::pin(a_protected_server_has_no_calendar_case()))
}

async fn a_protected_server_has_no_calendar_case() {
    let world = world().await;
    let event = json!({ "title": "Raid", "start": in_minutes(60), "timezone": "UTC" });
    let create = |server: &Server| format!("/events/server/{}", server.id);

    let answer = world
        .ask(
            &world.member,
            Method::Post,
            &create(&world.protected),
            &event,
        )
        .await;
    assert_refused(&answer, "InvalidOperation", "an event");
    let answer = world
        .ask(
            &world.stranger,
            Method::Post,
            &create(&world.protected),
            &event,
        )
        .await;
    assert_refused(&answer, "NotFound", "a stranger's event");

    let answer = world
        .ask(
            &world.owner,
            Method::Post,
            &format!("{}/import", create(&world.protected)),
            &json!({ "channel": world.voice.id() }),
        )
        .await;
    assert_refused(&answer, "InvalidOperation", "an import");

    let stray = CalendarEvent::create(
        &world.harness.db,
        world.protected.id.clone(),
        world.owner.user.id.clone(),
        "stray".to_string(),
        None,
        None,
        in_minutes(60),
        None,
        false,
        "UTC".to_string(),
        None,
        None,
        None,
        None,
    )
    .await
    .expect("`CalendarEvent`");
    let path = format!("/events/event/{}", stray.id);
    let answer = world
        .ask(
            &world.owner,
            Method::Patch,
            &path,
            &json!({ "title": "edited" }),
        )
        .await;
    assert_refused(&answer, "InvalidOperation", "a change");
    let stored = world
        .harness
        .db
        .fetch_event(&stray.id)
        .await
        .expect("`CalendarEvent`");
    assert_eq!(stored.title, "stray");
    let answer = world
        .ask(&world.owner, Method::Delete, &path, &Value::Null)
        .await;
    assert_accepted(&answer, "a cancel");

    let answer = world
        .ask(
            &world.member,
            Method::Post,
            &create(&world.ordinary),
            &event,
        )
        .await;
    assert_accepted(&answer, "an event in an ordinary server");
    let answer = world
        .ask(
            &world.member,
            Method::Patch,
            &format!("/events/event/{}", answer.1["_id"].as_str().expect("an id")),
            &json!({ "title": "edited" }),
        )
        .await;
    assert_accepted(&answer, "a change in an ordinary server");
}

/// A guest is not let into a Protected server, even with its guest setting
/// on: no account, no membership. The same request with an ordinary
/// server's invite makes a guest.
///
/// Control: the check dropped from the route and `protected_mode` from
/// `guest::server_refusal` (`Member::create` refuses too, with another
/// error). The scan in `protected_server_scan_tests` holds the route's own.
#[test]
fn no_guest_joins_a_protected_server() {
    rt().block_on(Box::pin(async {
        guests_on().await;
        Box::pin(no_guest_joins_a_protected_server_case()).await
    }))
}

async fn no_guest_joins_a_protected_server_case() {
    let world = world().await;
    let owner = &world.owner.user;
    world
        .harness
        .db
        .update_server(
            &world.ordinary.id,
            &PartialServer {
                allow_guests: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("guests on");
    let like = world
        .harness
        .db
        .fetch_server(&world.ordinary.id)
        .await
        .expect("`Server`");
    let (protected, voice) = store_protected_server(
        &world.harness,
        &like,
        &owner.id,
        Ulid::new().to_string(),
        &[],
    )
    .await;
    assert!(
        protected.allow_guests,
        "the fixture: its guest setting is on"
    );

    let mut answers = Vec::new();
    for channel in [&voice, &world.text] {
        let invite = Invite::create_channel_invite(&world.harness.db, owner, channel)
            .await
            .expect("`Invite`");
        // From an address of its own: the allowance for one is counted in the
        // Redis every test shares
        let address = {
            let mut rng = rand::thread_rng();
            Ipv4Addr::new(
                10,
                rng.gen_range(0..=255),
                rng.gen_range(0..=255),
                rng.gen_range(1..=254),
            )
        };
        let response = world
            .harness
            .client
            .post("/auth/guest")
            .remote(SocketAddr::from((address, 40_000)))
            .header(ContentType::JSON)
            .body(
                json!({ "invite": invite.code(), "display_name": "Riverbank Visitor" }).to_string(),
            )
            .dispatch()
            .await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        answers.push((
            status,
            serde_json::from_str::<Value>(&body).unwrap_or(Value::Null),
        ));
    }

    assert_refused(&answers[0], "GuestNotAllowed", "a guest");
    assert_accepted(&answers[1], "a guest in an ordinary server");
    for (server, guests) in [(&protected, 0), (&world.ordinary, 1)] {
        assert_eq!(
            world
                .harness
                .db
                .count_guests_in_server(&server.id)
                .await
                .expect("a count"),
            guests
        );
    }
}

/// The sticker step of an import is not started for a Protected server, and
/// no job is queued; it is for an ordinary one.
///
/// Control: the check dropped from the route.
#[test]
fn no_sticker_import_into_a_protected_server() {
    rt().block_on(Box::pin(async {
        // Before anything reads the config
        revolt_config::overwrite_config(|settings| {
            settings.api.import.discord.enabled = true;
            settings.api.import.discord.client_id = "1".to_string();
            settings.api.import.discord.bot_token = "none".to_string();
        })
        .await;
        Box::pin(no_sticker_import_into_a_protected_server_case()).await
    }))
}

async fn no_sticker_import_into_a_protected_server_case() {
    let world = world().await;
    let owner = &world.owner.user.id;

    for (server, allowed) in [(&world.protected, false), (&world.ordinary, true)] {
        let mut job = DiscordImportJob::new(owner.clone(), "template".to_string());
        job.status = ImportStatus::Completed;
        job.server_id = Some(server.id.clone());
        job.source_guild_id = Some("1".to_string());
        world
            .harness
            .db
            .insert_discord_import_job(&job)
            .await
            .expect("`DiscordImportJob`");

        let answer = world
            .ask(
                &world.owner,
                Method::Post,
                &format!("/import/discord/jobs/{}/stickers", job.id),
                &Value::Null,
            )
            .await;
        if allowed {
            assert_accepted(&answer, "an ordinary server");
        } else {
            assert_refused(&answer, "InvalidOperation", "a Protected server");
        }
        assert_eq!(
            world
                .harness
                .db
                .fetch_active_discord_import_job_for_user(owner)
                .await
                .expect("a lookup")
                .is_some(),
            allowed
        );
    }
}

/// One of a Protected server's own routes, `/servers/<server>/<path>`: what
/// a member, a member with a seat, a staff member and the owner get. `None`
/// goes through.
struct OwnRoute {
    method: Method,
    path: &'static str,
    body: Value,
    answers: [Option<&'static str>; 4],
    /// Works in an ordinary server too
    ordinary: bool,
}

/// Every route a Protected server has of its own, by who asks. Someone
/// outside the server, staff or not, gets byte for byte what they get for a
/// server that does not exist. The owner's routes take the owner only, also
/// from staff and from people with a seat. An ordinary server is refused by
/// all but the one that says what kind of server it is.
///
/// The staff route that ends a server is not here: who may use it has
/// nothing to do with the server, see `admin/server_terminate.rs`.
///
/// Controls: the 404 of a non-member replaced by `NotOwner` in
/// `server_as_member` or `owned_protected_server`; the owner asked by
/// `user.privileged` in any owner route (staff gets in); `protected_mode`
/// not asked in any of the five that refuse; the caller's seat not asked in
/// `request_seat` (the driver then still refuses with the same error).
#[test]
fn a_protected_servers_own_routes_by_who_asks() {
    rt().block_on(Box::pin(a_protected_servers_own_routes_by_who_asks_case()))
}

async fn a_protected_servers_own_routes_by_who_asks_case() {
    const NOT_OWNER: Option<&str> = Some("NotOwner");
    const REFUSED: Option<&str> = Some("InvalidOperation");

    fixture::switches_on(|_| {}).await;
    let world = fixture::world(fixture::Lists::Second).await;
    let db = world.db();
    let new_id = db
        .reserve_channel(&world.server.id, &world.owner.user.id, Timestamp::now_utc())
        .await
        .expect("a reservation")
        .id;
    let first_list = fixture::first_list(
        world.lists,
        &world.owner_device,
        &new_id,
        &[&world.owner.user],
    );

    let owner_only = [NOT_OWNER, NOT_OWNER, NOT_OWNER, None];
    let route = |method, path, body, answers, ordinary| OwnRoute {
        method,
        path,
        body,
        answers,
        ordinary,
    };
    let routes = [
        route(Method::Get, "protected_state", Value::Null, [None; 4], true),
        route(
            Method::Get,
            "protected_members",
            Value::Null,
            owner_only,
            false,
        ),
        route(
            Method::Post,
            "seat_request",
            Value::Null,
            // Staff can't be given a seat, so they don't ask for one
            [None, REFUSED, REFUSED, REFUSED],
            false,
        ),
        route(
            Method::Put,
            "protected_entitlement",
            json!({ "seats": fixture::SEATS }),
            owner_only,
            false,
        ),
        route(
            Method::Post,
            "protected_channels/reserve",
            Value::Null,
            owner_only,
            false,
        ),
        route(
            Method::Post,
            "protected_channels",
            json!({
                "channel_id": new_id,
                "name": "plans",
                "protect": { "seat_list": first_list },
            }),
            owner_only,
            false,
        ),
    ];

    let (ordinary, _) = world.harness.new_server(&world.owner.user).await;
    world
        .harness
        .join_server(&ordinary, &world.owner.user)
        .await;
    let missing = Ulid::new().to_string();

    for route in &routes {
        let path = |server_id: &str| format!("/servers/{}/{}", server_id, route.path);
        let here = path(&world.server.id);

        for (person, who) in [
            (&world.stranger, "a stranger"),
            (&world.staff_stranger, "staff outside the server"),
        ] {
            let case = format!("{} as {}", route.path, who);
            let answer = world.ask(person, route.method, &here, &route.body).await;
            assert_eq!(answer.0, Status::NotFound, "{}: {:?}", case, answer);
            assert_refused(&answer, "NotFound", &case);
            let none = world
                .ask(person, route.method, &path(&missing), &route.body)
                .await;
            assert_eq!(answer, none, "{}: not as a missing server", case);
        }

        for ((person, who), expected) in [
            (&world.member, "a member"),
            (&world.seated, "a member with a seat"),
            (&world.staff, "a staff member"),
            (&world.owner, "the owner"),
        ]
        .iter()
        .zip(route.answers.iter())
        {
            let case = format!("{} as {}", route.path, who);
            // A list is signed on the device the login belongs to
            let answer = if *who == "the owner" {
                world
                    .ask_as(&person.session, route.method, &here, &route.body)
                    .await
            } else {
                world.ask(person, route.method, &here, &route.body).await
            };
            match expected {
                Some(error) => assert_refused(&answer, error, &case),
                None => assert_accepted(&answer, &case),
            }
        }

        let answer = world
            .ask(&world.owner, route.method, &path(&ordinary.id), &route.body)
            .await;
        let case = format!("{} in an ordinary server", route.path);
        if route.ordinary {
            assert_accepted(&answer, &case);
        } else {
            assert_refused(&answer, "InvalidOperation", &case);
        }
    }
}

/// With every switch on, a staff account makes a Protected server, gives it
/// its seats, adds a voice channel with an old app's request and a protected
/// one, each step through its route and seen in what the next one answers.
/// Once it was ended nothing more is added. Someone who isn't staff makes
/// none.
///
/// Controls: `NotPrivileged` dropped from `Server::refuse_protected_create`;
/// `no_text` not stamped on the voice channel; the new channel left out of
/// the server's list.
#[test]
fn a_protected_server_from_nothing_to_its_end() {
    rt().block_on(Box::pin(a_protected_server_from_nothing_to_its_end_case()))
}

async fn a_protected_server_from_nothing_to_its_end_case() {
    fixture::switches_on(|_| {}).await;
    let world = fixture::world(fixture::Lists::Second).await;
    let (post, get) = (Method::Post, Method::Get);
    let ask = {
        let world = &world;
        // The owner's own login: a list is signed on the device it belongs to
        move |method: Method, path: String, body: Value| async move {
            world
                .ask_as(&world.owner.session, method, &path, &body)
                .await
        }
    };

    let create = json!({ "name": "Server", "protected_mode": true });
    let answer = world
        .ask(&world.member, post, "/servers/create", &create)
        .await;
    assert_refused(&answer, "NotPrivileged", "an ordinary account");

    let (_, made) = ask(post, "/servers/create".to_string(), create).await;
    assert_eq!(made["server"]["protected_mode"], true, "{}", made);
    let id = made["server"]["_id"].as_str().expect("an id").to_string();
    let lounge = made["channels"][0]["_id"].as_str().expect("an id");
    assert_eq!(made["channels"].as_array().map(Vec::len), Some(1));

    let state = format!("/servers/{}/protected_state", id);
    let (_, before) = ask(get, state.clone(), Value::Null).await;
    assert_eq!(
        before,
        json!({
            "server_id": id,
            "mode": "protected",
            "slot_cap": 0,
            "slots_used": 0,
            "self_seated": false,
            "owner_staff": true,
        })
    );
    let answer = ask(
        Method::Put,
        format!("/servers/{}/protected_entitlement", id),
        json!({ "seats": 25 }),
    )
    .await;
    assert_accepted(&answer, "the grant");

    let answer = ask(
        post,
        format!("/servers/{}/channels", id),
        json!({ "type": "Voice", "name": "Games" }),
    )
    .await;
    assert_accepted(&answer, "a voice channel");
    let games = answer.1["_id"].as_str().expect("an id");
    let stored = world.db().fetch_channel(games).await.expect("`Channel`");
    assert!(stored.refuse_no_text().is_err(), "{:?}", stored);

    let (_, held) = ask(
        post,
        format!("/servers/{}/protected_channels/reserve", id),
        Value::Null,
    )
    .await;
    let plans = held["channel_id"].as_str().expect("an id");
    let list = fixture::first_list(
        world.lists,
        &world.owner_device,
        plans,
        &[&world.owner.user],
    );
    let answer = ask(
        post,
        format!("/servers/{}/protected_channels", id),
        json!({ "channel_id": plans, "name": "plans", "protect": { "seat_list": list } }),
    )
    .await;
    assert_accepted(&answer, "a protected channel");

    let server = world.db().fetch_server(&id).await.expect("`Server`");
    assert_eq!(server.channels, [lounge, games, plans]);
    let (_, after) = ask(get, state.clone(), Value::Null).await;
    assert_eq!(after["slot_cap"], 25);
    assert_eq!(after["slots_used"], 1);
    assert_eq!(after["self_seated"], true);
    assert_eq!(after["channels"][0]["channel_id"], plans);
    assert_eq!(after["channels"].as_array().map(Vec::len), Some(1));

    world
        .db()
        .terminate_server_protection(&id, &world.staff.user.id, "abuse", Timestamp::now_utc())
        .await
        .expect("ended");
    let (_, ended) = ask(get, state, Value::Null).await;
    assert_eq!(ended["state"], "terminated");
    let answer = ask(
        post,
        format!("/servers/{}/protected_channels/reserve", id),
        Value::Null,
    )
    .await;
    assert_refused(&answer, "InvalidOperation", "a channel after the end");
}

/// What `person` gets from each route that hands out messages of
/// `world.shown`: the history without and with its authors, the message
/// `message_id`, and the pinned messages
async fn read_messages(
    world: &fixture::World,
    person: &fixture::Person,
    message_id: &str,
) -> [(Status, Value); 4] {
    let path = format!("/channels/{}", world.shown.id());
    let get =
        |path: String| async move { world.ask(person, Method::Get, &path, &Value::Null).await };
    [
        get(format!("{path}/messages")).await,
        get(format!("{path}/messages?include_users=true")).await,
        get(format!("{path}/messages/{message_id}")).await,
        world
            .ask(
                person,
                Method::Post,
                &format!("{path}/search"),
                &json!({ "pinned": true }),
            )
            .await,
    ]
}

/// From the moment staff ends a server nobody is handed what its
/// protected channels hold, seated or not, the owner and staff included,
/// and that stays so while the server is being deleted. The answers are
/// those of an empty channel and of a message that is not there. Nothing
/// is deleted by that. A server that only expired reads as before.
///
/// Control, one each: `closed_by_staff` dropped from `message_query`,
/// `message_search`, `message_fetch` or `history_links`; an expired
/// server counted as well; the state `Ending` not looked behind
#[test]
fn nobody_reads_in_a_server_closed_by_staff() {
    rt().block_on(Box::pin(nobody_reads_in_a_server_closed_by_staff_case()))
}

async fn nobody_reads_in_a_server_closed_by_staff_case() {
    let world = fixture::world(fixture::Lists::First).await;
    let (db, server_id) = (world.db(), &world.server.id);
    let device = &world.owner_device;
    let group = world
        .harness
        .new_text_group(&world.shown, device, 0, None)
        .await;
    let message = world
        .harness
        .new_encrypted_message(&world.shown, device, &group)
        .await;
    // One pinned and one not: a driver may take the filter the other way
    // round, and lists something either way
    let pinned = world
        .harness
        .new_encrypted_message(&world.shown, device, &group)
        .await;
    db.update_message(
        &pinned.id,
        &PartialMessage {
            pinned: Some(true),
            ..Default::default()
        },
        vec![],
    )
    .await
    .expect("pinned");
    db.insert_mls_history_link(&MlsHistoryLink {
        id: MlsHistoryLink::composite_id(&group.id, 0, &device.user_id),
        group_id: group.id.clone(),
        epoch: 0,
        prev_group_id: group.id.clone(),
        prev_epoch: 0,
        // Base64 of zeros: 24, 17 and 64 bytes
        nonce: "A".repeat(32),
        ciphertext: "A".repeat(23),
        writer_user_id: device.user_id.clone(),
        writer_device_id: device.device_id.clone(),
        signature: "A".repeat(86),
        size: 17,
        created_at: Timestamp::now_utc(),
    })
    .await
    .expect("a history link");
    let links = || async {
        let path = format!("/mls/groups/{}/history_links", group.id);
        world
            .ask_as(&world.owner.session, Method::Get, &path, &Value::Null)
            .await
    };
    let people = [&world.owner, &world.seated, &world.member, &world.staff];

    let now = Timestamp::now_utc();
    for expired in [false, true] {
        if expired {
            let (from, to) = (
                ServerProtectionState::Active,
                ServerProtectionState::Expired,
            );
            assert!(db
                .set_server_protection_state(server_id, from, to, now)
                .await
                .expect("expired"));
        }
        for person in people {
            let [history, users, one, pins] = read_messages(&world, person, &message.id).await;
            assert_eq!(history.1.as_array().map(Vec::len), Some(2), "{history:?}");
            let messages = users.1["messages"].as_array().map(Vec::len);
            assert_eq!(messages, Some(2), "{users:?}");
            assert_eq!(one.1["_id"], json!(message.id), "{one:?}");
            assert_eq!(pins.1.as_array().map(Vec::len), Some(1), "{pins:?}");
        }
        let answer = links().await;
        assert_eq!(answer.1["links"].as_array().map(Vec::len), Some(1));
    }

    db.terminate_server_protection(server_id, &world.staff.user.id, "abuse", now)
        .await
        .expect("ended");
    for deleting in [false, true] {
        if deleting {
            db.begin_server_ending(server_id, now)
                .await
                .expect("ending");
        }
        for person in people {
            let [history, users, one, pins] = read_messages(&world, person, &message.id).await;
            assert_eq!(history, (Status::Ok, json!([])));
            assert_eq!(
                users,
                (
                    Status::Ok,
                    json!({ "messages": [], "users": [], "members": [] })
                )
            );
            assert_eq!(one.0, Status::NotFound, "{one:?}");
            assert_eq!(one.1["type"], "NotFound", "{one:?}");
            assert_eq!(pins, (Status::Ok, json!([])));
        }
        assert_eq!(links().await, (Status::Ok, json!({ "links": [] })));
    }
    for id in [&message.id, &pinned.id] {
        db.fetch_message(id).await.expect("still stored");
    }
}

/// An ordinary channel is answered without looking at any server's
/// protection, so it costs nothing there. A protected one is not
/// answered without it: what can't be read is no answer. A thread counts
/// as its parent does.
///
/// Control, one each: the row read before asking whether a channel is
/// protected; a failed read taken for a server that is open; only
/// `channel` asked
#[test]
fn only_a_protected_channel_costs_a_read() {
    rt().block_on(Box::pin(only_a_protected_channel_costs_a_read_case()))
}

async fn only_a_protected_channel_costs_a_read_case() {
    const LONG: Duration = Duration::from_secs(5);

    let world = fixture::world(fixture::Lists::First).await;
    let (db, shown) = (world.db(), &world.shown);
    // In the closed server itself, where a read would say yes
    let ordinary: Channel = serde_json::from_value(json!({
        "channel_type": "TextChannel",
        "_id": Ulid::new().to_string(),
        "server": world.server.id,
        "name": "general",
    }))
    .expect("`Channel`");
    assert!(!closed_by_staff(db, shown, shown).await.expect("open"));

    db.terminate_server_protection(&world.server.id, "staff", "abuse", Timestamp::now_utc())
        .await
        .expect("ended");
    assert!(closed_by_staff(db, shown, shown).await.expect("closed"));
    assert!(closed_by_staff(db, &ordinary, shown).await.expect("closed"));
    assert!(!closed_by_staff(db, &ordinary, &ordinary)
        .await
        .expect("no server asked"));

    match db {
        Database::Reference(reference) => {
            // Nobody reads the rows while they are held here
            let _held = reference.server_protections.lock().await;
            let answer = timeout(LONG, closed_by_staff(db, &ordinary, &ordinary)).await;
            assert!(!answer.expect("without a read").expect("no server asked"));
            let waits = Duration::from_millis(200);
            timeout(waits, closed_by_staff(db, shown, shown))
                .await
                .expect_err("a read");
        }
        Database::MongoDb(mongo) => {
            use revolt_database::mongodb::bson::{doc, Document};

            let broken = mongo
                .col::<Document>("server_protections")
                .update_one(
                    doc! { "_id": &world.server.id },
                    doc! { "$set": { "slot_cap": "many" } },
                )
                .await
                .expect("the raw write");
            assert_eq!(broken.matched_count, 1);
            let answer = closed_by_staff(db, &ordinary, &ordinary).await;
            assert!(!answer.expect("no server asked"));
            closed_by_staff(db, shown, shown)
                .await
                .expect_err("a row that can't be read");
        }
    }
}
