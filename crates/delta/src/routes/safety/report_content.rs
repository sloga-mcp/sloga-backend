use revolt_database::{
    events::client::EventV1,
    util::{email::is_invalid_tld_address, permissions::DatabasePermissionQuery},
    Channel, Database, GuestOrUser, Message, Report, SealedRequester, Snapshot, SnapshotContent,
    TakedownSource, TakedownTarget, UnresolvableKind, User,
};
use revolt_models::v0::{
    ContentReportReason, DataInAppTakedown, ReportStatus, ReportedContent, ReportedMessageSnapshot,
    UserReportReason,
};
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, ErrorType, Result};
use rocket_empty::EmptyResponse;
use serde::Deserialize;
use ulid::Ulid;
use validator::Validate;

use rocket::State;

use crate::routes::takedown::{
    insert_and_notify, invalid_takedown_body, prepare_request, stored_role, takedown_disabled,
    NewTakedown, QuietJson,
};

/// Maximum number of context messages accepted in a reporter snapshot
const MAX_CONTEXT_MESSAGES: usize = 32;

/// Maximum accepted length of a single snapshotted message's content
const MAX_SNAPSHOT_CONTENT: usize = 8192;

/// Description stored on a Take It Down request filed from a report; the
/// reviewer reads the linked report instead
const IN_APP_DESCRIPTION: &str = "In-app report";

/// # Message Snapshot Data
///
/// Copy of the reported message and surrounding context as seen on the
/// reporter's device. This stands alone from server-side data so reports
/// keep working for conversations the server cannot read (E2EE).
#[derive(Deserialize, JsonSchema)]
pub struct DataMessageSnapshot {
    /// The reported message
    message: ReportedMessageSnapshot,
    /// Surrounding messages (before and after), ordered by id
    #[serde(default)]
    context: Vec<ReportedMessageSnapshot>,
}

/// # Report Data
#[derive(Validate, Deserialize, JsonSchema)]
pub struct DataReportContent {
    /// Content being reported
    content: ReportedContent,
    /// Additional report description
    #[validate(length(min = 0, max = 1000))]
    #[serde(default)]
    additional_context: String,
    /// Reporter-supplied snapshot of the reported message and its context.
    ///
    /// Required when reporting a message; optional supporting context when
    /// reporting a user.
    #[serde(default)]
    message_snapshot: Option<DataMessageSnapshot>,
    /// Take It Down fields, only with the "intimate images shared without
    /// consent" reason. They file a linked Take It Down request and never go
    /// into the report or its event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[validate]
    takedown: Option<DataInAppTakedown>,
}

fn validate_snapshot(snapshot: &DataMessageSnapshot) -> Result<()> {
    if snapshot.context.len() > MAX_CONTEXT_MESSAGES {
        return Err(create_error!(FailedValidation {
            error: format!("snapshot context is limited to {MAX_CONTEXT_MESSAGES} messages")
        }));
    }

    if std::iter::once(&snapshot.message)
        .chain(snapshot.context.iter())
        .any(|message| message.content.len() > MAX_SNAPSHOT_CONTENT)
    {
        return Err(create_error!(FailedValidation {
            error: format!("snapshotted message content is limited to {MAX_SNAPSHOT_CONTENT} characters")
        }));
    }

    Ok(())
}

/// Whether the report is for an intimate image shared without consent
fn is_intimate_image_report(content: &ReportedContent) -> bool {
    matches!(
        content,
        ReportedContent::Message {
            report_reason: ContentReportReason::NonConsensualIntimateImage,
            ..
        } | ReportedContent::Server {
            report_reason: ContentReportReason::NonConsensualIntimateImage,
            ..
        } | ReportedContent::User {
            report_reason: UserReportReason::NonConsensualIntimateImage,
            ..
        }
    )
}

/// Check that `user` can see the reported message, and return the channel
/// it was judged by. Every refusal is `NotFound`, so a probe learns nothing
/// about a channel it cannot see.
///
/// A stored message is judged by its own channel, and the snapshot must name
/// that channel. With no stored message (deleted, end-to-end encrypted, or
/// never existed) the snapshot is all there is: in a DM or group both the
/// reporter and the claimed author must be in it now; in a server channel
/// the reporter needs ViewChannel. The snapshot's `encrypted` flag never
/// relaxes either check.
async fn check_message_visibility(
    db: &Database,
    user: &User,
    snapshot: &ReportedMessageSnapshot,
    row: Option<&Message>,
) -> Result<Channel> {
    let channel_id = match row {
        Some(message) if message.channel != snapshot.channel => {
            return Err(create_error!(NotFound))
        }
        Some(message) => message.channel.as_str(),
        None => snapshot.channel.as_str(),
    };

    let channel = db
        .fetch_channel(channel_id)
        .await
        .map_err(|_| create_error!(NotFound))?;

    let visible = match &channel {
        Channel::DirectMessage { .. } | Channel::Group { .. } | Channel::SavedMessages { .. } => {
            channel.contains_user(&user.id)
                && (row.is_some() || channel.contains_user(&snapshot.author))
        }
        _ => {
            // A guest holds nothing in a thread, whatever its parent allows
            channel
                .refuse_guest_in_thread(user)
                .map_err(|_| create_error!(NotFound))?;

            // Threads are judged by their parent channel
            let permission_channel = channel
                .permission_target(db)
                .await
                .map_err(|_| create_error!(NotFound))?
                .into_owned();
            let mut query = DatabasePermissionQuery::new(db, user).channel(&permission_channel);
            calculate_channel_permissions(&mut query)
                .await
                .has_channel_permission(ChannelPermission::ViewChannel)
        }
    };

    if visible {
        Ok(channel)
    } else {
        Err(create_error!(NotFound))
    }
}

/// Check that a guest may report the stored message `message`: it sits in
/// a channel of the guest's own server that the guest can view. Every
/// refusal is `NotFound`, as in `check_message_visibility`.
///
/// Nothing the guest sent about the message is consulted; the stored row
/// names its channel.
async fn check_guest_message_visibility(
    db: &Database,
    user: &User,
    guest_server: &str,
    message: &Message,
) -> Result<()> {
    let channel = db
        .fetch_channel(&message.channel)
        .await
        .map_err(|_| create_error!(NotFound))?;

    if channel.server() != Some(guest_server) {
        return Err(create_error!(NotFound));
    }

    channel
        .refuse_guest_in_thread(user)
        .map_err(|_| create_error!(NotFound))?;

    let mut query = DatabasePermissionQuery::new(db, user).channel(&channel);
    if calculate_channel_permissions(&mut query)
        .await
        .has_channel_permission(ChannelPermission::ViewChannel)
    {
        Ok(())
    } else {
        Err(create_error!(NotFound))
    }
}

/// `content` without the message a user report cites as context
fn without_message_context(content: ReportedContent) -> ReportedContent {
    match content {
        ReportedContent::User {
            id, report_reason, ..
        } => ReportedContent::User {
            id,
            report_reason,
            message_id: None,
        },
        other => other,
    }
}

/// What a linked Take It Down request points at
struct ReportedObject {
    target: TakedownTarget,
    /// An app link to the object, stored as the request's one location
    location: String,
    /// Object ids for the staff audit entry
    target_ids: Vec<String>,
}

/// # Report Content
///
/// Report a piece of content to the moderation team.
///
/// A guest may report content of its own server only, a few times an hour.
/// Its report carries the server's own copy of the content and nothing the
/// guest wrote about it besides the description.
#[openapi(tag = "User Safety")]
#[post("/report", data = "<data>")]
pub async fn report_content(
    db: &State<Database>,
    user: GuestOrUser,
    data: QuietJson<DataReportContent>,
) -> Result<EmptyResponse> {
    let GuestOrUser(user) = user;
    let data = data.into_inner()?;
    if let Err(error) = data.validate() {
        // Validator messages quote the submitted values: with Take It Down
        // fields present they would carry the reporter's statement
        return Err(if data.takedown.is_some() {
            invalid_takedown_body()
        } else {
            create_error!(FailedValidation {
                error: error.to_string()
            })
        });
    }

    let DataReportContent {
        content,
        additional_context,
        message_snapshot,
        takedown,
    } = data;

    if let Some(snapshot) = &message_snapshot {
        validate_snapshot(snapshot)?;
    }

    // Bots cannot create reports
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    // A guest reports for its own server only. Every refusal that says
    // something about what it asked for is `NotFound`.
    let guest_server = user.guest.as_ref().map(|guest| guest.server.clone());
    let (content, message_snapshot) = match &guest_server {
        Some(own_server) => {
            // A guest has no address a Take It Down request could reach
            if takedown.is_some() {
                return Err(create_error!(NotFound));
            }

            // A few reports an hour: the staff queue is the scarce thing
            crate::util::guest_chat::guest_report_rate_check(&user.id).await?;

            // Only while its server still takes guests
            if !db.fetch_server(own_server).await?.allow_guests {
                return Err(create_error!(NotFound));
            }

            // The snapshot and the cited message are the guest's own words
            // about the content: neither is kept, nor looked at
            (without_message_context(content), None)
        }
        None => (content, message_snapshot),
    };

    // Take It Down fields only go with the intimate-image reason, and only
    // while the feature is on; refused before anything is stored
    let config = revolt_config::config().await;
    if let Some(takedown) = &takedown {
        if !is_intimate_image_report(&content) || takedown.signature.trim().is_empty() {
            return Err(invalid_takedown_body());
        }
        if !config.features.takedown.active() {
            return Err(takedown_disabled());
        }
    }
    let app = config.hosts.app.trim_end_matches('/');

    // A reported timed message whose files the expiry task must keep
    let mut timed_message: Option<String> = None;

    // Find the content and create a snapshot of it
    // Also retrieve any references to Files
    let (snapshots, files, object) = match (&content, guest_server.as_deref()) {
        // A guest's report of a message carries the server's copy and
        // nothing else, so the message has to be one the server holds
        (ReportedContent::Message { id, .. }, Some(own_server)) => {
            let message = db.fetch_message(id).await?;

            // Users cannot report themselves
            if message.author == user.id {
                return Err(create_error!(CannotReportYourself));
            }

            check_guest_message_visibility(db, &user, own_server, &message).await?;

            let object = ReportedObject {
                target: TakedownTarget::Message {
                    channel: message.channel.clone(),
                    message: message.id.clone(),
                },
                location: format!("{app}/channel/{}/{}", message.channel, message.id),
                target_ids: vec![message.id.clone()],
            };

            // Only the stored row says whether the message is timed
            if message.ephemeral.is_some() {
                timed_message = Some(message.id.clone());
            }

            // A row the server gives no copy of (a plaintext row in a
            // protected channel) leaves a guest nothing to file
            let (snapshot, files) = SnapshotContent::generate_from_message(db, message)
                .await?
                .ok_or_else(|| create_error!(NotFound))?;

            (vec![snapshot], files, object)
        }
        (ReportedContent::Message { id, .. }, None) => {
            // The reporter-supplied snapshot is the authoritative copy: it
            // must be present and must describe the message being reported.
            let client_snapshot = message_snapshot.as_ref().ok_or_else(|| {
                create_error!(FailedValidation {
                    error: "message_snapshot is required when reporting a message".to_string()
                })
            })?;

            if &client_snapshot.message.id != id {
                return Err(create_error!(FailedValidation {
                    error: "message_snapshot must describe the reported message".to_string()
                }));
            }

            // Users cannot report themselves
            if client_snapshot.message.author == user.id {
                return Err(create_error!(CannotReportYourself));
            }

            // The server's own copy, when it has one. No copy is normal
            // (deleted, or an end-to-end encrypted conversation); any
            // other failure is not.
            let row = match db.fetch_message(id).await {
                Ok(message) => Some(message),
                Err(error) if matches!(error.error_type, ErrorType::NotFound) => None,
                Err(error) => return Err(error),
            };

            if let Some(message) = &row {
                if message.author == user.id {
                    return Err(create_error!(CannotReportYourself));
                }
            }

            let channel =
                check_message_visibility(db, &user, &client_snapshot.message, row.as_ref()).await?;

            let object = match &row {
                Some(message) => ReportedObject {
                    target: TakedownTarget::Message {
                        channel: message.channel.clone(),
                        message: message.id.clone(),
                    },
                    location: format!("{app}/channel/{}/{}", message.channel, message.id),
                    target_ids: vec![message.id.clone()],
                },
                // Nothing stored to act on. The id is the reporter's own
                // copy, so it is not recorded as a target.
                None => ReportedObject {
                    target: TakedownTarget::Unresolvable {
                        location_index: 0,
                        kind: if matches!(
                            channel,
                            Channel::DirectMessage { .. } | Channel::Group { .. }
                        ) {
                            UnresolvableKind::PrivateConversation
                        } else {
                            UnresolvableKind::NotFound
                        },
                    },
                    location: format!("{app}/channel/{}/{}", channel.id(), id),
                    target_ids: vec![],
                },
            };

            let mut snapshots = vec![SnapshotContent::ReporterMessage {
                message: client_snapshot.message.clone(),
                context: client_snapshot.context.clone(),
            }];

            // Additionally snapshot server-readable content when available.
            // Best-effort: the report must go through even if the server
            // cannot read the message (E2EE) or it was already deleted. A
            // plaintext row stored in a protected channel (R15) gives no
            // server copy, so the report is filed on the reporter's snapshot
            // alone, as for a deleted message.
            let mut files = vec![];
            if let Some(message) = row {
                // Only the stored row says whether the message is timed; a
                // snapshot alone never places a hold
                if message.ephemeral.is_some() {
                    timed_message = Some(message.id.clone());
                }

                if let Some((snapshot, message_files)) =
                    SnapshotContent::generate_from_message(db, message).await?
                {
                    snapshots.push(snapshot);
                    files = message_files;
                }
            }

            (snapshots, files, object)
        }
        (ReportedContent::Server { id, .. }, own_server) => {
            // A guest reports its own server only
            if own_server.is_some_and(|own_server| own_server != id.as_str()) {
                return Err(create_error!(NotFound));
            }

            let server = db.fetch_server(id).await?;

            // Users cannot report their own server
            if server.owner == user.id {
                return Err(create_error!(CannotReportYourself));
            }

            let object = ReportedObject {
                target: TakedownTarget::Server {
                    server: server.id.clone(),
                },
                location: format!("{app}/server/{}", server.id),
                target_ids: vec![server.id.clone()],
            };

            let (snapshot, files) = SnapshotContent::generate_from_server(server)?;
            (vec![snapshot], files, object)
        }
        (ReportedContent::User { id, message_id, .. }, own_server) => {
            // A guest reports a member of its own server only
            if let Some(own_server) = own_server {
                db.fetch_member(own_server, id).await?;
            }

            let reported_user = db.fetch_user(id).await?;

            // Users cannot report themselves
            if reported_user.id == user.id {
                return Err(create_error!(CannotReportYourself));
            }

            let object = ReportedObject {
                target: TakedownTarget::User {
                    user: reported_user.id.clone(),
                },
                location: format!("{app}/user/{}", reported_user.id),
                target_ids: vec![reported_user.id.clone()],
            };

            // Determine if there is a message provided as context
            let message = if let Some(id) = message_id {
                db.fetch_message(id).await.ok()
            } else {
                None
            };

            let (snapshot, files) = SnapshotContent::generate_from_user(reported_user)?;

            let mut snapshots = vec![snapshot];
            let mut files = files;

            // Attach any reporter-supplied message context
            if let Some(client_snapshot) = &message_snapshot {
                snapshots.push(SnapshotContent::ReporterMessage {
                    message: client_snapshot.message.clone(),
                    context: client_snapshot.context.clone(),
                });
            }

            // A context message stored as plaintext in a protected channel
            // (R15) gives no server copy; the user report is still filed
            if let Some(message) = message {
                if let Some((message_snapshot, message_files)) =
                    SnapshotContent::generate_from_message(db, message).await?
                {
                    snapshots.push(message_snapshot);
                    files = [files, message_files].concat();
                }
            }

            (snapshots, files, object)
        }
    };

    // Generate an id for the report
    let id = Ulid::new().to_string();

    // Seal the linked Take It Down request before anything is stored, so a
    // failure here leaves no half-filed report
    let takedown = match takedown {
        Some(takedown) => Some(
            prepare_in_app_request(db, &user, &config.features.takedown, takedown, &id, object)
                .await?,
        ),
        None => None,
    };

    // Mark all the attachments as reported. The list is kept to mark them
    // again once the report is stored (below).
    let reported_files = files.clone();
    for file in files {
        db.mark_attachment_as_reported(&file).await?;
    }

    // Insert all new generated snapshots
    for content in snapshots {
        // Save a snapshot of the content
        let snapshot = Snapshot {
            id: Ulid::new().to_string(),
            report_id: id.to_string(),
            content,
        };

        db.insert_snapshot(&snapshot).await?;
    }

    // Save the report
    let report = Report {
        id,
        author_id: user.id,
        content,
        additional_context,
        status: ReportStatus::Created {},
        notes: String::new(),
    };

    db.insert_report(&report).await?;

    // Mark the files again now the report is stored. Until the insert no
    // holder read sees this report, so a report closing (or a timed message
    // expiring) in that gap can clear the first mark; from here on they see
    // this report as a holder. A failure is logged and does not fail the
    // filing: the report is stored, the first mark stands unless that race
    // happened, and returning an error here would skip the timed-message
    // hold and the linked Take It Down request below.
    for file in &reported_files {
        if let Err(error) = db.mark_attachment_as_reported(file).await {
            log::warn!(
                "Report {}: marking file {file} reported again failed: {:?} at {}",
                report.id,
                error.error_type,
                error.location
            );
        }
    }

    // A reported timed message is still deleted on schedule, so its sender
    // does not learn of the report; the report keeps its copy above, and the
    // hold keeps its files. The hold touches only the expiry row, which no
    // client reads. Its outcome never changes the response: no row, a row
    // already held, or a file release already under way answers false.
    if let Some(message_id) = &timed_message {
        match db.hold_message_expiry(message_id).await {
            Ok(true) => {}
            Ok(false) => log::debug!(
                "Report {} of timed message {message_id}: expiry row not held (none, already held or releasing)",
                report.id
            ),
            Err(error) => log::warn!(
                "Report {} of timed message {message_id}: hold failed: {error:?}",
                report.id
            ),
        }
    }

    // The linked request, its audit entry and its received email. The
    // statement fields live only in its sealed blob.
    if let Some((prepared, target_ids)) = takedown {
        insert_and_notify(db, prepared, "in_app", target_ids).await?;
    }

    // Broadcast on the "global" topic. Privileged (moderator) sessions
    // subscribe to this topic in bonfire, so their connected clients receive
    // the report live and can raise a notification + queue badge. The event
    // is content-free beyond the report metadata, safe for E2EE reports.
    EventV1::ReportCreate(report.into()).global().await;

    Ok(EmptyResponse)
}

/// The answer to a Take It Down report with no usable contact address: the
/// reporter's account has no email and none was typed. Fixed text, nothing
/// from the request.
fn takedown_contact_required() -> revolt_result::Error {
    create_error!(FailedValidation {
        error: "takedown.email is required".to_string()
    })
}

/// Seal the Take It Down request an in-app report files. Contact is the
/// given address or the account's; the signature doubles as the name.
///
/// An account with no email has no address to fall back on, so its report
/// must carry one (`takedown_contact_required` otherwise). The stand-in such
/// an account stores is never used, and a typed `.invalid` address is
/// refused like any other bad address.
async fn prepare_in_app_request(
    db: &Database,
    user: &User,
    settings: &revolt_config::FeaturesTakedown,
    takedown: DataInAppTakedown,
    report_id: &str,
    object: ReportedObject,
) -> Result<(crate::routes::takedown::PreparedTakedown, Vec<String>)> {
    let DataInAppTakedown {
        role,
        authority_note,
        signature,
        signature_ack: _,
        statement_ack: _,
        email,
        extra,
    } = takedown;

    let email = match email.filter(|email| !email.trim().is_empty()) {
        Some(email) if is_invalid_tld_address(&email) => return Err(invalid_takedown_body()),
        Some(email) => email,
        None => match db.fetch_account(&user.id).await?.real_email() {
            Some(email) => email.to_string(),
            None => return Err(takedown_contact_required()),
        },
    };

    let ReportedObject {
        target,
        location,
        target_ids,
    } = object;

    let prepared = prepare_request(
        db,
        settings,
        NewTakedown {
            source: TakedownSource::InApp {
                report_id: report_id.to_string(),
            },
            requester: SealedRequester {
                role: stored_role(role),
                authority_note: authority_note.filter(|note| !note.trim().is_empty()),
                name: signature.clone(),
                signature,
                email,
                description: IN_APP_DESCRIPTION.to_string(),
                extra: extra.filter(|extra| !extra.trim().is_empty()),
                added_info: vec![],
            },
            locations: vec![location],
            targets: vec![target],
            resolved: true,
            minor_claimed: false,
        },
    )
    .await?;

    Ok((prepared, target_ids))
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{Channel, Database, PartialUser, SnapshotContent};
    use rocket::http::{ContentType, Header, Status};
    use serde_json::json;

    #[test]
    fn report_message_with_reporter_snapshot() {
        crate::util::test::rt().block_on(report_message_with_reporter_snapshot_case())
    }

    async fn report_message_with_reporter_snapshot_case() {
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;

        let (server, channels) = harness.new_server(&author).await;
        let (channel, _, message) = harness.new_message(&author, &server, channels).await;
        // Message reports need a reporter who can see the message
        harness.join_server(&server, &reporter).await;

        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.to_string()))
            .body(
                json!({
                    "content": {
                        "type": "Message",
                        "id": message.id,
                        "report_reason": "SpamAbuse"
                    },
                    "additional_context": "spamming the channel",
                    "message_snapshot": {
                        "message": {
                            "id": message.id,
                            "channel": channel.id(),
                            "author": author.id,
                            "content": "Test message",
                            "encrypted": true
                        },
                        "context": [
                            {
                                "id": "01AAAAAAAAAAAAAAAAAAAAAAAA",
                                "channel": channel.id(),
                                "author": author.id,
                                "content": "earlier message"
                            }
                        ]
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::NoContent);

        let reports = harness.db.fetch_reports(None).await.expect("reports");
        let report = reports
            .iter()
            .find(|report| report.author_id == reporter.id)
            .expect("report to be persisted");

        let snapshots = harness
            .db
            .fetch_snapshots_by_report(&report.id)
            .await
            .expect("snapshots");

        // Reporter-supplied snapshot plus the server-side one
        assert_eq!(snapshots.len(), 2);

        let (reported_message, context) = snapshots
            .iter()
            .find_map(|snapshot| match &snapshot.content {
                SnapshotContent::ReporterMessage { message, context } => {
                    Some((message, context))
                }
                _ => None,
            })
            .expect("reporter-supplied snapshot");

        assert_eq!(reported_message.id, message.id);
        assert_eq!(reported_message.content, "Test message");
        // Reporter-attached plaintext of an E2EE message is flagged as such
        // so moderators know it was never server-visible
        assert!(reported_message.encrypted);
        assert_eq!(context.len(), 1);
        assert!(!context[0].encrypted);

        assert!(snapshots.iter().any(|snapshot| matches!(
            &snapshot.content,
            SnapshotContent::Message { message: server_copy, .. }
                if server_copy.id == message.id
        )));
    }

    #[test]
    fn report_message_requires_snapshot() {
        crate::util::test::rt().block_on(report_message_requires_snapshot_case())
    }

    async fn report_message_requires_snapshot_case() {
        let harness = TestHarness::new().await;
        let (_, session, _) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;

        let (server, channels) = harness.new_server(&author).await;
        let (_, _, message) = harness.new_message(&author, &server, channels).await;

        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.to_string()))
            .body(
                json!({
                    "content": {
                        "type": "Message",
                        "id": message.id,
                        "report_reason": "SpamAbuse"
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::BadRequest);
    }

    #[test]
    fn cannot_report_own_message() {
        crate::util::test::rt().block_on(cannot_report_own_message_case())
    }

    async fn cannot_report_own_message_case() {
        let harness = TestHarness::new().await;
        let (_, session, author) = harness.new_user().await;

        let (server, channels) = harness.new_server(&author).await;
        let (channel, _, message) = harness.new_message(&author, &server, channels).await;

        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.to_string()))
            .body(
                json!({
                    "content": {
                        "type": "Message",
                        "id": message.id,
                        "report_reason": "SpamAbuse"
                    },
                    "message_snapshot": {
                        "message": {
                            "id": message.id,
                            "channel": channel.id(),
                            "author": author.id,
                            "content": "Test message"
                        }
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::BadRequest);
    }

    #[test]
    fn report_succeeds_with_moderator_present() {
        crate::util::test::rt().block_on(report_succeeds_with_moderator_present_case())
    }

    async fn report_succeeds_with_moderator_present_case() {
        // Filing a report while a privileged moderator exists must still
        // return NoContent: report notification delivery (the global-topic
        // broadcast consumed by moderator sessions) must never block or fail
        // the report submission itself.
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;
        let (_, _, moderator) = harness.new_user().await;

        moderator
            .clone()
            .update(
                &harness.db,
                PartialUser {
                    privileged: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("promote moderator");

        let (server, channels) = harness.new_server(&author).await;
        let (channel, _, message) = harness.new_message(&author, &server, channels).await;
        harness.join_server(&server, &reporter).await;

        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.to_string()))
            .body(
                json!({
                    "content": {
                        "type": "Message",
                        "id": message.id,
                        "report_reason": "Harassment"
                    },
                    "message_snapshot": {
                        "message": {
                            "id": message.id,
                            "channel": channel.id(),
                            "author": author.id,
                            "content": "Test message"
                        }
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::NoContent);
    }

    #[test]
    fn report_deleted_message_still_accepted() {
        crate::util::test::rt().block_on(report_deleted_message_still_accepted_case())
    }

    async fn report_deleted_message_still_accepted_case() {
        // The reporter-supplied snapshot must stand alone: reporting must
        // work even when the server cannot produce its own copy (deleted
        // message now, E2EE conversations later).
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;

        let (server, channels) = harness.new_server(&author).await;
        let (channel, _, message) = harness.new_message(&author, &server, channels).await;
        // No stored copy: the reporter still needs ViewChannel on the
        // channel the snapshot names
        harness.join_server(&server, &reporter).await;

        message
            .clone()
            .delete(&harness.db)
            .await
            .expect("message deleted");

        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.to_string()))
            .body(
                json!({
                    "content": {
                        "type": "Message",
                        "id": message.id,
                        "report_reason": "Harassment"
                    },
                    "message_snapshot": {
                        "message": {
                            "id": message.id,
                            "channel": channel.id(),
                            "author": author.id,
                            "content": "Test message"
                        }
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::NoContent);

        let reports = harness.db.fetch_reports(None).await.expect("reports");
        let report = reports
            .iter()
            .find(|report| report.author_id == reporter.id)
            .expect("report to be persisted");

        let snapshots = harness
            .db
            .fetch_snapshots_by_report(&report.id)
            .await
            .expect("snapshots");

        // Only the reporter-supplied snapshot; no server-side copy exists
        assert_eq!(snapshots.len(), 1);
        assert!(matches!(
            &snapshots[0].content,
            SnapshotContent::ReporterMessage { .. }
        ));
    }

    /// Mark `channel_id` protected under its stored plaintext rows, raw, as
    /// the R15 compensation window can leave a stray behind
    async fn protect_under_stored_rows(db: &Database, channel_id: &str) {
        match db {
            Database::Reference(reference) => {
                match reference.channels.lock().await.get_mut(channel_id) {
                    Some(Channel::TextChannel { protected, .. }) => *protected = true,
                    other => panic!("expected a text channel, got {:?}", other),
                }
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let result = mongo
                    .col::<Document>("channels")
                    .update_one(
                        doc! { "_id": channel_id },
                        doc! { "$set": { "protected": true } },
                    )
                    .await
                    .expect("raw protect");
                assert_eq!(result.matched_count, 1);
            }
        }

        assert!(db
            .fetch_channel(channel_id)
            .await
            .expect("channel")
            .is_protected());
    }

    #[test]
    fn report_of_a_stray_plaintext_row_is_filed_without_a_server_copy() {
        crate::util::test::rt()
            .block_on(report_of_a_stray_plaintext_row_is_filed_without_a_server_copy_case())
    }

    async fn report_of_a_stray_plaintext_row_is_filed_without_a_server_copy_case() {
        // R15 backstop, decision 9 (W2) [R#4]: the server never snapshots a
        // plaintext row stored in a protected channel, but the report itself
        // is still filed on the reporter-supplied snapshot.
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;

        let (server, channels) = harness.new_server(&author).await;
        let (channel, _, message) = harness.new_message(&author, &server, channels).await;
        harness.join_server(&server, &reporter).await;
        protect_under_stored_rows(&harness.db, channel.id()).await;

        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.to_string()))
            .body(
                json!({
                    "content": {
                        "type": "Message",
                        "id": message.id,
                        "report_reason": "SpamAbuse"
                    },
                    "message_snapshot": {
                        "message": {
                            "id": message.id,
                            "channel": channel.id(),
                            "author": author.id,
                            "content": "Test message"
                        }
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::NoContent);

        let reports = harness.db.fetch_reports(None).await.expect("reports");
        let report = reports
            .iter()
            .find(|report| report.author_id == reporter.id)
            .expect("report to be persisted");

        let snapshots = harness
            .db
            .fetch_snapshots_by_report(&report.id)
            .await
            .expect("snapshots");

        // Only the reporter-supplied snapshot; the stray is never embedded
        assert_eq!(snapshots.len(), 1);
        assert!(matches!(
            &snapshots[0].content,
            SnapshotContent::ReporterMessage { .. }
        ));
    }

    #[test]
    fn user_report_citing_a_stray_plaintext_row_is_filed_without_it() {
        crate::util::test::rt()
            .block_on(user_report_citing_a_stray_plaintext_row_is_filed_without_it_case())
    }

    async fn user_report_citing_a_stray_plaintext_row_is_filed_without_it_case() {
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;

        let (server, channels) = harness.new_server(&author).await;
        let (channel, _, message) = harness.new_message(&author, &server, channels).await;
        protect_under_stored_rows(&harness.db, channel.id()).await;

        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.to_string()))
            .body(
                json!({
                    "content": {
                        "type": "User",
                        "id": author.id,
                        "report_reason": "SpamAbuse",
                        "message_id": message.id
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::NoContent);

        let reports = harness.db.fetch_reports(None).await.expect("reports");
        let report = reports
            .iter()
            .find(|report| report.author_id == reporter.id)
            .expect("report to be persisted");

        let snapshots = harness
            .db
            .fetch_snapshots_by_report(&report.id)
            .await
            .expect("snapshots");

        // The reported user only; the cited stray is never embedded
        assert_eq!(snapshots.len(), 1);
        assert!(matches!(
            &snapshots[0].content,
            SnapshotContent::User(reported) if reported.id == author.id
        ));
    }

    /// Design 7.5 "S4": a plaintext row at or below the boundary of a
    /// channel protected with its history is truthful pre-protect history,
    /// so its report carries the server copy; once the wipe is `Requested`
    /// a report of the same row is filed on the reporter's snapshot alone
    ///
    /// Control: the wipe arm dropped from `is_servable` -> the second report
    /// carries a server copy.
    #[test]
    fn report_of_a_pre_boundary_row_carries_a_server_copy_until_the_wipe() {
        crate::util::test::rt()
            .block_on(report_of_a_pre_boundary_row_carries_a_server_copy_until_the_wipe_case())
    }

    async fn report_of_a_pre_boundary_row_carries_a_server_copy_until_the_wipe_case() {
        use revolt_database::HistoryWipe;

        let harness = TestHarness::new().await;
        let (_, _, author) = harness.new_user().await;
        let (server, channels) = harness.new_server(&author).await;
        let (channel, _, message) = harness.new_message(&author, &server, channels).await;
        protect_under_stored_rows(&harness.db, channel.id()).await;
        harness
            .protect_with_history_raw(channel.id(), &message.id, HistoryWipe::None)
            .await;

        // The snapshots of one message report by a fresh reporter, who joins
        // the server first: a reporter must be able to see the message
        async fn report(
            harness: &TestHarness,
            server: &revolt_database::Server,
            channel: &Channel,
            author_id: &str,
            message_id: &str,
        ) -> Vec<revolt_database::Snapshot> {
            let (_, session, reporter) = harness.new_user().await;
            harness.join_server(server, &reporter).await;
            let response = harness
                .client
                .post("/safety/report")
                .header(ContentType::JSON)
                .header(Header::new("x-session-token", session.token.to_string()))
                .body(
                    json!({
                        "content": {
                            "type": "Message",
                            "id": message_id,
                            "report_reason": "SpamAbuse"
                        },
                        "message_snapshot": {
                            "message": {
                                "id": message_id,
                                "channel": channel.id(),
                                "author": author_id,
                                "content": "Test message"
                            }
                        }
                    })
                    .to_string(),
                )
                .dispatch()
                .await;
            assert_eq!(response.status(), Status::NoContent);

            let reports = harness.db.fetch_reports(None).await.expect("reports");
            let report = reports
                .iter()
                .find(|report| report.author_id == reporter.id)
                .expect("report to be persisted");
            harness
                .db
                .fetch_snapshots_by_report(&report.id)
                .await
                .expect("snapshots")
        }

        let snapshots = report(&harness, &server, &channel, &author.id, &message.id).await;
        assert_eq!(
            snapshots.len(),
            2,
            "the reporter's snapshot and the server copy"
        );
        assert!(snapshots.iter().any(|snapshot| matches!(
            &snapshot.content,
            SnapshotContent::Message { message: server_copy, .. }
                if server_copy.id == message.id
                    && server_copy.content.as_deref() == Some("Test message")
        )));

        harness
            .protect_with_history_raw(
                channel.id(),
                &message.id,
                HistoryWipe::Requested {
                    at: iso8601_timestamp::Timestamp::now_utc(),
                    by: author.id.clone(),
                },
            )
            .await;
        let snapshots = report(&harness, &server, &channel, &author.id, &message.id).await;
        assert_eq!(snapshots.len(), 1, "wipe pending: no server copy");
        assert!(matches!(
            &snapshots[0].content,
            SnapshotContent::ReporterMessage { .. }
        ));
    }
}

#[cfg(test)]
mod takedown_test {
    //! Take It Down fields on reports, and who may report a message

    use crate::routes::takedown::test_support::{
        enable_takedown, open, recent, wait_for_received_marker,
    };
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{
        events::client::EventV1, Channel, Message, Report, Session, TakedownRequest,
        TakedownSource, TakedownTarget, UnresolvableKind, User,
    };
    use rocket::http::{ContentType, Header, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    async fn report(harness: &TestHarness, session: &Session, body: Value) -> (Status, String) {
        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.to_string()))
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    fn message_report(reason: &str, message: &str, channel: &str, author: &str) -> Value {
        json!({
            "content": {
                "type": "Message",
                "id": message,
                "report_reason": reason
            },
            "message_snapshot": {
                "message": {
                    "id": message,
                    "channel": channel,
                    "author": author,
                    "content": "reported message"
                }
            }
        })
    }

    /// A snapshot that claims end-to-end encryption; the flag must not
    /// relax any check
    fn encrypted_message_report(message: &str, channel: &str, author: &str) -> Value {
        let mut body = message_report("Harassment", message, channel, author);
        body["message_snapshot"]["message"]["encrypted"] = json!(true);
        body
    }

    fn takedown_fields() -> Value {
        json!({
            "role": "Depicted",
            "signature": "SIGNATURE-SECRET",
            "signature_ack": true,
            "statement_ack": true,
            "extra": "EXTRA-SECRET"
        })
    }

    async fn reports_by(harness: &TestHarness, user: &User) -> Vec<Report> {
        harness
            .db
            .fetch_reports(None)
            .await
            .expect("reports")
            .into_iter()
            .filter(|report| report.author_id == user.id)
            .collect()
    }

    async fn linked_request(harness: &TestHarness, report: &Report) -> Option<TakedownRequest> {
        recent(&harness.db).await.into_iter().find(|request| {
            matches!(
                &request.source,
                TakedownSource::InApp { report_id } if report_id == &report.id
            )
        })
    }

    /// A DM between `a` and `b`
    async fn dm(harness: &TestHarness, a: &User, b: &User) -> String {
        let id = Ulid::new().to_string();
        harness
            .db
            .insert_channel(&Channel::DirectMessage {
                id: id.clone(),
                active: true,
                recipients: vec![a.id.clone(), b.id.clone()],
                last_message_id: None,
            })
            .await
            .expect("dm");
        id
    }

    /// A plain message row from `author` in `channel`
    async fn stored_message(harness: &TestHarness, channel: &str, author: &User) -> Message {
        let message = Message {
            id: Ulid::new().to_string(),
            channel: channel.to_string(),
            author: author.id.clone(),
            content: Some("stored message".to_string()),
            ..Default::default()
        };
        harness.db.insert_message(&message).await.expect("message");
        message
    }

    #[test]
    fn intimate_image_report_with_takedown_files_a_linked_request() {
        crate::util::test::rt().block_on(async {
            enable_takedown().await;
            let mut harness = TestHarness::new().await;
            let (account, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let (server, channels) = harness.new_server(&author).await;
            let (channel, _, message) = harness.new_message(&author, &server, channels).await;
            harness.join_server(&server, &reporter).await;

            let mut body = message_report(
                "NonConsensualIntimateImage",
                &message.id,
                channel.id(),
                &author.id,
            );
            body["additional_context"] = json!("plain context");
            body["takedown"] = takedown_fields();

            let (status, text) = report(&harness, &session, body).await;
            assert_eq!(status, Status::NoContent, "{text}");

            // The report carries nothing from the statement
            let reports = reports_by(&harness, &reporter).await;
            assert_eq!(reports.len(), 1);
            let filed = reports[0].clone();
            assert_eq!(filed.additional_context, "plain context");
            let stored = serde_json::to_string(&filed).expect("json");
            assert!(!stored.contains("SECRET"), "{stored}");
            let snapshots = harness
                .db
                .fetch_snapshots_by_report(&filed.id)
                .await
                .expect("snapshots");
            assert!(!format!("{snapshots:?}").contains("SECRET"));

            // Nor does the event every moderator session receives
            let report_id = filed.id.clone();
            let event = harness
                .wait_for_event("global", |event| {
                    matches!(event, EventV1::ReportCreate(created) if created.id == report_id)
                })
                .await;
            let event = serde_json::to_string(&event).expect("json");
            assert!(!event.contains("SECRET"), "{event}");

            // The linked request, already resolved to the reported message
            let request = linked_request(&harness, &filed)
                .await
                .expect("a linked request");
            assert!(request.resolved);
            assert!(!request.minor_claimed);
            assert_eq!(
                request.targets,
                vec![TakedownTarget::Message {
                    channel: channel.id().to_string(),
                    message: message.id.clone(),
                }]
            );
            assert_eq!(request.locations.len(), 1);
            assert!(request.locations[0].ends_with(&format!(
                "/channel/{}/{}",
                channel.id(),
                message.id
            )));
            assert!(!request.sealed.contains("SECRET"));

            let requester = open(&request);
            assert_eq!(requester.signature, "SIGNATURE-SECRET");
            assert_eq!(requester.name, "SIGNATURE-SECRET");
            assert_eq!(requester.email, account.email);
            assert_eq!(requester.description, "In-app report");
            assert_eq!(requester.extra.as_deref(), Some("EXTRA-SECRET"));

            wait_for_received_marker(&harness.db, &request.id).await;
        })
    }

    #[test]
    fn a_user_report_files_against_the_user_with_the_given_address() {
        crate::util::test::rt().block_on(async {
            enable_takedown().await;
            let harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, reported) = harness.new_user().await;

            let mut takedown = takedown_fields();
            takedown["email"] = json!("given-contact@example.com");
            takedown["role"] = json!("Authorized");
            takedown["authority_note"] = json!("NOTE-SECRET");

            let (status, text) = report(
                &harness,
                &session,
                json!({
                    "content": {
                        "type": "User",
                        "id": reported.id,
                        "report_reason": "NonConsensualIntimateImage"
                    },
                    "takedown": takedown
                }),
            )
            .await;
            assert_eq!(status, Status::NoContent, "{text}");

            let reports = reports_by(&harness, &reporter).await;
            let request = linked_request(&harness, &reports[0])
                .await
                .expect("a linked request");
            assert_eq!(
                request.targets,
                vec![TakedownTarget::User {
                    user: reported.id.clone()
                }]
            );

            let requester = open(&request);
            assert_eq!(requester.email, "given-contact@example.com");
            assert_eq!(requester.authority_note.as_deref(), Some("NOTE-SECRET"));
            assert!(matches!(
                requester.role,
                revolt_database::TakedownRole::Authorized
            ));
        })
    }

    /// Fails if: a Take It Down report from an account with no email is
    /// filed without a typed contact (the account's stand-in address would
    /// be sealed as the contact, mailed and shown to staff), a typed
    /// `.invalid` address is accepted, a refusal leaves a report or request
    /// behind or echoes an address, or a typed real address stops working
    /// for such an account.
    #[test]
    fn a_no_email_account_must_type_its_takedown_contact() {
        crate::util::test::rt().block_on(async {
            enable_takedown().await;
            let harness = TestHarness::new().await;
            let (account, session, reporter) = harness.new_no_email_user().await;
            let (_, _, reported) = harness.new_user().await;
            assert!(account.email_absent);
            assert!(account.real_email().is_none());

            let body = |takedown: Value| {
                json!({
                    "content": {
                        "type": "User",
                        "id": reported.id,
                        "report_reason": "NonConsensualIntimateImage"
                    },
                    "takedown": takedown
                })
            };

            // Three reports: exactly the per-window report budget

            // No typed contact: nothing to fall back on
            let (status, text) = report(&harness, &session, body(takedown_fields())).await;
            assert_eq!(status, Status::BadRequest, "{text}");
            assert!(text.contains("FailedValidation"), "{text}");
            assert!(!text.contains(".invalid"), "{text}");
            assert!(!text.contains("SECRET"), "{text}");

            // The stand-in itself, typed in
            let mut stand_in = takedown_fields();
            stand_in["email"] = json!(account.email);
            let (status, text) = report(&harness, &session, body(stand_in)).await;
            assert_eq!(status, Status::BadRequest, "{text}");
            assert!(text.contains("FailedValidation"), "{text}");
            assert!(!text.contains(".invalid"), "{text}");

            assert!(reports_by(&harness, &reporter).await.is_empty());
            assert!(recent(&harness.db).await.is_empty());

            // A typed address files the report and its request
            let mut typed = takedown_fields();
            typed["email"] = json!("typed-contact@example.com");
            let (status, text) = report(&harness, &session, body(typed)).await;
            assert_eq!(status, Status::NoContent, "{text}");

            let reports = reports_by(&harness, &reporter).await;
            assert_eq!(reports.len(), 1);
            let request = linked_request(&harness, &reports[0])
                .await
                .expect("a linked request");
            assert_eq!(recent(&harness.db).await.len(), 1);
            assert_eq!(open(&request).email, "typed-contact@example.com");
        })
    }

    #[test]
    fn intimate_image_report_without_takedown_stays_a_plain_report() {
        crate::util::test::rt().block_on(async {
            enable_takedown().await;
            let harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let (server, channels) = harness.new_server(&author).await;
            let (channel, _, message) = harness.new_message(&author, &server, channels).await;
            harness.join_server(&server, &reporter).await;

            let (status, text) = report(
                &harness,
                &session,
                message_report(
                    "NonConsensualIntimateImage",
                    &message.id,
                    channel.id(),
                    &author.id,
                ),
            )
            .await;
            assert_eq!(status, Status::NoContent, "{text}");

            // The legacy combined reason still files a report too
            let (_, _, other) = harness.new_user().await;
            let (other_server, other_channels) = harness.new_server(&other).await;
            let (other_channel, _, other_message) = harness
                .new_message(&other, &other_server, other_channels)
                .await;
            harness.join_server(&other_server, &reporter).await;
            let (status, text) = report(
                &harness,
                &session,
                message_report(
                    "IllegalPornography",
                    &other_message.id,
                    other_channel.id(),
                    &other.id,
                ),
            )
            .await;
            assert_eq!(status, Status::NoContent, "{text}");

            assert_eq!(reports_by(&harness, &reporter).await.len(), 2);
            assert!(recent(&harness.db).await.is_empty());
        })
    }

    #[test]
    fn takedown_fields_need_the_intimate_image_reason_and_both_ticks() {
        crate::util::test::rt().block_on(async {
            enable_takedown().await;
            let harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let (server, channels) = harness.new_server(&author).await;
            let (channel, _, message) = harness.new_message(&author, &server, channels).await;
            harness.join_server(&server, &reporter).await;

            let mut other_reason =
                message_report("SpamAbuse", &message.id, channel.id(), &author.id);
            other_reason["takedown"] = takedown_fields();

            let mut unticked = message_report(
                "NonConsensualIntimateImage",
                &message.id,
                channel.id(),
                &author.id,
            );
            unticked["takedown"] = takedown_fields();
            unticked["takedown"]["statement_ack"] = json!(false);

            let mut bad_address = message_report(
                "NonConsensualIntimateImage",
                &message.id,
                channel.id(),
                &author.id,
            );
            bad_address["takedown"] = takedown_fields();
            bad_address["takedown"]["email"] = json!("SECRET-not-an-address");

            // Three reports: exactly the per-window report budget
            for body in [other_reason, unticked, bad_address] {
                let (status, text) = report(&harness, &session, body).await;
                assert_eq!(status, Status::BadRequest, "{text}");
                assert!(text.contains("FailedValidation"), "{text}");
                assert!(!text.contains("SECRET"), "{text}");
            }

            assert!(reports_by(&harness, &reporter).await.is_empty());
            assert!(recent(&harness.db).await.is_empty());
        })
    }

    #[test]
    fn takedown_fields_with_the_feature_off_file_nothing() {
        crate::util::test::rt().block_on(async {
            // No `enable_takedown`: the shipped config has the feature off
            let harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let (server, channels) = harness.new_server(&author).await;
            let (channel, _, message) = harness.new_message(&author, &server, channels).await;
            harness.join_server(&server, &reporter).await;

            let mut body = message_report(
                "NonConsensualIntimateImage",
                &message.id,
                channel.id(),
                &author.id,
            );
            body["takedown"] = takedown_fields();

            let (status, text) = report(&harness, &session, body).await;
            assert_eq!(status, Status::BadRequest, "{text}");
            assert!(text.contains("FeatureDisabled"), "{text}");
            assert!(reports_by(&harness, &reporter).await.is_empty());
        })
    }

    #[test]
    fn a_dm_outsider_cannot_report_a_stored_dm_message() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, outsider_session, outsider) = harness.new_user().await;
            let (_, recipient_session, recipient) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let channel = dm(&harness, &author, &recipient).await;
            let message = stored_message(&harness, &channel, &author).await;

            let (status, _) = report(
                &harness,
                &outsider_session,
                encrypted_message_report(&message.id, &channel, &author.id),
            )
            .await;
            assert_eq!(status, Status::NotFound);
            assert!(reports_by(&harness, &outsider).await.is_empty());

            // A recipient can
            let (status, text) = report(
                &harness,
                &recipient_session,
                message_report("Harassment", &message.id, &channel, &author.id),
            )
            .await;
            assert_eq!(status, Status::NoContent, "{text}");
            assert_eq!(reports_by(&harness, &recipient).await.len(), 1);
        })
    }

    #[test]
    fn with_no_stored_dm_message_reporter_and_author_must_both_be_in_it() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let (_, _, third) = harness.new_user().await;

            // The reporter is in it, the claimed author is not
            let without_author = dm(&harness, &reporter, &third).await;
            let (status, _) = report(
                &harness,
                &session,
                encrypted_message_report(&Ulid::new().to_string(), &without_author, &author.id),
            )
            .await;
            assert_eq!(status, Status::NotFound);

            // The claimed author is in it, the reporter is not
            let without_reporter = dm(&harness, &author, &third).await;
            let (status, _) = report(
                &harness,
                &session,
                encrypted_message_report(&Ulid::new().to_string(), &without_reporter, &author.id),
            )
            .await;
            assert_eq!(status, Status::NotFound);
            assert!(reports_by(&harness, &reporter).await.is_empty());

            // Both are in it: filed on the reporter's snapshot alone
            let both = dm(&harness, &reporter, &author).await;
            let (status, text) = report(
                &harness,
                &session,
                encrypted_message_report(&Ulid::new().to_string(), &both, &author.id),
            )
            .await;
            assert_eq!(status, Status::NoContent, "{text}");
            assert_eq!(reports_by(&harness, &reporter).await.len(), 1);
        })
    }

    #[test]
    fn a_server_channel_reporter_needs_view_channel() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let (server, channels) = harness.new_server(&author).await;
            let (channel, _, message) = harness.new_message(&author, &server, channels).await;

            // Not a member: refused with the stored message
            let (status, _) = report(
                &harness,
                &session,
                encrypted_message_report(&message.id, channel.id(), &author.id),
            )
            .await;
            assert_eq!(status, Status::NotFound);

            // ...and with no stored message, naming the same channel
            let (status, _) = report(
                &harness,
                &session,
                encrypted_message_report(&Ulid::new().to_string(), channel.id(), &author.id),
            )
            .await;
            assert_eq!(status, Status::NotFound);
            assert!(reports_by(&harness, &reporter).await.is_empty());

            // A member can (the third report: exactly the per-window budget)
            harness.join_server(&server, &reporter).await;
            let (status, text) = report(
                &harness,
                &session,
                message_report("Harassment", &message.id, channel.id(), &author.id),
            )
            .await;
            assert_eq!(status, Status::NoContent, "{text}");
        })
    }

    #[test]
    fn the_snapshot_must_name_the_stored_message_channel() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let (server, channels) = harness.new_server(&author).await;
            let (_, _, message) = harness.new_message(&author, &server, channels).await;

            // A DM both are in cannot vouch for a server message the
            // reporter cannot see
            let shared_dm = dm(&harness, &reporter, &author).await;
            let (status, _) = report(
                &harness,
                &session,
                encrypted_message_report(&message.id, &shared_dm, &author.id),
            )
            .await;
            assert_eq!(status, Status::NotFound);
            assert!(reports_by(&harness, &reporter).await.is_empty());
        })
    }

    #[test]
    fn a_report_with_no_stored_message_files_an_unresolvable_target() {
        crate::util::test::rt().block_on(async {
            enable_takedown().await;
            let harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let channel = dm(&harness, &reporter, &author).await;
            let envelope = Ulid::new().to_string();

            let mut body = encrypted_message_report(&envelope, &channel, &author.id);
            body["content"]["report_reason"] = json!("NonConsensualIntimateImage");
            body["takedown"] = takedown_fields();

            let (status, text) = report(&harness, &session, body).await;
            assert_eq!(status, Status::NoContent, "{text}");

            let reports = reports_by(&harness, &reporter).await;
            let request = linked_request(&harness, &reports[0])
                .await
                .expect("a linked request");
            assert!(request.resolved);
            assert_eq!(
                request.targets,
                vec![TakedownTarget::Unresolvable {
                    location_index: 0,
                    kind: UnresolvableKind::PrivateConversation,
                }]
            );
        })
    }
}

#[cfg(test)]
mod timed_message_test {
    //! Reports of timed (disappearing) messages: the report keeps a copy and
    //! the files, the message still goes on schedule, the sender learns
    //! nothing

    use crate::{rocket, util::test::TestHarness};
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_database::{
        ephemeral_deadline, events::client::EventV1, Channel, File, FileUsedFor, FileUsedForType,
        Message, MessageEphemeral, MessageExpiry, MessageExpiryState, Metadata, Report, Session,
        Snapshot, SnapshotContent, User,
    };
    use rocket::http::{ContentType, Header, Status};
    use serde_json::json;
    use ulid::Ulid;

    const TIMED_TEXT: &str = "timed message text";

    /// A DM between `a` and `b`
    #[allow(clippy::disallowed_methods)] // fixtures are stored directly
    async fn dm(harness: &TestHarness, a: &User, b: &User) -> String {
        let id = Ulid::new().to_string();
        harness
            .db
            .insert_channel(&Channel::DirectMessage {
                id: id.clone(),
                active: true,
                recipients: vec![a.id.clone(), b.id.clone()],
                last_message_id: None,
            })
            .await
            .expect("dm");
        id
    }

    /// A stored attachment of `message` uploaded by `uploader`
    async fn attachment(harness: &TestHarness, message: &str, uploader: &User) -> File {
        let file = File {
            id: Ulid::new().to_string(),
            tag: "attachments".to_string(),
            filename: "image.png".to_string(),
            hash: Some(format!("hash-{}", Ulid::new())),
            // No upload time: a sub-millisecond one would not read back
            // equal from MongoDB
            uploaded_at: None,
            uploader_id: Some(uploader.id.clone()),
            used_for: Some(FileUsedFor {
                object_type: FileUsedForType::Message,
                id: message.to_string(),
            }),
            deleted: None,
            reported: None,
            metadata: Metadata::File,
            content_type: "image/png".to_string(),
            size: 1,
            message_id: None,
            user_id: None,
            server_id: None,
            object_id: None,
        };
        harness.db.insert_attachment(&file).await.expect("file");
        file
    }

    /// A message from `author` in `channel` with one attachment, timed when
    /// `timed` is set (the deadline an hour away, so no task takes it)
    #[allow(clippy::disallowed_methods)] // fixtures are stored directly
    async fn message(harness: &TestHarness, channel: &str, author: &User, timed: bool) -> Message {
        let id = Ulid::new().to_string();
        let file = attachment(harness, &id, author).await;
        let message = Message {
            id,
            channel: channel.to_string(),
            author: author.id.clone(),
            content: Some(TIMED_TEXT.to_string()),
            attachments: Some(vec![file]),
            // Whole milliseconds, as a send stores it, so the row reads back
            // equal on both drivers
            ephemeral: timed.then(|| MessageEphemeral {
                expires_at: ephemeral_deadline(Timestamp::now_utc(), 3600),
            }),
            ..Default::default()
        };
        harness.db.insert_message(&message).await.expect("message");
        message
    }

    /// The expiry row a send writes beside a timed message
    async fn expiry_row(harness: &TestHarness, message: &Message) {
        harness
            .db
            .insert_message_expiry(&MessageExpiry {
                id: message.id.clone(),
                channel: message.channel.clone(),
                expires_at: Timestamp::now_utc() + Duration::hours(1),
                state: MessageExpiryState::Pending,
                claimed_at: None,
                keep_files: false,
            })
            .await
            .expect("expiry row");
    }

    /// File a message report; the status and the body the reporter sees
    async fn report(
        harness: &TestHarness,
        session: &Session,
        message: &Message,
    ) -> (Status, String) {
        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.to_string()))
            .body(
                json!({
                    "content": {
                        "type": "Message",
                        "id": message.id,
                        "report_reason": "Harassment"
                    },
                    "message_snapshot": {
                        "message": {
                            "id": message.id,
                            "channel": message.channel,
                            "author": message.author,
                            "content": TIMED_TEXT
                        }
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    /// The report `reporter` filed about `message`, and its snapshots
    async fn filed(
        harness: &TestHarness,
        reporter: &User,
        message: &Message,
    ) -> (Report, Vec<Snapshot>) {
        let report = harness
            .db
            .fetch_reports(None)
            .await
            .expect("reports")
            .into_iter()
            .find(|report| {
                report.author_id == reporter.id
                    && serde_json::to_string(&report.content)
                        .expect("json")
                        .contains(&message.id)
            })
            .expect("report to be persisted");
        let snapshots = harness
            .db
            .fetch_snapshots_by_report(&report.id)
            .await
            .expect("snapshots");
        (report, snapshots)
    }

    /// The server's copy of the reported message in `snapshots`
    fn server_copy<'a>(snapshots: &'a [Snapshot], message: &Message) -> &'a Message {
        snapshots
            .iter()
            .find_map(|snapshot| match &snapshot.content {
                SnapshotContent::Message { message: copy, .. } if copy.id == message.id => {
                    Some(copy)
                }
                _ => None,
            })
            .expect("a server copy of the reported message")
    }

    /// Reporting a timed message stores the report with the message's text
    /// and attachments, exactly as for an ordinary message, sets
    /// `keep_files` on its expiry row and nothing else: the message row is
    /// unchanged, no event names the message on the sender's or the DM's
    /// topic, and the reporter gets the same answer as for an ordinary
    /// message.
    ///
    /// Control: the hold call removed -> `keep_files` stays false.
    #[test]
    fn reporting_a_timed_message_keeps_its_copy_and_holds_its_files() {
        crate::util::test::rt().block_on(async {
            let mut harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let channel = dm(&harness, &reporter, &author).await;

            let timed = message(&harness, &channel, &author, true).await;
            expiry_row(&harness, &timed).await;
            let ordinary = message(&harness, &channel, &author, false).await;

            let timed_answer = report(&harness, &session, &timed).await;
            assert_eq!(timed_answer.0, Status::NoContent, "{}", timed_answer.1);
            let ordinary_answer = report(&harness, &session, &ordinary).await;
            assert_eq!(
                timed_answer, ordinary_answer,
                "the reporter cannot tell a timed message from an ordinary one"
            );

            // The report's copy: text, attachment ids and metadata, as for
            // an ordinary message
            let (timed_report, timed_snapshots) = filed(&harness, &reporter, &timed).await;
            let (_, ordinary_snapshots) = filed(&harness, &reporter, &ordinary).await;
            assert_eq!(
                timed_snapshots.len(),
                2,
                "the reporter's copy and the server's"
            );
            assert_eq!(ordinary_snapshots.len(), 2);
            assert!(timed_snapshots.iter().any(|snapshot| matches!(
                &snapshot.content,
                SnapshotContent::ReporterMessage { message, .. }
                    if message.id == timed.id && message.content == TIMED_TEXT
            )));
            let copy = server_copy(&timed_snapshots, &timed);
            assert_eq!(copy.content.as_deref(), Some(TIMED_TEXT));
            assert_eq!(copy.attachments, timed.attachments);
            assert!(copy.ephemeral.is_some());
            assert_eq!(
                server_copy(&ordinary_snapshots, &ordinary).attachments,
                ordinary.attachments
            );

            // Its file is marked reported, as an ordinary message's is
            let file_id = &timed.attachments.as_ref().expect("attachments")[0].id;
            let file = harness
                .db
                .fetch_attachment_by_id(file_id)
                .await
                .expect("file");
            assert_eq!(file.reported, Some(true));

            // The hold: files kept, the deletion still on schedule
            let row = harness
                .db
                .fetch_message_expiry(&timed.id)
                .await
                .expect("the expiry row");
            assert!(row.keep_files, "the report holds the files");
            assert_eq!(row.state, MessageExpiryState::Pending);

            // Nothing the sender can see: the message row as sent
            assert_eq!(
                harness.db.fetch_message(&timed.id).await.expect("message"),
                timed
            );

            // ...and no event about it. The report's own event comes after
            // the hold on one FIFO subscription, so anything published
            // before it is buffered once it is seen.
            let report_id = timed_report.id.clone();
            harness
                .wait_for_event("global", |event| {
                    matches!(event, EventV1::ReportCreate(created) if created.id == report_id)
                })
                .await;
            for topic in [channel.as_str(), author.id.as_str()] {
                harness.assert_no_buffered_event(topic, |event| {
                    serde_json::to_string(event)
                        .expect("json")
                        .contains(&timed.id)
                });
            }
        })
    }

    /// Reporting an ordinary message places no hold, even with a stray
    /// expiry row under its id: only the stored message's own timer counts.
    ///
    /// Control: the hold placed for every stored message -> `keep_files`
    /// is set on the stray row.
    #[test]
    fn reporting_an_untimed_message_places_no_hold() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let channel = dm(&harness, &reporter, &author).await;

            let ordinary = message(&harness, &channel, &author, false).await;
            expiry_row(&harness, &ordinary).await;

            let (status, text) = report(&harness, &session, &ordinary).await;
            assert_eq!(status, Status::NoContent, "{text}");
            assert!(text.is_empty(), "{}", text);

            let (_, snapshots) = filed(&harness, &reporter, &ordinary).await;
            assert_eq!(snapshots.len(), 2);
            assert_eq!(
                server_copy(&snapshots, &ordinary).content.as_deref(),
                Some(TIMED_TEXT)
            );

            let row = harness
                .db
                .fetch_message_expiry(&ordinary.id)
                .await
                .expect("the stray row");
            assert!(!row.keep_files, "no hold for an untimed message");
        })
    }

    /// A timed message whose expiry row is already gone (the task finished
    /// it, or a send left none) is reported as usual: the failed hold does
    /// not fail or change the answer, and no row is made.
    ///
    /// Control: a `false` hold answered with an error -> the report fails.
    #[test]
    fn reporting_a_timed_message_with_no_expiry_row_still_succeeds() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, session, reporter) = harness.new_user().await;
            let (_, _, author) = harness.new_user().await;
            let channel = dm(&harness, &reporter, &author).await;

            let timed = message(&harness, &channel, &author, true).await;

            let (status, text) = report(&harness, &session, &timed).await;
            assert_eq!(status, Status::NoContent, "{text}");
            assert!(text.is_empty(), "{}", text);

            let (_, snapshots) = filed(&harness, &reporter, &timed).await;
            assert_eq!(snapshots.len(), 2);
            let copy = server_copy(&snapshots, &timed);
            assert_eq!(copy.content.as_deref(), Some(TIMED_TEXT));
            assert_eq!(copy.attachments, timed.attachments);

            assert!(
                harness.db.fetch_message_expiry(&timed.id).await.is_err(),
                "a hold never creates a row"
            );
        })
    }
}

#[cfg(test)]
mod remark_test {
    /// The files are marked reported before the report is stored and again
    /// after it, before the timed-message hold and the linked Take It Down
    /// request. A test cannot race the gap between the first mark and the
    /// insert, so the order is pinned on the source.
    ///
    /// Control: the second mark removed -> red.
    #[test]
    fn the_files_are_marked_again_once_the_report_is_stored() {
        const SOURCE: &str = include_str!("report_content.rs");
        let start = SOURCE
            .find("pub async fn report_content(")
            .expect("the route");
        let end = start
            + SOURCE[start..]
                .find("fn takedown_contact_required(")
                .expect("the route's end");
        let body = &SOURCE[start..end];

        let at = |needle: &str| body.find(needle).expect(needle);
        assert!(body.contains("let reported_files = files.clone();"));
        let first = at("db.mark_attachment_as_reported(&file).await?;");
        let insert = at("db.insert_report(&report).await?;");
        let again_loop = at("for file in &reported_files {");
        let again = at("db.mark_attachment_as_reported(file).await");
        let hold = at("db.hold_message_expiry(message_id)");
        let takedown = at("insert_and_notify(");
        assert!(first < insert, "first mark before the insert");
        assert!(
            insert < again_loop && again_loop < again,
            "marked again after the insert"
        );
        assert!(again < hold && again < takedown, "and before the hold");
    }
}

#[cfg(test)]
mod guest_test {
    //! What a guest may report: content of its own server, a few times an
    //! hour, with the server's copy as the only evidence

    use crate::util::test::{guests_on, new_guest, TestHarness};
    use revolt_database::{PartialServer, Report, Session, Snapshot, SnapshotContent};
    use revolt_models::v0::ReportedContent;
    use rocket::http::{ContentType, Header, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    /// What only the reporter's own snapshot says
    const FORGED: &str = "FORGED-BY-THE-REPORTER";

    async fn report(harness: &TestHarness, session: &Session, body: Value) -> (Status, String) {
        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.to_string()))
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    /// A new session of the same user with the same guest mark as `like`,
    /// under its own id and token: the route allows three requests per
    /// session in ten seconds, and a new session has spent none
    async fn fresh_session(harness: &TestHarness, like: &Session) -> Session {
        let session = Session {
            id: Ulid::new().to_string(),
            token: format!(
                "{}{}{}",
                TestHarness::rand_string(),
                TestHarness::rand_string(),
                TestHarness::rand_string()
            ),
            ..like.clone()
        };
        harness.db.save_session(&session).await.expect("`Session`");
        session
    }

    async fn reports_by(harness: &TestHarness, user_id: &str) -> Vec<Report> {
        harness
            .db
            .fetch_reports(None)
            .await
            .expect("reports")
            .into_iter()
            .filter(|report| report.author_id == user_id)
            .collect()
    }

    async fn snapshots_of(harness: &TestHarness, report: &Report) -> Vec<Snapshot> {
        harness
            .db
            .fetch_snapshots_by_report(&report.id)
            .await
            .expect("snapshots")
    }

    fn server_report(server: &str) -> Value {
        json!({
            "content": {
                "type": "Server",
                "id": server,
                "report_reason": "SpamAbuse"
            }
        })
    }

    fn user_report(user: &str) -> Value {
        json!({
            "content": {
                "type": "User",
                "id": user,
                "report_reason": "SpamAbuse"
            }
        })
    }

    /// A message report whose snapshot says what the message never did
    fn message_report(message: &str, channel: &str, author: &str) -> Value {
        json!({
            "content": {
                "type": "Message",
                "id": message,
                "report_reason": "Harassment"
            },
            "additional_context": "the reporter's description",
            "message_snapshot": {
                "message": {
                    "id": message,
                    "channel": channel,
                    "author": author,
                    "content": FORGED
                },
                "context": [
                    {
                        "id": "01AAAAAAAAAAAAAAAAAAAAAAAA",
                        "channel": channel,
                        "author": author,
                        "content": FORGED
                    }
                ]
            }
        })
    }

    #[test]
    fn a_guest_reports_content_of_its_own_server_only() {
        crate::util::test::rt().block_on(a_guest_reports_content_of_its_own_server_only_case())
    }

    /// A guest reports a message, the server and a member of its own
    /// server. Anything outside it answers `NotFound`. The report of a
    /// message holds the server's copy and none of the guest's snapshot;
    /// the report of a user holds no cited message; Take It Down fields are
    /// refused.
    async fn a_guest_reports_content_of_its_own_server_only_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (server, channels) = harness.new_server(&owner).await;
        let (channel, _, message) = harness.new_message(&owner, &server, channels).await;

        let (_, _, stranger) = harness.new_user().await;
        let (elsewhere, elsewhere_channels) = harness.new_server(&stranger).await;
        let (elsewhere_channel, _, elsewhere_message) = harness
            .new_message(&stranger, &elsewhere, elsewhere_channels)
            .await;

        let (guest, session) = new_guest(&harness.db, &server).await;

        // A message of its own server, with a snapshot that lies about it
        let (status, text) = report(
            &harness,
            &session,
            message_report(&message.id, channel.id(), &owner.id),
        )
        .await;
        assert_eq!(status, Status::NoContent, "{text}");

        // A message of another server, named truthfully
        let (status, text) = report(
            &harness,
            &session,
            message_report(&elsewhere_message.id, elsewhere_channel.id(), &stranger.id),
        )
        .await;
        assert_eq!(status, Status::NotFound, "{text}");

        // Another server
        let (status, text) = report(&harness, &session, server_report(&elsewhere.id)).await;
        assert_eq!(status, Status::NotFound, "{text}");

        // Its own server
        let session = fresh_session(&harness, &session).await;
        let (status, text) = report(&harness, &session, server_report(&server.id)).await;
        assert_eq!(status, Status::NoContent, "{text}");

        let filed = reports_by(&harness, &guest.id).await;
        assert_eq!(filed.len(), 2, "the message and the server: {filed:?}");
        let of_message = filed
            .iter()
            .find(|report| matches!(&report.content, ReportedContent::Message { .. }))
            .expect("the message report");
        assert_eq!(of_message.additional_context, "the reporter's description");
        let snapshots = snapshots_of(&harness, of_message).await;
        assert_eq!(snapshots.len(), 1, "the server's copy alone: {snapshots:?}");
        assert!(matches!(
            &snapshots[0].content,
            SnapshotContent::Message { message: copy, .. }
                if copy.id == message.id && copy.content.as_deref() == Some("Test message")
        ));
        assert!(!format!("{snapshots:?}").contains(FORGED));

        // A second guest of the same server, with its own hourly count
        let (second, session) = new_guest(&harness.db, &server).await;

        // A user who is no member of its server
        let (status, text) = report(&harness, &session, user_report(&stranger.id)).await;
        assert_eq!(status, Status::NotFound, "{text}");

        // A member, citing a message of another server as context
        let mut citing = user_report(&owner.id);
        citing["content"]["message_id"] = json!(elsewhere_message.id);
        let (status, text) = report(&harness, &session, citing).await;
        assert_eq!(status, Status::NoContent, "{text}");

        // Take It Down fields, well formed. An ordinary account is told the
        // feature is off (400); a guest is refused before that is read.
        let mut takedown = user_report(&owner.id);
        takedown["content"]["report_reason"] = json!("NonConsensualIntimateImage");
        takedown["takedown"] = json!({
            "role": "Depicted",
            "signature": "A Signature",
            "signature_ack": true,
            "statement_ack": true
        });
        let (status, text) = report(&harness, &session, takedown).await;
        assert_eq!(status, Status::NotFound, "{text}");

        // A message of its own server with no snapshot at all
        let session = fresh_session(&harness, &session).await;
        let (status, text) = report(
            &harness,
            &session,
            json!({
                "content": {
                    "type": "Message",
                    "id": message.id,
                    "report_reason": "SpamAbuse"
                }
            }),
        )
        .await;
        assert_eq!(status, Status::NoContent, "{text}");

        let filed = reports_by(&harness, &second.id).await;
        assert_eq!(filed.len(), 2, "the member and the message: {filed:?}");
        let of_user = filed
            .iter()
            .find(|report| matches!(&report.content, ReportedContent::User { .. }))
            .expect("the user report");
        assert!(
            matches!(
                &of_user.content,
                ReportedContent::User { id, message_id: None, .. } if id == &owner.id
            ),
            "the cited message is not stored: {of_user:?}"
        );
        let snapshots = snapshots_of(&harness, of_user).await;
        assert_eq!(snapshots.len(), 1, "the reported user alone: {snapshots:?}");
        assert!(matches!(
            &snapshots[0].content,
            SnapshotContent::User(reported) if reported.id == owner.id
        ));
    }

    #[test]
    fn a_guest_files_five_reports_an_hour() {
        crate::util::test::rt().block_on(a_guest_files_five_reports_an_hour_case())
    }

    /// Five reports by one guest are filed and the sixth is refused, on a
    /// session whose own request budget is not spent. An ordinary member
    /// files six.
    ///
    /// Control: the guest rate check dropped -> the sixth is filed.
    async fn a_guest_files_five_reports_an_hour_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (_, member_session, member) = harness.new_user().await;
        harness.join_server(&server, &member).await;
        let (guest, session) = new_guest(&harness.db, &server).await;

        // Three per session: the route's own budget
        let second_session = fresh_session(&harness, &session).await;
        for (count, session) in [&session, &session, &session, &second_session, &second_session]
            .into_iter()
            .enumerate()
        {
            let (status, text) = report(&harness, session, server_report(&server.id)).await;
            assert_eq!(status, Status::NoContent, "report {}: {text}", count + 1);
        }

        let (status, text) = report(&harness, &second_session, server_report(&server.id)).await;
        assert_eq!(status, Status::TooManyRequests, "{text}");
        assert!(text.contains("InSlowmode"), "the guest's own limit: {text}");
        assert_eq!(reports_by(&harness, &guest.id).await.len(), 5);

        let second_session = fresh_session(&harness, &member_session).await;
        for session in [
            &member_session,
            &member_session,
            &member_session,
            &second_session,
            &second_session,
            &second_session,
        ] {
            let (status, text) = report(&harness, session, server_report(&server.id)).await;
            assert_eq!(status, Status::NoContent, "{text}");
        }
        assert_eq!(reports_by(&harness, &member.id).await.len(), 6);
    }

    #[test]
    fn an_ordinary_reporter_keeps_its_snapshot_and_its_cited_message() {
        crate::util::test::rt()
            .block_on(an_ordinary_reporter_keeps_its_snapshot_and_its_cited_message_case())
    }

    /// With guest access on, an ordinary member's report is stored as
    /// before: its own snapshot beside the server's copy, and the message a
    /// user report cites.
    async fn an_ordinary_reporter_keeps_its_snapshot_and_its_cited_message_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (server, channels) = harness.new_server(&owner).await;
        let (channel, _, message) = harness.new_message(&owner, &server, channels).await;
        let (_, session, member) = harness.new_user().await;
        harness.join_server(&server, &member).await;

        let (status, text) = report(
            &harness,
            &session,
            message_report(&message.id, channel.id(), &owner.id),
        )
        .await;
        assert_eq!(status, Status::NoContent, "{text}");

        let mut citing = user_report(&owner.id);
        citing["content"]["message_id"] = json!(message.id);
        let (status, text) = report(&harness, &session, citing).await;
        assert_eq!(status, Status::NoContent, "{text}");

        let filed = reports_by(&harness, &member.id).await;
        assert_eq!(filed.len(), 2, "{filed:?}");

        let of_message = filed
            .iter()
            .find(|report| matches!(&report.content, ReportedContent::Message { .. }))
            .expect("the message report");
        let snapshots = snapshots_of(&harness, of_message).await;
        assert_eq!(snapshots.len(), 2, "the reporter's and the server's");
        assert!(snapshots.iter().any(|snapshot| matches!(
            &snapshot.content,
            SnapshotContent::ReporterMessage { message: copy, context }
                if copy.content == FORGED && context.len() == 1
        )));

        let of_user = filed
            .iter()
            .find(|report| matches!(&report.content, ReportedContent::User { .. }))
            .expect("the user report");
        assert!(
            matches!(
                &of_user.content,
                ReportedContent::User { message_id: Some(cited), .. } if cited == &message.id
            ),
            "{of_user:?}"
        );
        let snapshots = snapshots_of(&harness, of_user).await;
        assert_eq!(snapshots.len(), 2, "the user and the cited message");
    }

    #[test]
    fn a_guest_of_a_server_that_stopped_taking_guests_reports_nothing() {
        crate::util::test::rt()
            .block_on(a_guest_of_a_server_that_stopped_taking_guests_reports_nothing_case())
    }

    /// Between a server turning guests off and its guests being removed, a
    /// guest of it files nothing.
    async fn a_guest_of_a_server_that_stopped_taking_guests_reports_nothing_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;

        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    allow_guests: Some(false),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("guests turned off");
        assert!(
            !harness
                .db
                .fetch_server(&server.id)
                .await
                .expect("server")
                .allow_guests,
            "the fixture: the stored server no longer takes guests"
        );

        let (status, text) = report(&harness, &session, server_report(&server.id)).await;
        assert_eq!(status, Status::NotFound, "{text}");
        assert!(reports_by(&harness, &guest.id).await.is_empty());
    }
}
