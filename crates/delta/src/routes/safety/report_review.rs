use std::{collections::HashSet, future::Future};

use iso8601_timestamp::Timestamp;
use revolt_database::{fetch_held_file_ids, Database, User, SYSTEM_USER_ID};
use revolt_models::v0;
use revolt_result::{create_error, ErrorType, Result};
use serde::Deserialize;
use validator::Validate;

use rocket::{serde::json::Json, State};

/// # Review Data
#[derive(Validate, Deserialize, JsonSchema)]
pub struct DataReviewReport {
    /// New status for the report
    status: v0::ReportStatusString,
    /// Reason the report was rejected; required when rejecting
    #[validate(length(min = 0, max = 1000))]
    rejection_reason: Option<String>,
    /// Moderator notes to keep on the report
    #[validate(length(min = 0, max = 4000))]
    notes: Option<String>,
}

/// # Review Report
///
/// Update the status of a report: resolve it, reject it or
/// re-open it for triage. Optionally attach moderator notes.
///
/// Requires a privileged account.
#[openapi(tag = "User Safety")]
#[post("/reports/<report_id>/status", data = "<data>")]
pub async fn report_review(
    db: &State<Database>,
    user: User,
    report_id: String,
    data: Json<DataReviewReport>,
) -> Result<Json<v0::Report>> {
    let data = data.into_inner();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    if !user.privileged {
        return Err(create_error!(NotPrivileged));
    }

    let mut report = db.fetch_report(&report_id).await?;
    let was_open = matches!(report.status, v0::ReportStatus::Created {});

    report.status = match data.status {
        v0::ReportStatusString::Created => v0::ReportStatus::Created {},
        v0::ReportStatusString::Rejected => {
            let rejection_reason = data
                .rejection_reason
                .filter(|reason| !reason.is_empty())
                .ok_or_else(|| {
                    create_error!(FailedValidation {
                        error: "rejection_reason is required when rejecting a report".to_string()
                    })
                })?;

            v0::ReportStatus::Rejected {
                rejection_reason,
                closed_at: Some(Timestamp::now_utc()),
            }
        }
        v0::ReportStatusString::Resolved => v0::ReportStatus::Resolved {
            closed_at: Some(Timestamp::now_utc()),
        },
    };

    if let Some(notes) = data.notes {
        report.notes = notes;
    }

    // Closing a report the anti-spam detector filed against a user lifts the
    // DM pause it put in place. The op only touches a guard filed under this
    // very report, so closing any other report is a no-op. This runs whatever
    // the anti-spam config says, so staff can always lift a pause.
    //
    // It runs before the report is stored: if it fails, the review fails and
    // the report stays open; if storing the report then fails, staff retry
    // and clearing the same guard again only moves its `cleared_at` forward.
    let closes_open_report = was_open && !matches!(report.status, v0::ReportStatus::Created {});
    if closes_open_report && report.author_id == SYSTEM_USER_ID {
        if let v0::ReportedContent::User { id, .. } = &report.content {
            let cleared = db
                .clear_dm_guard_pause(id, &report.id, Timestamp::now_utc())
                .await?;

            log::info!(
                "AUDIT report review: actor={} report={} user={} dm_pause_cleared={}",
                user.id,
                report.id,
                id,
                cleared
            );
        }
    }

    db.update_report(&report).await?;

    log::info!(
        "AUDIT report review: actor={} report={} status={:?}",
        user.id,
        report.id,
        report.status
    );

    // The report's files move only once its status is stored, so a report
    // closed at the same time as this one sees it closed. Both steps run
    // for every review that ends in their status, not only on a change, so
    // staff retrying after an error here finish the job; both are
    // idempotent.
    if matches!(report.status, v0::ReportStatus::Created {}) {
        mark_report_files(db, &report.id).await?;
    } else {
        let (released, kept) = release_report_files(db, &report.id).await?;
        log::info!(
            "AUDIT report review release: actor={} report={} released={} kept={}",
            user.id,
            report.id,
            released,
            kept
        );
    }

    Ok(Json(report.into()))
}

/// Mark a file reported; a file whose row is gone is skipped
async fn mark_reported(db: &Database, id: &str) -> Result<()> {
    match db.mark_attachment_as_reported(id).await {
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(()),
        result => result,
    }
}

/// Run `mark` on every id, carrying on past a failure, so one bad row never
/// leaves the ids after it unmarked. Returns the first failure, if any.
async fn mark_all<F, Fut>(ids: &[String], mut mark: F) -> Result<()>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let mut first_error = None;
    for id in ids {
        if let Err(error) = mark(id.clone()).await {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Release the files of a closed report (already stored closed) that no
/// open report or Take It Down request holds (`fetch_held_file_ids`):
/// `reported` is cleared, so a file already deleted (a timed message's
/// hidden files, a deleted message's) goes to the file deletion task, and a
/// live one stays with its message. Returns how many were released and how
/// many kept.
async fn release_report_files(db: &Database, report_id: &str) -> Result<(usize, usize)> {
    release_report_files_with(db, report_id, || fetch_held_file_ids(db)).await
}

/// [`release_report_files`] with the holder read given, so a test can make
/// it fail.
///
/// After the release the holders are read again, and any released file a
/// holder now needs (a report filed or reopened, or a removal, since the
/// first read) is marked reported again. If that second read fails, which
/// holders exist is unknown: every released file is marked reported again
/// (fail closed) before the error is returned, and staff retry the review.
async fn release_report_files_with<F, Fut>(
    db: &Database,
    report_id: &str,
    mut read_holders: F,
) -> Result<(usize, usize)>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<HashSet<String>>>,
{
    let mut ids: Vec<String> = db
        .fetch_report_file_ids(report_id)
        .await?
        .into_iter()
        .collect();
    if ids.is_empty() {
        return Ok((0, 0));
    }
    ids.sort();

    let held = read_holders().await?;
    let release: Vec<String> = ids
        .iter()
        .filter(|id| !held.contains(*id))
        .cloned()
        .collect();
    db.release_attachment_hold(&release).await?;

    let held = match read_holders().await {
        Ok(held) => held,
        Err(error) => {
            if let Err(mark_error) =
                mark_all(&release, |id| async move { mark_reported(db, &id).await }).await
            {
                log::error!(
                    "report {report_id}: holder read failed after a release and marking the \
                     released files again failed too: {:?} at {}",
                    mark_error.error_type,
                    mark_error.location
                );
            }
            return Err(error);
        }
    };

    let again: Vec<String> = release
        .iter()
        .filter(|id| held.contains(*id))
        .cloned()
        .collect();
    mark_all(&again, |id| async move { mark_reported(db, &id).await }).await?;

    let released = release.len() - again.len();
    Ok((released, ids.len() - released))
}

/// A reopened report holds its files again: mark the ones that still exist
/// reported
async fn mark_report_files(db: &Database, report_id: &str) -> Result<()> {
    let mut ids: Vec<String> = db
        .fetch_report_file_ids(report_id)
        .await?
        .into_iter()
        .collect();
    ids.sort();
    for id in &ids {
        mark_reported(db, id).await?;
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_database::{
        ephemeral_deadline, Channel, DmGuard, File, FileUsedFor, FileUsedForType, HeldFile,
        Message, MessageEphemeral, MessageExpiry, MessageExpiryState, Metadata, PartialUser,
        Report, TakedownRequest, TakedownSource, TakedownStatus, User, SYSTEM_USER_ID,
    };
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Status};
    use serde_json::json;
    use ulid::Ulid;

    /// Promote a fresh user to staff and return their session token
    async fn new_moderator(harness: &TestHarness) -> String {
        let (_, session, mut moderator) = harness.new_user().await;
        moderator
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

        session.token.to_string()
    }

    /// Insert an open report about `user_id` filed by `author_id`
    async fn insert_user_report(harness: &TestHarness, author_id: &str, user_id: &str) -> String {
        let report = Report {
            id: Ulid::new().to_string(),
            author_id: author_id.to_string(),
            content: v0::ReportedContent::User {
                id: user_id.to_string(),
                report_reason: v0::UserReportReason::SpamAbuse,
                message_id: None,
            },
            additional_context: String::new(),
            status: v0::ReportStatus::Created {},
            notes: String::new(),
        };

        harness.db.insert_report(&report).await.expect("report");
        report.id
    }

    /// Pause `user`'s DMs under a guard filed for `report_id`
    async fn pause_dms(harness: &TestHarness, user: &User, report_id: &str) {
        let guard = DmGuard {
            report_id: report_id.to_string(),
            flagged_at: Timestamp::now_utc(),
            paused: true,
            cleared_at: None,
            recipients: 3,
            fingerprint: "test".into(),
        };

        assert!(harness
            .db
            .claim_dm_guard(&user.id, &guard, Timestamp::now_utc())
            .await
            .expect("claim guard"));
    }

    async fn review(harness: &TestHarness, token: &str, report_id: &str, body: serde_json::Value) {
        let response = harness
            .client
            .post(format!("/safety/reports/{report_id}/status"))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token.to_string()))
            .body(body.to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
    }

    async fn guard_of(harness: &TestHarness, user: &User) -> DmGuard {
        harness
            .db
            .fetch_user(&user.id)
            .await
            .expect("user")
            .dm_guard
            .expect("guard")
    }

    #[test]
    fn rejecting_system_report_lifts_dm_pause() {
        crate::util::test::rt().block_on(rejecting_system_report_lifts_dm_pause_case())
    }

    async fn rejecting_system_report_lifts_dm_pause_case() {
        let harness = TestHarness::new().await;
        let (_, _, spammer) = harness.new_user().await;
        let token = new_moderator(&harness).await;

        let report_id = insert_user_report(&harness, SYSTEM_USER_ID, &spammer.id).await;
        pause_dms(&harness, &spammer, &report_id).await;
        assert!(harness
            .db
            .fetch_user(&spammer.id)
            .await
            .unwrap()
            .is_dm_paused());

        review(
            &harness,
            &token,
            &report_id,
            json!({ "status": "Rejected", "rejection_reason": "false positive" }),
        )
        .await;

        let guard = guard_of(&harness, &spammer).await;
        assert!(!guard.paused);
        assert!(guard.cleared_at.is_some());
        assert_eq!(guard.report_id, report_id);
        assert!(!harness
            .db
            .fetch_user(&spammer.id)
            .await
            .unwrap()
            .is_dm_paused());
    }

    #[test]
    fn resolving_system_report_lifts_dm_pause() {
        crate::util::test::rt().block_on(resolving_system_report_lifts_dm_pause_case())
    }

    async fn resolving_system_report_lifts_dm_pause_case() {
        let harness = TestHarness::new().await;
        let (_, _, spammer) = harness.new_user().await;
        let token = new_moderator(&harness).await;

        let report_id = insert_user_report(&harness, SYSTEM_USER_ID, &spammer.id).await;
        pause_dms(&harness, &spammer, &report_id).await;

        review(
            &harness,
            &token,
            &report_id,
            json!({ "status": "Resolved" }),
        )
        .await;

        let guard = guard_of(&harness, &spammer).await;
        assert!(!guard.paused);
        assert!(guard.cleared_at.is_some());
        assert!(!harness
            .db
            .fetch_user(&spammer.id)
            .await
            .unwrap()
            .is_dm_paused());
    }

    #[test]
    fn closing_another_system_report_keeps_dm_pause() {
        crate::util::test::rt().block_on(closing_another_system_report_keeps_dm_pause_case())
    }

    async fn closing_another_system_report_keeps_dm_pause_case() {
        let harness = TestHarness::new().await;
        let (_, _, spammer) = harness.new_user().await;
        let token = new_moderator(&harness).await;

        // The guard belongs to the detector's report; the other one is, say,
        // a daily-scan report about the same user
        let guard_report = insert_user_report(&harness, SYSTEM_USER_ID, &spammer.id).await;
        let other_report = insert_user_report(&harness, SYSTEM_USER_ID, &spammer.id).await;
        pause_dms(&harness, &spammer, &guard_report).await;

        review(
            &harness,
            &token,
            &other_report,
            json!({ "status": "Resolved" }),
        )
        .await;

        let guard = guard_of(&harness, &spammer).await;
        assert!(guard.paused);
        assert!(guard.cleared_at.is_none());
        assert_eq!(guard.report_id, guard_report);
        assert!(harness
            .db
            .fetch_user(&spammer.id)
            .await
            .unwrap()
            .is_dm_paused());
    }

    #[test]
    fn closing_human_report_keeps_dm_pause() {
        crate::util::test::rt().block_on(closing_human_report_keeps_dm_pause_case())
    }

    async fn closing_human_report_keeps_dm_pause_case() {
        let harness = TestHarness::new().await;
        let (_, _, reporter) = harness.new_user().await;
        let (_, _, spammer) = harness.new_user().await;
        let token = new_moderator(&harness).await;

        // Even with the guard filed under this very report id, a report a
        // user filed never lifts the pause
        let report_id = insert_user_report(&harness, &reporter.id, &spammer.id).await;
        pause_dms(&harness, &spammer, &report_id).await;

        review(
            &harness,
            &token,
            &report_id,
            json!({ "status": "Resolved" }),
        )
        .await;

        let guard = guard_of(&harness, &spammer).await;
        assert!(guard.paused);
        assert!(guard.cleared_at.is_none());
        assert!(harness
            .db
            .fetch_user(&spammer.id)
            .await
            .unwrap()
            .is_dm_paused());
    }

    #[test]
    fn reclosing_a_closed_system_report_keeps_dm_pause() {
        crate::util::test::rt().block_on(reclosing_a_closed_system_report_keeps_dm_pause_case())
    }

    async fn reclosing_a_closed_system_report_keeps_dm_pause_case() {
        let harness = TestHarness::new().await;
        let (_, _, spammer) = harness.new_user().await;
        let token = new_moderator(&harness).await;

        let report_id = insert_user_report(&harness, SYSTEM_USER_ID, &spammer.id).await;
        review(
            &harness,
            &token,
            &report_id,
            json!({ "status": "Resolved" }),
        )
        .await;

        // Only a move out of `Created` lifts the pause: switching an already
        // closed report between Resolved and Rejected does not
        pause_dms(&harness, &spammer, &report_id).await;
        review(
            &harness,
            &token,
            &report_id,
            json!({ "status": "Rejected", "rejection_reason": "changed my mind" }),
        )
        .await;

        let guard = guard_of(&harness, &spammer).await;
        assert!(guard.paused);
        assert!(guard.cleared_at.is_none());

        // Re-opening and closing it again does
        review(&harness, &token, &report_id, json!({ "status": "Created" })).await;
        assert!(guard_of(&harness, &spammer).await.paused);
        review(
            &harness,
            &token,
            &report_id,
            json!({ "status": "Resolved" }),
        )
        .await;

        let guard = guard_of(&harness, &spammer).await;
        assert!(!guard.paused);
        assert!(guard.cleared_at.is_some());
    }

    #[test]
    fn review_report_flow() {
        crate::util::test::rt().block_on(review_report_flow_case())
    }

    async fn review_report_flow_case() {
        let harness = TestHarness::new().await;
        let (_, reporter_session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;
        let (_, moderator_session, moderator) = harness.new_user().await;

        let mut moderator = moderator;
        moderator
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
        // Reporters must be able to see the message they report
        harness.join_server(&server, &reporter).await;

        // File a report as the reporter
        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new(
                "x-session-token",
                reporter_session.token.to_string(),
            ))
            .body(
                json!({
                    "content": {
                        "type": "Message",
                        "id": message.id,
                        "report_reason": "Harassment"
                    },
                    "additional_context": "harassing me in DMs",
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
        drop(response);

        // Regular users cannot access the review queue
        let response = harness
            .client
            .get("/safety/reports")
            .header(Header::new(
                "x-session-token",
                reporter_session.token.to_string(),
            ))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Forbidden);
        drop(response);

        // Moderator lists open reports
        let response = harness
            .client
            .get("/safety/reports?status=Created")
            .header(Header::new(
                "x-session-token",
                moderator_session.token.to_string(),
            ))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let reports: Vec<v0::Report> =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("reports");
        let report = reports
            .iter()
            .find(|report| report.author_id == reporter.id)
            .expect("report in queue");
        let report_id = report.id.clone();

        // Moderator fetches the report with its snapshots
        let response = harness
            .client
            .get(format!("/safety/reports/{report_id}"))
            .header(Header::new(
                "x-session-token",
                moderator_session.token.to_string(),
            ))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let details: serde_json::Value =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("details");
        let snapshots = details["snapshots"].as_array().expect("snapshots");
        let reporter_snapshot = snapshots
            .iter()
            .find(|snapshot| snapshot["content"]["_type"] == "ReporterMessage")
            .expect("reporter-supplied snapshot");
        assert_eq!(
            reporter_snapshot["content"]["message"]["content"],
            "Test message"
        );

        // Rejecting without a reason is refused
        let response = harness
            .client
            .post(format!("/safety/reports/{report_id}/status"))
            .header(ContentType::JSON)
            .header(Header::new(
                "x-session-token",
                moderator_session.token.to_string(),
            ))
            .body(json!({ "status": "Rejected" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);
        drop(response);

        // Regular users cannot review reports
        let response = harness
            .client
            .post(format!("/safety/reports/{report_id}/status"))
            .header(ContentType::JSON)
            .header(Header::new(
                "x-session-token",
                reporter_session.token.to_string(),
            ))
            .body(json!({ "status": "Resolved" }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Forbidden);
        drop(response);

        // Moderator resolves the report with notes
        let response = harness
            .client
            .post(format!("/safety/reports/{report_id}/status"))
            .header(ContentType::JSON)
            .header(Header::new(
                "x-session-token",
                moderator_session.token.to_string(),
            ))
            .body(
                json!({
                    "status": "Resolved",
                    "notes": "author suspended"
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let updated: v0::Report =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("report");
        assert!(matches!(
            updated.status,
            v0::ReportStatus::Resolved { closed_at: Some(_) }
        ));
        assert_eq!(updated.notes, "author suspended");

        // Resolved report left the open queue and shows under Resolved
        let response = harness
            .client
            .get("/safety/reports?status=Created")
            .header(Header::new(
                "x-session-token",
                moderator_session.token.to_string(),
            ))
            .dispatch()
            .await;
        let open: Vec<v0::Report> =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("reports");
        assert!(!open.iter().any(|report| report.id == report_id));

        let response = harness
            .client
            .get("/safety/reports?status=Resolved")
            .header(Header::new(
                "x-session-token",
                moderator_session.token.to_string(),
            ))
            .dispatch()
            .await;
        let resolved: Vec<v0::Report> =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("reports");
        assert!(resolved.iter().any(|report| report.id == report_id));
    }

    // The files a report holds: released when it closes, unless another
    // open report or a Take It Down request still holds them

    const TEXT: &str = "reported message text";

    /// `deleted` and `reported` of a live file a report holds
    const HELD: (Option<bool>, Option<bool>) = (None, Some(true));
    /// ...and once released
    const RELEASED: (Option<bool>, Option<bool>) = (None, Some(false));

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

    /// A message from `author` in `channel` with `files` stored attachments,
    /// timed when `timed` is set (the deadline an hour away, so no task
    /// takes it)
    #[allow(clippy::disallowed_methods)] // fixtures are stored directly
    async fn message_with_files(
        harness: &TestHarness,
        channel: &str,
        author: &User,
        files: usize,
        timed: bool,
    ) -> Message {
        let id = Ulid::new().to_string();
        let mut attachments = vec![];
        for _ in 0..files {
            let file = File {
                id: Ulid::new().to_string(),
                tag: "attachments".to_string(),
                filename: "image.png".to_string(),
                hash: Some(format!("hash-{}", Ulid::new())),
                uploaded_at: None,
                uploader_id: Some(author.id.clone()),
                used_for: Some(FileUsedFor {
                    object_type: FileUsedForType::Message,
                    id: id.clone(),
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
            attachments.push(file);
        }

        let message = Message {
            id,
            channel: channel.to_string(),
            author: author.id.clone(),
            content: Some(TEXT.to_string()),
            attachments: Some(attachments),
            ephemeral: timed.then(|| MessageEphemeral {
                expires_at: ephemeral_deadline(Timestamp::now_utc(), 3600),
            }),
            ..Default::default()
        };
        harness.db.insert_message(&message).await.expect("message");
        message
    }

    fn file_ids(message: &Message) -> Vec<String> {
        message
            .attachments
            .as_ref()
            .expect("attachments")
            .iter()
            .map(|file| file.id.clone())
            .collect()
    }

    async fn report_ids(harness: &TestHarness) -> Vec<String> {
        harness
            .db
            .fetch_reports(None)
            .await
            .expect("reports")
            .into_iter()
            .map(|report| report.id)
            .collect()
    }

    /// File a report of `message` as `token`'s user through the report
    /// route; the new report's id
    async fn file_report(harness: &TestHarness, token: &str, message: &Message) -> String {
        let before = report_ids(harness).await;
        let response = harness
            .client
            .post("/safety/report")
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token.to_string()))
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
                            "content": TEXT
                        }
                    }
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);
        drop(response);

        report_ids(harness)
            .await
            .into_iter()
            .find(|id| !before.contains(id))
            .expect("the new report")
    }

    /// `deleted` and `reported` of each file
    async fn flags(harness: &TestHarness, ids: &[String]) -> Vec<(Option<bool>, Option<bool>)> {
        let mut out = vec![];
        for id in ids {
            let file = harness.db.fetch_attachment_by_id(id).await.expect("file");
            out.push((file.deleted, file.reported));
        }
        out
    }

    /// Whether the file deletion task would pick the file up
    async fn swept(harness: &TestHarness, id: &str) -> bool {
        harness
            .db
            .fetch_deleted_attachments()
            .await
            .expect("sweep")
            .iter()
            .any(|file| file.id == id)
    }

    async fn review_status(
        harness: &TestHarness,
        token: &str,
        report_id: &str,
        body: serde_json::Value,
    ) -> Status {
        harness
            .client
            .post(format!("/safety/reports/{report_id}/status"))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token.to_string()))
            .body(body.to_string())
            .dispatch()
            .await
            .status()
    }

    /// The review body that moves a report to `status`
    fn to(status: &str) -> serde_json::Value {
        match status {
            "Rejected" => json!({ "status": "Rejected", "rejection_reason": "not a violation" }),
            status => json!({ "status": status }),
        }
    }

    async fn is_open(harness: &TestHarness, report_id: &str) -> bool {
        matches!(
            harness
                .db
                .fetch_report(report_id)
                .await
                .expect("report")
                .status,
            v0::ReportStatus::Created {}
        )
    }

    /// A Take It Down request in `status` holding `file` (its hold running)
    async fn takedown_holding(harness: &TestHarness, status: TakedownStatus, file: &str) {
        let now = Timestamp::now_utc();
        let request = TakedownRequest {
            id: Ulid::new().to_string(),
            status,
            source: TakedownSource::Web,
            received_at: now,
            deadline_at: now + Duration::hours(48),
            sealed: "sealed".to_string(),
            contact_fp: "fp".to_string(),
            status_token_hash: "hash".to_string(),
            locations: vec![],
            minor_claimed: false,
            resolved: true,
            targets: vec![],
            linked_request_ids: vec![],
            held_files: vec![HeldFile {
                id: file.to_string(),
                was_deleted: false,
                was_reported: true,
            }],
            auto_hidden_file_ids: vec![],
            hold_until: Some(now + Duration::days(30)),
            child_safety: false,
            bad_faith: false,
            throttled: false,
            decline_reason: None,
            first_opened_at: None,
            removed_at: None,
            closed_at: None,
            requester_purged: false,
            reviewer_note: None,
            revision: 0,
            markers: vec![],
        };
        harness
            .db
            .insert_takedown_request(&request)
            .await
            .expect("request");
    }

    /// Closing a report releases the files it held: `reported` cleared,
    /// `deleted` untouched, so a message that still exists keeps its files.
    ///
    /// Control: the release removed -> the files stay reported.
    #[test]
    fn resolving_a_report_releases_its_files() {
        crate::util::test::rt().block_on(closing_a_report_releases_its_files_case("Resolved"))
    }

    #[test]
    fn rejecting_a_report_releases_its_files() {
        crate::util::test::rt().block_on(closing_a_report_releases_its_files_case("Rejected"))
    }

    async fn closing_a_report_releases_its_files_case(status: &str) {
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;
        let token = new_moderator(&harness).await;
        let channel = dm(&harness, &reporter, &author).await;
        let message = message_with_files(&harness, &channel, &author, 2, false).await;
        let ids = file_ids(&message);

        let report_id = file_report(&harness, &session.token.to_string(), &message).await;
        assert_eq!(flags(&harness, &ids).await, vec![HELD; 2]);

        review(&harness, &token, &report_id, to(status)).await;

        assert!(!is_open(&harness, &report_id).await);
        assert_eq!(flags(&harness, &ids).await, vec![RELEASED; 2]);
        for id in &ids {
            assert!(!swept(&harness, id).await, "the live message keeps it");
        }
    }

    /// Two open reports of one message: closing the first keeps the files,
    /// closing the second releases them.
    ///
    /// Control: open reports not counted as holders -> the first close
    /// releases them.
    #[test]
    fn a_second_open_report_keeps_the_files_until_it_closes() {
        crate::util::test::rt()
            .block_on(a_second_open_report_keeps_the_files_until_it_closes_case())
    }

    async fn a_second_open_report_keeps_the_files_until_it_closes_case() {
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;
        let token = new_moderator(&harness).await;
        let channel = dm(&harness, &reporter, &author).await;
        let message = message_with_files(&harness, &channel, &author, 2, false).await;
        let ids = file_ids(&message);

        let first = file_report(&harness, &session.token.to_string(), &message).await;
        let second = file_report(&harness, &session.token.to_string(), &message).await;
        assert_ne!(first, second);

        review(&harness, &token, &first, to("Resolved")).await;
        assert!(is_open(&harness, &second).await);
        assert_eq!(flags(&harness, &ids).await, vec![HELD; 2]);

        review(&harness, &token, &second, to("Rejected")).await;
        assert_eq!(flags(&harness, &ids).await, vec![RELEASED; 2]);
    }

    /// A file a Take It Down request holds stays reported when the report
    /// closes: a request still in review, and a removal whose hold still
    /// runs although its status is no longer an open one. A file nobody
    /// else holds is released.
    ///
    /// Control: takedown holds not counted -> both held files are released.
    #[test]
    fn a_file_a_takedown_holds_stays_held() {
        crate::util::test::rt().block_on(a_file_a_takedown_holds_stays_held_case())
    }

    async fn a_file_a_takedown_holds_stays_held_case() {
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;
        let token = new_moderator(&harness).await;
        let channel = dm(&harness, &reporter, &author).await;
        let message = message_with_files(&harness, &channel, &author, 3, false).await;
        let ids = file_ids(&message);

        let report_id = file_report(&harness, &session.token.to_string(), &message).await;
        takedown_holding(&harness, TakedownStatus::UnderReview, &ids[0]).await;
        takedown_holding(&harness, TakedownStatus::Removed, &ids[1]).await;

        review(&harness, &token, &report_id, to("Resolved")).await;

        assert_eq!(
            flags(&harness, &ids).await,
            vec![HELD, HELD, RELEASED],
            "the request in review, the running removal, nobody"
        );
    }

    /// Reopening a report marks its files reported again; a file whose row
    /// is gone is skipped, not an error. Closing it again releases them.
    ///
    /// Control: the re-mark removed -> the file stays released after the
    /// reopen. Control: a gone file not skipped -> the reopen fails.
    #[test]
    fn reopening_a_report_marks_its_files_again() {
        crate::util::test::rt().block_on(reopening_a_report_marks_its_files_again_case())
    }

    async fn reopening_a_report_marks_its_files_again_case() {
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;
        let token = new_moderator(&harness).await;
        let channel = dm(&harness, &reporter, &author).await;
        let message = message_with_files(&harness, &channel, &author, 2, false).await;
        let ids = file_ids(&message);

        let report_id = file_report(&harness, &session.token.to_string(), &message).await;
        review(&harness, &token, &report_id, to("Resolved")).await;
        assert_eq!(flags(&harness, &ids).await, vec![RELEASED; 2]);

        // The deletion task already removed one of them
        harness
            .db
            .delete_attachment(&ids[1])
            .await
            .expect("delete row");

        review(&harness, &token, &report_id, to("Created")).await;
        assert!(is_open(&harness, &report_id).await);
        assert_eq!(flags(&harness, &ids[..1]).await, vec![HELD]);
        assert!(harness.db.fetch_attachment_by_id(&ids[1]).await.is_err());

        review(&harness, &token, &report_id, to("Rejected")).await;
        assert_eq!(flags(&harness, &ids[..1]).await, vec![RELEASED]);
    }

    /// A reported timed message's files are hidden when it expires
    /// (`hide_attachments`: `deleted` and `reported`, kept as evidence).
    /// Closing the report releases them, so the file deletion task takes
    /// them.
    ///
    /// Control: the release removed -> they stay out of the sweep.
    #[test]
    fn a_timed_messages_hidden_files_go_once_the_report_closes() {
        crate::util::test::rt()
            .block_on(a_timed_messages_hidden_files_go_once_the_report_closes_case())
    }

    async fn a_timed_messages_hidden_files_go_once_the_report_closes_case() {
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;
        let token = new_moderator(&harness).await;
        let channel = dm(&harness, &reporter, &author).await;
        let message = message_with_files(&harness, &channel, &author, 1, true).await;
        let ids = file_ids(&message);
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

        let report_id = file_report(&harness, &session.token.to_string(), &message).await;
        assert!(
            harness
                .db
                .fetch_message_expiry(&message.id)
                .await
                .expect("expiry row")
                .keep_files,
            "the report holds the files"
        );

        // What the expiry task does to a held row's message
        harness.db.hide_attachments(&ids).await.expect("hide");
        harness
            .db
            .delete_message(&message.id)
            .await
            .expect("delete message");
        assert_eq!(flags(&harness, &ids).await, vec![(Some(true), Some(true))]);
        assert!(!swept(&harness, &ids[0]).await, "kept as evidence");

        review(&harness, &token, &report_id, to("Resolved")).await;

        assert_eq!(flags(&harness, &ids).await, vec![(Some(true), Some(false))]);
        assert!(swept(&harness, &ids[0]).await, "the deletion task takes it");
    }

    /// Closing a report that is already closed releases again and answers
    /// as usual, so staff can retry a review whose release failed after the
    /// status was stored. The flag set by hand stands for that failure.
    ///
    /// Control: the release only on a move out of `Created` -> the retry
    /// leaves the files reported.
    #[test]
    fn closing_a_closed_report_again_releases_again() {
        crate::util::test::rt().block_on(closing_a_closed_report_again_releases_again_case())
    }

    async fn closing_a_closed_report_again_releases_again_case() {
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;
        let token = new_moderator(&harness).await;
        let channel = dm(&harness, &reporter, &author).await;
        let message = message_with_files(&harness, &channel, &author, 1, false).await;
        let ids = file_ids(&message);

        let report_id = file_report(&harness, &session.token.to_string(), &message).await;
        review(&harness, &token, &report_id, to("Resolved")).await;
        assert_eq!(flags(&harness, &ids).await, vec![RELEASED]);

        for status in ["Resolved", "Rejected"] {
            harness
                .db
                .mark_attachment_as_reported(&ids[0])
                .await
                .expect("mark");
            assert_eq!(flags(&harness, &ids).await, vec![HELD]);

            review(&harness, &token, &report_id, to(status)).await;
            assert!(!is_open(&harness, &report_id).await);
            assert_eq!(flags(&harness, &ids).await, vec![RELEASED], "{status}");
        }
    }

    /// A caller who is not staff is refused and changes nothing: not the
    /// report's status, not its files' flags.
    ///
    /// Control: the privilege check removed -> the report closes and its
    /// files are released.
    #[test]
    fn a_non_privileged_review_changes_nothing() {
        crate::util::test::rt().block_on(a_non_privileged_review_changes_nothing_case())
    }

    async fn a_non_privileged_review_changes_nothing_case() {
        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;
        let token = new_moderator(&harness).await;
        let channel = dm(&harness, &reporter, &author).await;
        let message = message_with_files(&harness, &channel, &author, 1, false).await;
        let ids = file_ids(&message);
        let reporter_token = session.token.to_string();

        let report_id = file_report(&harness, &reporter_token, &message).await;
        for status in ["Resolved", "Rejected"] {
            assert_eq!(
                review_status(&harness, &reporter_token, &report_id, to(status)).await,
                Status::Forbidden
            );
            assert!(is_open(&harness, &report_id).await, "{status}");
            assert_eq!(flags(&harness, &ids).await, vec![HELD], "{status}");
        }

        // Nor can they reopen a closed one
        review(&harness, &token, &report_id, to("Resolved")).await;
        assert_eq!(
            review_status(&harness, &reporter_token, &report_id, to("Created")).await,
            Status::Forbidden
        );
        assert!(!is_open(&harness, &report_id).await);
        assert_eq!(flags(&harness, &ids).await, vec![RELEASED]);
    }

    /// The pinned order, which no test can race: the files move only after
    /// the status is stored, and the release reads the holders before it
    /// and again after it, then marks back what a holder needs.
    ///
    /// Control: a release before `update_report` -> red.
    #[test]
    fn files_move_only_after_the_status_is_stored() {
        let source = include_str!("report_review.rs");
        let section = |from: &str, to: &str| {
            let start = source.find(from).expect(from);
            let end = start + source[start..].find(to).expect(to);
            &source[start..end]
        };

        let route = section("pub async fn report_review(", "async fn mark_reported(");
        let stored = route
            .find("db.update_report(&report).await?;")
            .expect("the status is stored");
        for call in [
            "mark_report_files(db, &report.id)",
            "release_report_files(db, &report.id)",
        ] {
            let at = route.find(call).expect(call);
            assert!(stored < at, "{call} runs after the status is stored");
            assert_eq!(route.matches(call).count(), 1, "{call}");
        }

        // The route reads the holders through the one shared definition
        // The generic function's header is `release_report_files_with<F, Fut>(`
        let wrapper = section(
            "async fn release_report_files(",
            "async fn release_report_files_with<",
        );
        assert!(
            wrapper
                .contains("release_report_files_with(db, report_id, || fetch_held_file_ids(db))"),
            "{wrapper}"
        );

        let release = section(
            "async fn release_report_files_with<",
            "async fn mark_report_files(",
        );
        let mut from = 0;
        for step in [
            // rustfmt puts the call on its own line, after `db`
            ".fetch_report_file_ids(report_id)",
            "read_holders().await?",
            "db.release_attachment_hold(&release).await?",
            "read_holders().await",
            // A failed second read marks every released file again first
            "mark_all(&release,",
            "return Err(error);",
            "mark_all(&again,",
        ] {
            let at = release[from..].find(step).expect(step);
            from += at + step.len();
        }
    }

    /// `mark_all` tries every id even when one fails, and answers with the
    /// first failure.
    ///
    /// Control: stop at the first failure -> the later ids are never
    /// tried.
    #[test]
    fn mark_all_carries_on_past_a_failure() {
        crate::util::test::rt().block_on(async {
            let tried = std::sync::Mutex::new(Vec::new());
            let ids: Vec<String> = ["a", "b", "c"].iter().map(|id| id.to_string()).collect();

            let result = super::mark_all(&ids, |id| {
                tried.lock().unwrap().push(id.clone());
                async move {
                    if id == "a" {
                        Err(revolt_result::create_error!(InternalError))
                    } else {
                        Ok(())
                    }
                }
            })
            .await;

            assert!(result.is_err(), "the failure is returned");
            assert_eq!(*tried.lock().unwrap(), ids, "every id is tried");

            assert!(super::mark_all(&ids, |_| async { Ok(()) }).await.is_ok());
        })
    }

    /// The holder read failing after the release: every released file is
    /// marked reported again and the error is returned (the review answers
    /// an error, staff retry). The first read failing releases nothing.
    ///
    /// Controls: the re-mark on a failed second read removed -> the files
    /// stay released; a failed first read taken as "no holders" -> a
    /// second read happens.
    #[test]
    fn a_failed_holder_read_releases_nothing() {
        crate::util::test::rt().block_on(a_failed_holder_read_releases_nothing_case())
    }

    async fn a_failed_holder_read_releases_nothing_case() {
        use std::collections::HashSet;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let harness = TestHarness::new().await;
        let (_, session, reporter) = harness.new_user().await;
        let (_, _, author) = harness.new_user().await;
        let channel = dm(&harness, &reporter, &author).await;
        let message = message_with_files(&harness, &channel, &author, 3, false).await;
        let ids = file_ids(&message);

        let report_id = file_report(&harness, &session.token.to_string(), &message).await;
        assert_eq!(flags(&harness, &ids).await, vec![HELD; 3]);

        // What the route stores before it moves any file
        let mut report = harness.db.fetch_report(&report_id).await.expect("report");
        report.status = v0::ReportStatus::Resolved {
            closed_at: Some(Timestamp::now_utc()),
        };
        harness.db.update_report(&report).await.expect("closed");

        // The first read fails: the error is returned at once, before any
        // release (one read only: a release would need a second read to
        // put the marks back)
        let first_reads = AtomicUsize::new(0);
        let failed = || {
            first_reads.fetch_add(1, Ordering::SeqCst);
            async { Err(revolt_result::create_error!(InternalError)) }
        };
        assert!(
            super::release_report_files_with(&harness.db, &report_id, failed)
                .await
                .is_err()
        );
        assert_eq!(first_reads.load(Ordering::SeqCst), 1, "stopped at once");
        assert_eq!(flags(&harness, &ids).await, vec![HELD; 3]);

        // The first read succeeds and finds no holder, so all three are
        // released; the second fails, so all three are marked again
        let reads = AtomicUsize::new(0);
        let result = super::release_report_files_with(&harness.db, &report_id, || {
            let read = reads.fetch_add(1, Ordering::SeqCst);
            async move {
                if read == 0 {
                    Ok(HashSet::new())
                } else {
                    Err(revolt_result::create_error!(InternalError))
                }
            }
        })
        .await;
        assert!(result.is_err(), "the read error is returned");
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        assert_eq!(
            flags(&harness, &ids).await,
            vec![HELD; 3],
            "every released file is marked again"
        );

        // A retry with the real holders releases them
        assert_eq!(
            super::release_report_files(&harness.db, &report_id)
                .await
                .expect("retry"),
            (3, 0)
        );
        assert_eq!(flags(&harness, &ids).await, vec![RELEASED; 3]);
    }
}
