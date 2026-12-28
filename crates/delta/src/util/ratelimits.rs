use revolt_ratelimits::ratelimiter::RatelimitResolver;
use rocket::{http::Method, Request};

pub struct DeltaRatelimits;

impl<'a> RatelimitResolver<Request<'a>> for DeltaRatelimits {
    fn resolve_bucket<'r>(&self, request: &'r Request<'_>) -> (&'r str, Option<&'r str>) {
        let versioned = request.routed_segment(0) == Some("0.8");
        let (segment, resource, extra) = if versioned {
            (
                request.routed_segment(1),
                request.routed_segment(2),
                request.routed_segment(3),
            )
        } else {
            (
                request.routed_segment(0),
                request.routed_segment(1),
                request.routed_segment(2),
            )
        };

        if let Some(segment) = segment {
            #[allow(clippy::redundant_locals)]
            let resource = resource;

            let method = request.method();
            match (segment, resource, method) {
                // The supporter-badge toggle (PATCH /users/@me/supporter)
                // flips one flag and is not a profile edit, so it must not
                // spend the tight user_edit budget. This arm must sit ABOVE
                // the user_edit arm, which would otherwise swallow it.
                ("users", Some("@me"), Method::Patch) if extra == Some("supporter") => {
                    ("users", None)
                }
                ("users", target, Method::Patch) => ("user_edit", target),
                // Respect wall writes (PUT …/respect, DELETE …/respect/<author>)
                // get their own bucket, keyed per wall — writing is a
                // deliberate, user-paced action, and a spammer must not be
                // able to churn someone else's wall at the generic users
                // rate. This arm must sit ABOVE the ("users", _, _) fallback.
                ("users", target, Method::Put | Method::Delete) if extra == Some("respect") => {
                    ("respect", target)
                }
                ("users", _, _) => {
                    if let Some("default_avatar") = extra {
                        return ("default_avatar", None);
                    }

                    ("users", None)
                }
                ("bots", _, _) => {
                    // Command registration is bounded separately from general
                    // bot management (audit: dedicated bucket).
                    if let Some("commands") = extra {
                        return ("bot_commands", None);
                    }

                    ("bots", None)
                }
                ("channels", Some(id), _) => {
                    // The seat list of a protected channel, read and signed
                    // by its owner's device: one change can take a few
                    // requests, and must not spend the budget typing, acks
                    // and other channel routes share
                    if extra == Some("seats") {
                        return ("protected_seats", Some(id));
                    }

                    // Vote casts / retractions (PUT+DELETE …/polls/<id>/vote)
                    // get their own bucket to stop vote-flip spam amplifying
                    // the count-only WS fan-out.
                    if matches!(request.method(), Method::Put | Method::Delete)
                        && extra == Some("polls")
                    {
                        return ("poll_vote", Some(id));
                    }

                    // Remote control needs TWO buckets, and this arm must
                    // sit ABOVE the POST-only block below: all four routes
                    // collapse onto extra == Some("control"), and PUT
                    // …/control/offers/<id>/respond and DELETE
                    // …/control/<grant_id> never reach that block, so they
                    // would otherwise fall through to the plain channels
                    // bucket. The heartbeat is sharer-driven at a
                    // single-digit-second cadence — sharing one tight
                    // bucket with `offer` would starve it and expire live
                    // grants mid-control.
                    if extra == Some("control") {
                        // The sharer's consent heartbeat, and the DELETE
                        // release, share the GENEROUS bucket. The release
                        // is a teardown — being ratelimited out of ending
                        // a control session is strictly worse than being
                        // ratelimited out of starting one — and a caller
                        // who has just spent the tight bucket on offers is
                        // exactly the caller most likely to need it.
                        if matches!(request.method(), Method::Delete)
                            || (request.method() == Method::Post
                                && request.routed_segment(if versioned { 4 } else { 3 })
                                    == Some("heartbeat"))
                        {
                            return ("remote_control_heartbeat", Some(id));
                        }

                        // POST …/control/request ("ask for a turn") gets its
                        // own bucket, checked BEFORE the offer arm below
                        // swallows every remaining POST. It must not share
                        // `remote_control_offer` (2/10s) in either direction:
                        // a spectator's raised hands must never spend the
                        // SHARER's offer budget mid-rotation, and one asker
                        // re-asking must not be able to drain it either.
                        if request.method() == Method::Post
                            && request.routed_segment(if versioned { 4 } else { 3 })
                                == Some("request")
                        {
                            return ("control_request", Some(id));
                        }

                        // POST …/control/offer and PUT …/respond: deliberate,
                        // user-paced actions, held to the tight bucket.
                        if matches!(request.method(), Method::Post | Method::Put) {
                            return ("remote_control_offer", Some(id));
                        }
                    }

                    // Reserve set/retract (PUT+DELETE …/softres/<id>/reserve)
                    // gets its own bucket to bound reserve-flip WS fan-out.
                    // The trailing literal segment MUST be checked: a bare
                    // method+extra match would drag DELETE …/softres/<id>/lock
                    // (manage-gated unlock) into the tight bucket. (Segment
                    // index shifts by one under the legacy "0.8" prefix.)
                    if matches!(request.method(), Method::Put | Method::Delete)
                        && extra == Some("softres")
                        && request.routed_segment(if versioned { 5 } else { 4 })
                            == Some("reserve")
                    {
                        return ("softres_reserve", Some(id));
                    }

                    // Scheduled-message routes (POST/GET
                    // …/scheduled_messages, DELETE …/scheduled_messages/
                    // <id>) manage a queue rather than creating live
                    // messages — they get their own bucket.
                    if extra == Some("scheduled_messages") {
                        return ("message_schedule", Some(id));
                    }

                    // Soundboard triggers fan audio to the whole call, so bound
                    // them tighter than plain messaging (per user, per channel).
                    if request.method() == Method::Post && extra == Some("soundboard") {
                        return ("soundboard", Some(id));
                    }

                    // Live captions are speech-paced rather than user-paced —
                    // one request per finalized utterance — so they need their
                    // own generous bucket. Sharing `soundboard` (4/10s) would
                    // silently swallow captions the moment anyone spoke in
                    // short sentences.
                    if request.method() == Method::Post && extra == Some("captions") {
                        return ("captions", Some(id));
                    }

                    // Annotation strokes are pointer-paced — the client
                    // coalesces to ≤10 Hz, so a live drawing session runs at
                    // ~100 requests per 10s window and needs its OWN generous
                    // bucket. The consent routes (…/annotations/allow) are
                    // user-paced list management and must NOT share it in
                    // either direction: a drawing helper must not spend the
                    // sharer's revoke budget, and the tight consent bucket
                    // must not swallow mid-stroke sends. Neither may fall
                    // through to the plain channels bucket (20/10s), which a
                    // steady drawing hand would exhaust in two seconds.
                    if extra == Some("annotations") {
                        if request.routed_segment(if versioned { 4 } else { 3 })
                            == Some("allow")
                        {
                            return ("annotations_consent", Some(id));
                        }
                        if request.method() == Method::Post {
                            return ("annotations", Some(id));
                        }
                    }

                    // Watch-together control writes are host-paced but bursty:
                    // a 5 s heartbeat plus seek-scrubbing the client debounces
                    // to ≤4/s is ~40 per 10 s window, well past the plain
                    // channels bucket — a scrubbing host would be 429'd
                    // mid-seek. Own bucket (plan §1.1).
                    if extra == Some("watch") {
                        return ("watch", Some(id));
                    }

                    // The AFK idle beacon (PUT claims, DELETE withdraws) must
                    // not share the plain channels bucket with rc_capable and
                    // the rest (AFK plan Stage 1 I-3): a withdrawal lost to a
                    // 429 leaves an idle claim standing against a member who
                    // is active again, and the sweep would move them. Both
                    // methods, so this sits outside the POST-only block.
                    if extra == Some("afk_idle") {
                        return ("afk_idle", Some(id));
                    }

                    // The owner's release of the uploads under way in a
                    // protected channel (POST …/protected_storage/
                    // release_pending): a write that stops other members'
                    // uploads and charges their daily cap, so a tight
                    // counter of its own, per channel. Checked BEFORE the
                    // meter's arm below, which would take it. Every method,
                    // so a probe of the path never spends the meter's
                    // budget. (Segment index shifts by one under "0.8".)
                    if extra == Some("protected_storage")
                        && request.routed_segment(if versioned { 4 } else { 3 })
                            == Some("release_pending")
                    {
                        return ("protected_storage_release", Some(id));
                    }

                    // The storage meter of a protected channel: a read the
                    // client makes when the meter opens or a file is picked.
                    // Own bucket, so it neither spends nor is starved by the
                    // plain channels bucket; the owner's breakdown
                    // (.../members) shares it. Every method, so a HEAD lands
                    // here too.
                    if extra == Some("protected_storage") {
                        return ("protected_storage", Some(id));
                    }

                    // Following an announcement channel creates a webhook in
                    // the target and fans events to two server topics — bound
                    // it separately (both POST create and DELETE unfollow live
                    // under the `follow` segment). Publishing (crosspost) has
                    // extra == Some("messages") and shares the messaging
                    // bucket, additionally capped by the durable hourly limit
                    // enforced in the route.
                    if extra == Some("follow") {
                        return ("follow", Some(id));
                    }

                    // Message status (PUT …/delivered/<message>, PUT
                    // …/opened/<message>, GET …/status): the delivered report
                    // is sent by every app after each burst of incoming DM
                    // messages and on reconnect, the opened report when the
                    // DM is read, and the status read each time a DM opens.
                    // One counter per channel for all three, so a chatty DM
                    // neither spends nor is starved by the plain channels
                    // bucket that its acks use. Outside the POST-only block
                    // below, which no method here reaches.
                    if matches!(
                        (extra, request.method()),
                        (Some("delivered"), Method::Put)
                            | (Some("opened"), Method::Put)
                            | (Some("status"), Method::Get)
                    ) {
                        return ("dm_status", Some(id));
                    }

                    if request.method() == Method::Post {
                        // Component clicks wake a bot per call — bounded
                        // separately from plain messaging. (Segment index
                        // shifts by one under the legacy "0.8" prefix.)
                        if extra == Some("messages")
                            && request.routed_segment(if versioned { 5 } else { 4 })
                                == Some("interact")
                        {
                            return ("message_interact", Some(id));
                        }

                        // Dice rolls create messages, so they share the
                        // messaging bucket — as do forwards
                        // (POST …/messages/<msg>/forward), which land here
                        // via the "messages" segment so a client cannot
                        // interleave forwards and sends to exceed the
                        // per-channel message rate.
                        if let Some("messages" | "roll") = extra {
                            return ("messaging", Some(id));
                        }

                        // Poll creation creates a message → messaging bucket
                        // (roll precedent). The bulk state fetch
                        // (POST …/polls/fetch — literal at segment 3) and
                        // manual close (POST …/polls/<poll_id>/end — literal
                        // at segment 4) are reads/updates, not message sends
                        // — they fall through to the channels bucket. All
                        // indexes shift by one under the legacy "0.8" prefix.
                        if extra == Some("polls") {
                            let seg3 =
                                request.routed_segment(if versioned { 4 } else { 3 });
                            let seg4 =
                                request.routed_segment(if versioned { 5 } else { 4 });
                            if seg3 != Some("fetch") && seg4 != Some("end") {
                                return ("messaging", Some(id));
                            }
                        }

                        // Sheet creation creates a message → messaging bucket
                        // (poll/roll precedent). Only the BARE create
                        // (POST …/softres, no further segment) is a message
                        // send; the bulk state fetch (POST …/softres/fetch)
                        // and manual lock (POST …/softres/<id>/lock) fall
                        // through to the channels bucket.
                        if extra == Some("softres")
                            && request
                                .routed_segment(if versioned { 4 } else { 3 })
                                .is_none()
                        {
                            return ("messaging", Some(id));
                        }

                        // Thread creation is bounded per parent channel to cap
                        // fan-out abuse.
                        if let Some("threads") = extra {
                            return ("thread_create", Some(id));
                        }

                        // Forum post creation is stricter than plain messaging
                        // (every post fans out a ChannelCreate to the server).
                        if let Some("posts") = extra {
                            return ("forum_post_create", Some(id));
                        }

                        // Command invocations wake a bot per call — bound
                        // the spam separately from plain messaging.
                        if let Some("interactions") = extra {
                            // Autocomplete is KEYSTROKE-paced, not
                            // user-paced, and must not share the invocation
                            // bucket in either direction: typing an argument
                            // would otherwise exhaust the budget and 429 the
                            // command the user was composing. (Segment index
                            // shifts by one under the legacy "0.8" prefix.)
                            if request.routed_segment(if versioned { 4 } else { 3 })
                                == Some("autocomplete")
                            {
                                return ("interaction_autocomplete", Some(id));
                            }

                            return ("interaction_create", Some(id));
                        }
                    }

                    ("channels", Some(id))
                }
                ("interactions", _, _) => {
                    // The bot's side of the same keystroke-paced exchange
                    // gets its OWN bucket, not the asking side's: bot-token
                    // requests carry no session, so they are keyed by IP —
                    // one counter for every user of every bot on that host.
                    // Sized against the asking side's per-user-per-channel
                    // budget times a plausible number of concurrent typists,
                    // which is safe because this side is already bounded by
                    // something stricter than a counter: every request must
                    // present an unused single-use token for an interaction
                    // the server itself created less than a minute earlier.
                    if extra == Some("autocomplete") {
                        return ("interaction_autocomplete_respond", None);
                    }

                    ("interaction_respond", None)
                }
                // Public unauthenticated directory (identity falls back to
                // IP for sessionless requests) — dedicated bucket so a burst
                // against /discover can't starve the shared "any" bucket.
                ("discover", _, _) => ("discover", None),
                // The audit-log read (GET /servers/<id>/audit_log) is a
                // paginated moderator read, not a server mutation, so it must
                // not spend the tight `servers` budget (5) that guards edits,
                // bans and role changes. Keyed per server. GET only: any other
                // method on the path falls through to the servers bucket. This
                // arm must sit ABOVE the ("servers", Some(id), _) arm, which
                // would otherwise swallow it.
                ("servers", Some(id), Method::Get) if extra == Some("audit_log") => {
                    ("audit_log", Some(id))
                }
                // The routes of a Protected server, keyed per server like the
                // rest. They must sit ABOVE the ("servers", Some(id), _) arm:
                // its 5 guard kicks and bans, which must keep working while
                // seats and channels change
                ("servers", Some(id), _) if extra == Some("protected_state") => {
                    ("protected_state", Some(id))
                }
                ("servers", Some(id), _)
                    if matches!(extra, Some("protected_members" | "protected_channels")) =>
                {
                    ("protected_server", Some(id))
                }
                ("servers", Some(id), _) if extra == Some("seat_request") => {
                    ("seat_request", Some(id))
                }
                ("servers", Some(id), _) => ("servers", Some(id)),
                // Passkey ceremonies and passkey management (/auth/passkey/*)
                // get one counter of their own, so a burst of them neither
                // spends nor is starved by the login and MFA budget in
                // "auth". Sign-in (login/start, login/finish) carries no
                // session and is keyed by address, as password login is.
                // Every method, DELETE included: removing a passkey must not
                // ride the generous auth_delete counter. This arm must sit
                // ABOVE the ("auth", _, _) arm, which would otherwise swallow
                // it.
                ("auth", Some("passkey"), _) => ("passkey", None),
                // Guest creation and the guest upgrade (/auth/guest,
                // /auth/guest/upgrade/*) get one counter of their own, well
                // below the login and MFA budget in "auth": a visitor
                // creates one guest, and a guest upgrades once. Creation
                // carries no session and is keyed by address; the upgrade is
                // keyed by the guest's session. This is not what bounds
                // guest creation (a caller with many sessions has many
                // counters): the caps in Redis do that (`util/guest.rs`).
                // Every method. This arm must sit ABOVE the ("auth", _, _)
                // arm, which would otherwise swallow it.
                ("auth", Some("guest"), _) => ("guest", None),
                ("auth", _, _) => {
                    if request.method() == Method::Delete {
                        ("auth_delete", None)
                    } else {
                        ("auth", None)
                    }
                }
                ("swagger", _, _) => ("swagger", None),
                ("safety", Some("report"), _) => ("safety_report", Some("report")),
                ("safety", _, _) => ("safety", None),
                // The public Take It Down form, status lookup and add-info
                // box. Sessionless, so keyed by address; one counter for all
                // three, so a script cannot spread a burst across them. It
                // only slows one address: the route itself never refuses a
                // request for volume.
                ("takedown", _, _) => ("takedown", None),
                // The Take It Down reviewer routes get their own counter, so
                // a reviewer working the queue neither spends nor is starved
                // by the shared "any" bucket. Other /admin routes stay there.
                ("admin", Some("takedown"), _) => ("admin_takedown", None),
                // Bundle fetches are keyed by target user: probing one
                // user's keys can't be amortised across targets
                ("e2ee", Some("keys"), Method::Get) => ("e2ee_fetch_keys", extra),
                // Signed device listings get their own bucket, sized for the
                // bursts a client legitimately produces rather than for a
                // user-paced action. A session reads its OWN listing twice
                // on every connect (post-claim reconcile + one-time-key
                // replenish), once more per own-device event, once per DM
                // opened, and a media call reconciles every roster user on
                // establish, on each join request it admits and on each
                // Welcome/Add it processes. A fresh enrollment fans its own
                // DeviceCreate back at the enrolling session on top of all
                // that. Sharing the 10-per-window `e2ee` bucket with the key
                // publish and backup routes let a fresh enrollment answer 429
                // to the reconcile that pins a peer's leaf (observed live
                // 2026-09-06), and a failed reconcile is swallowed on the
                // call plane: the peer stays unverifiable and the admit is
                // refused. The listing is a cheap eligibility-gated read, so
                // headroom costs nothing.
                ("e2ee", Some("devices"), Method::Get) => ("e2ee_devices", None),
                // Encrypted controls (POST /e2ee/messages/control: message
                // status receipts, delete for everyone) are sent by the app
                // on its own, one per conversation per burst, so they get a
                // counter of their own: a reconnect that acknowledges many
                // conversations must not spend the budget of typed messages,
                // and typing must not starve the receipts. The bucket is
                // chosen from the path before the body is read, which is why
                // controls have a route of their own. This arm must sit ABOVE
                // the e2ee_messages arm, which would otherwise swallow it.
                ("e2ee", Some("messages"), Method::Post) if extra == Some("control") => {
                    ("e2ee_controls", None)
                }
                ("e2ee", Some("messages"), Method::Post) => ("e2ee_messages", None),
                // The MFA-gated key-backup RESTORE fetch (`GET /e2ee/backup`)
                // gets a tight dedicated bucket — it is rare. The metadata
                // `GET /e2ee/backup/status` (settings-card/nag poller) uses the
                // normal e2ee bucket (LOW-4).
                ("e2ee", Some("backup"), Method::Get) => {
                    if extra == Some("status") {
                        ("e2ee", None)
                    } else {
                        ("e2ee_backup_get", None)
                    }
                }
                // The device ledger. Each of its three routes has a counter
                // of its own, so none of them spends or is starved by the
                // 10-per-window `e2ee` bucket of the key publish and backup
                // routes, or by one another. The bucket is chosen from the
                // path and the method before the body is read, which is why
                // the batch read has a path of its own (`device_ledgers`,
                // plural). Whole segments are compared, so neither spelling
                // matches the other. Everything else on these paths (a GET
                // that names no user, a PUT that names one, any other
                // method) falls through to the `e2ee` arm, so these arms
                // must sit ABOVE it.
                //
                // Storing a statement (PUT /e2ee/device_ledger).
                ("e2ee", Some("device_ledger"), Method::Put) if extra.is_none() => {
                    ("e2ee_device_ledger_put", None)
                }
                // One user's ledger (GET /e2ee/device_ledger/<user>). One
                // counter for every user read, as for the device listing.
                ("e2ee", Some("device_ledger"), Method::Get) if extra.is_some() => {
                    ("e2ee_device_ledger_get", None)
                }
                // Many users' ledgers in one request (POST
                // /e2ee/device_ledgers/fetch).
                ("e2ee", Some("device_ledgers"), Method::Post) if extra == Some("fetch") => {
                    ("e2ee_device_ledgers_fetch", None)
                }
                ("e2ee", _, _) => ("e2ee", None),
                // The MLS delivery service used to fall through to the shared
                // `any` bucket (20 per window), competing with every unmapped
                // startup route (sync, push, onboard, invites, custom). A
                // two-party call bring-up alone is an open-group probe, a
                // group create, a join intent re-broadcast every 10 s, a
                // KeyPackage claim, one or two commits and the startup
                // KeyPackage publish; a churny three-party call with rejoins
                // doubles that. Own bucket so a call cannot be 429'd into a
                // wedge by unrelated traffic in the same window, and vice
                // versa. Per-target claim budgets, the join-intent slowmode
                // and the ctl burst cap bound abuse of the individual routes
                // independently of this counter.
                //
                // The routes of one group and of one channel are keyed by
                // that id, as /channels/<id> is, so the work of one group
                // never spends the budget of another: a call has a group of
                // its own. Claims name their group only in the body, so all
                // of them share one larger bucket. What names no id (group
                // create, KeyPackage publish) stays on "mls".
                ("mls", Some("groups"), _) if extra.is_some() => ("mls_groups", extra),
                ("mls", Some("channels"), _) if extra.is_some() => ("mls_channels", extra),
                ("mls", Some("key_packages"), _) if extra == Some("claim") => ("mls_claim", None),
                ("mls", _, _) => ("mls", None),
                // Event creation (keyed per server) and invites (keyed per event) get
                // tight dedicated buckets — invites fan out to notifications in slice D.
                ("events", Some("server"), Method::Post) => ("events_create", extra),
                ("events", Some("event"), Method::Post) => ("events_invite", extra),
                // The caller's cross-server upcoming list (GET /events/@me/upcoming)
                // scans every server the caller is in, so it gets a tighter bucket of
                // its own and never spends the per-server reads' budget. This arm
                // must sit ABOVE the ("events", _, _) fallback. HEAD is included
                // because Rocket answers an unmatched HEAD with the GET handler.
                ("events", Some("@me"), Method::Get | Method::Head) => ("events_me", None),
                ("events", _, _) => ("events", None),
                // GIF picker proxy — search fires per keystroke, so give it
                // headroom above the shared "any" bucket (server-side caching
                // keeps the upstream provider quota safe regardless).
                ("gifs", _, _) => ("gifs", None),
                // Starting an import kicks off a whole server build — keep it
                // tight. Job polling is only a reconnect fallback (progress
                // normally arrives over the WebSocket) so it stays modest too.
                // Every import POST, whatever the source segment, spends the
                // tight bucket: POST /import/<source>/server for every source,
                // plus the Discord template and sticker starts. GETs (job
                // polling, the ownership-challenge code) stay on `import`.
                ("import", Some(_), Method::Post) => ("import_start", None),
                ("import", _, _) => ("import", None),
                // Static loot-catalog reads (cheap, client-cached for a day)
                // get headroom above the shared "any" bucket. The sheet and
                // reserve routes are channel-scoped and are bounded by the
                // channels/messaging buckets plus the softres_reserve arm
                // above.
                ("softres", _, _) => ("softres_catalog", None),
                // Ko-fi's payment webhook and the privileged donation tools.
                // The webhook carries no session, so it is keyed by the
                // sender's address: deliveries from one Ko-fi server share a
                // counter, which must not compete with the unmapped startup
                // routes in the shared "any" bucket.
                ("kofi", _, _) => ("kofi", None),
                // Public referral-code lookups (sessionless callers are keyed
                // by IP). The code space is small, so the bucket is tight
                // and deliberately NOT keyed per code: walking codes must
                // spend one counter.
                ("referrals", _, _) => ("referrals", None),
                // Game lookups (GET /lookup/games) each may spend the shared
                // upstream `interactive` budget (Steam store, Blizzard), so
                // they get a tight bucket of their own instead of the shared
                // "any" one. Not keyed per source or query: switching either
                // must spend one counter. The route also enforces 5 per 30 s
                // per user, which this fixed 10 s window cannot express.
                ("lookup", _, _) => ("lookup", None),
                // Stripe's payment webhook carries no session, so it is keyed
                // by the sender's address: deliveries from one Stripe server
                // share a counter that neither buyers nor the unmapped
                // startup routes in "any" can spend.
                ("payments", Some("stripe"), _) => ("payments_webhook", None),
                // The public sale counter is cheap and polled by the Cipher
                // page, sessionless or not, so it must not spend the tight
                // checkout budget. Sessionless callers are keyed by IP.
                ("payments", Some("cipher"), _) if extra == Some("stats") => {
                    ("payments_stats", None)
                }
                // The buyer's own standing, keyed per session. The Cipher
                // settings page polls it while a checkout settles, so it
                // must neither spend nor be starved by the tight checkout
                // budget. A plain database read; it never calls Stripe.
                ("payments", Some("cipher"), _) if extra == Some("@me") => ("payments_me", None),
                // The Prot wallet (GET /payments/prot/@me) is the same kind of
                // read, polled the same way while a pack checkout settles. It
                // shares the payments_me counter; checkout falls through to
                // "payments" below.
                ("payments", Some("prot"), _) if extra == Some("@me") => ("payments_me", None),
                // In-app purchase verify (POST /payments/prot/store/verify): the app replays every
                // unfinished store transaction at launch, so it gets its own counter. The 4th segment
                // tells it from the intent (POST …/store/intent), which stays on the tight "payments" budget.
                ("payments", Some("prot"), _)
                    if extra == Some("store")
                        && request.routed_segment(if versioned { 4 } else { 3 })
                            == Some("verify") =>
                {
                    ("payments_store", None)
                }
                // App Store Server Notifications carry no session: keyed by the sender's address, like the
                // Stripe webhook, so neither buyers nor "any" can spend it.
                ("payments", Some("apple"), _) => ("payments_apple_webhook", None),
                // Checkout, keyed per session. It creates a Stripe session,
                // so the budget is tight; the engine's one live Pending
                // order per user bounds a user with many sessions
                // independently of this counter.
                ("payments", _, _) => ("payments", None),
                // Prot tank and goal writes (contribute, pledge, withdraw,
                // goals, tier, contributor prefs) move Prot or open and
                // close goals, so they share one tight counter keyed per
                // session, NOT per channel or goal: spreading writes across
                // tanks must spend the same budget. Reads (the tank, goals)
                // stay on "any". The admin routes sit under /admin and the
                // wallet under /payments, so neither reaches this arm.
                ("prot", _, method) if method != Method::Get => ("prot_write", None),
                // Sloga TV. Pairing gets the tight one: starting, polling and
                // deciding a pairing all count together. A TV and a home
                // server carry no session, so both are keyed by address, and
                // a household's devices share what they poll with.
                ("tv", Some("pair"), _) => ("tv_pair", None),
                ("tv", Some("device"), _) => ("tv_device", None),
                ("tv", Some("home"), _) => ("tv_home", None),
                ("tv", _, _) => ("tv", None),
                _ => ("any", None),
            }
        } else {
            ("any", None)
        }
    }

    fn resolve_bucket_limit(&self, bucket: &str) -> u32 {
        match bucket {
            "user_edit" => 2,
            "users" => 20,
            "bots" => 10,
            "messaging" => 10,
            "channels" => 15,
            "servers" => 5,
            "auth" => 15,
            "auth_delete" => 255,
            // Passkeys: sized like "auth". A ceremony is two requests (start,
            // finish), and the settings page adds a list read or two, so 15
            // is ample for a person. Named here so it never falls to the
            // default below.
            "passkey" => 15,
            // Guests: one creation, or a code request and a code or two. 5
            // leaves room for a retry after a refused name or a mistyped
            // code. Named here so it never falls to the default below.
            "guest" => 5,
            "default_avatar" => 255,
            "swagger" => 100,
            "safety" => 15,
            "safety_report" => 3,
            "gifs" => 30,
            "import_start" => 5,
            "import" => 30,
            "e2ee_fetch_keys" => 10,
            "e2ee_messages" => 30,
            // Encrypted controls, per caller. Receipts are merged per
            // conversation (delivered 1.5 s after the last incoming message,
            // opened when the chat is read), so a steady conversation sends
            // well under one a second. The burst is a reconnect: the queued
            // backlog drains and each conversation with new messages sends
            // one delivered receipt, then an opened one as the user reads.
            // 60 covers that for 60 conversations in one window, twice the
            // typed-message budget. A control refused here is not re-posted:
            // the app rebuilds and sends a fresh one later (the next receipt,
            // or its reconnect resend), never the same bytes again, which the
            // peer could not decrypt. So a larger burst only delays receipts.
            // Each control is at most MAX_CONTROL_CIPHERTEXT_LENGTH per
            // envelope, a quarter of a message, so the bytes a sender can
            // queue per window stay below the typed-message bucket's.
            "e2ee_controls" => 60,
            "e2ee_backup_get" => 3,
            "e2ee" => 10,
            // Device listings: see the resolver. The admitter's roster
            // reconcile fetches EVERY distinct non-self user in the SFU
            // roster on every join request, not just the joiner, so a
            // ten-member call whose members all arrive inside one window
            // costs the lowest-leaf admitter 1+2+...+9 = 45 listings, plus
            // its two own-listing reads on connect, the DeviceCreate echo of
            // a fresh enrollment, one leaf-verify reconcile per Welcome/Add
            // that arrives unpinned (<= 9) and a 5 s admit re-drive that
            // repeats the roster fetch (<= 9): about 66. The previous 30
            // covered a three-party call and 429'd a five-party one. 120
            // leaves ~1.8x headroom; the read is cheap, eligibility-gated
            // and keyed per session.
            //
            // Together with the MLS bucket below this covers about TWELVE
            // members all arriving inside one 10 s window; the listing
            // bucket binds first (a fourteen-member burst is ~120
            // listings, the MLS bucket only runs out near twenty). The
            // roster ceiling is MAX_MLS_GROUP_MEMBERS = 100 and the video
            // cap 30, so a larger call is possible and past the covered
            // size it degrades VISIBLY, never silently: the admit whose
            // listing was refused aborts as `listing_unavailable`, the
            // roster reconcile reports that joiner non-enrolled, and the
            // client shows the mixed-call banner with publishing paused
            // until the 5 s admit re-drive lands in a later window.
            "e2ee_devices" => 120,
            // Device ledger: see the resolver. A statement is stored when an
            // account's devices change, which is a person's action, so the
            // write is sized like the plain `e2ee` bucket: room to send it
            // again after a refused write, and a bound on a script.
            "e2ee_device_ledger_put" => 10,
            // One user's ledger per request, so an app that reads the
            // ledger of every member of a large conversation one by one
            // makes as many requests as it makes device listing reads: the
            // same size as `e2ee_devices`.
            "e2ee_device_ledger_get" => 120,
            // The batch read names many users in one request and a long
            // answer is continued with further requests, so a few calls
            // cover a large conversation. Its answers are the largest of
            // the three, hence the smaller count. Named here so it does not
            // depend on the default below, which happens to be the same.
            "e2ee_device_ledgers_fetch" => 20,
            // MLS delivery service: see the resolver. The busiest member of
            // a ten-member bring-up is the lowest-leaf admitter: probe +
            // create + KeyPackage publish (3), then a claim and a commit per
            // joiner (18), plus a rebase resubmit for every arbitration it
            // loses (<= 9) — about 30 inside one window when everyone
            // arrives at once, which the previous 30 had no headroom over.
            // 60 leaves 2x; the per-target claim budget, the join-intent
            // slowmode and the ctl burst cap still bound each route. That
            // was one counter for everything; each part of it keeps at
            // least the 60 the whole had, claims twice that because one
            // counter covers the claims of every group.
            "mls" => 60,
            "mls_groups" => 60,
            "mls_channels" => 60,
            "mls_claim" => 120,
            "events_create" => 10,
            "events_invite" => 5,
            "events" => 30,
            // The cross-server upcoming list: Home asks once per load, and
            // each request scans every server the caller is in.
            "events_me" => 10,
            "thread_create" => 5,
            "forum_post_create" => 5,
            "interaction_create" => 10,
            // Asking side, keyed per user per channel. The client debounces
            // to ~3/s, so a continuously typing hand is about 30 per 10s
            // window; 40 leaves headroom for a burst without letting a
            // hostile client hammer a bot on every character.
            "interaction_autocomplete" => 40,
            // Answering side, keyed per HOST (bot tokens carry no session).
            // One counter serves every concurrent typist of every bot on the
            // box, so the asking side's 40 would starve a popular bot at two
            // simultaneous users. Generous by design — see the resolver.
            "interaction_autocomplete_respond" => 250,
            "poll_vote" => 10,
            "softres_reserve" => 10,
            "message_schedule" => 10,
            "soundboard" => 4,
            // One request per FINALIZED utterance (interims never leave the
            // speaker's screen). Rapid short utterances — "yes", "right",
            // "okay" — can finalize about once a second, and the bucket window
            // is 10s, so this leaves roughly 3x headroom over natural speech
            // while still bounding a hostile client.
            "captions" => 30,
            // Annotation stroke batches. The client coalesces pointer
            // samples to ≤10 Hz, so a continuous drawing hand is exactly
            // 100 per 10s window — 180 leaves ~1.8x headroom so a burst or
            // a late coalescing tick never tears a visible gap mid-stroke
            // (plan §2.3: 100 would have ZERO headroom), while still
            // bounding a hostile client to well under fan-out-melting rates.
            "annotations" => 180,
            // Consent list management (allow/revoke/fetch): user-paced,
            // and the revoke is a safety action — the bucket must never be
            // small enough to lock a sharer out of clearing consent.
            "annotations_consent" => 10,
            // Watch-together: heartbeat (2/10s) + scrub bursts (≤4/s,
            // client-debounced) + the occasional GET/DELETE. 60 leaves ~1.5x
            // headroom over a continuous scrub; fan-out is one small event
            // per call member per write, so a hostile host is bounded.
            "watch" => 60,
            // AFK idle beacon: one claim or refresh a minute while idle, and
            // a withdrawal (plus up to three retries) when activity returns.
            // 10 per window is far above that and still bounds a script.
            "afk_idle" => 10,
            // Storage meter: once per opened meter or picked file, and after
            // a refusal. 10 is ample for a person.
            "protected_storage" => 10,
            // Seat lists: the routes were part of "channels" (15) before
            "protected_seats" => 60,
            // A Protected server: the snapshot apps read it from, the
            // changes its owner makes, and a person asking for a seat, which
            // is once a day
            "protected_state" => 30,
            "protected_server" => 20,
            "seat_request" => 5,
            // The owner's release of the uploads under way: one click, and
            // one retry
            "protected_storage_release" => 2,
            // Message status, per channel: the app sends one delivered report
            // per burst (1.5 s trailing) and reads the status when the DM
            // opens, so 20 per window is several times a fast conversation.
            // Each accepted report can publish one event to the other person,
            // so this also caps that fan-out.
            "dm_status" => 20,
            // Offer + respond are deliberate, user-paced actions.
            "remote_control_offer" => 2,
            // "Ask for a turn": user-paced, and request spam at a streamer
            // is the obvious abuse of a social feature. 3 in the window
            // allows a legitimate re-ask after a missed one without letting
            // a heckler keep the sharer's request list churning.
            "control_request" => 3,
            // Heartbeat + release. The heartbeat is SHARER-driven consent
            // re-assertion on a single-digit-second TTL and the bucket
            // window is 10s, so this must comfortably exceed the send rate
            // or grants would expire mid-control on a ratelimit rather
            // than on lost consent.
            "remote_control_heartbeat" => 30,
            "follow" => 2,
            // Respect wall writes: user-paced (write or edit one entry,
            // occasionally curate). 5 per 10s window is generous for a human
            // and bounding for a script.
            "respect" => 5,
            "discover" => 20,
            "interaction_respond" => 30,
            "message_interact" => 20,
            "bot_commands" => 10,
            "softres_catalog" => 20,
            // One delivery per payment plus Ko-fi's retries after a failed
            // one. 60 leaves room for a retry burst after an outage.
            "kofi" => 60,
            // The client checks a code once the field is complete, so 10 is
            // ample for a human. It only slows a script walking the code
            // space from one address; it does not bound a distributed one.
            "referrals" => 10,
            // Audit-log pages: a moderator paging back through history or
            // flipping filters. 10 per window is ample for a human and keeps
            // a script from hammering the indexed fetch.
            "audit_log" => 10,
            // Game lookups: a user picking a game types a query and maybe
            // refines it once or twice. The plan's limit is 5 per 30 s; the
            // fairing's window is a fixed 10 s for every bucket, so this
            // allows a burst of 5 and the route's own per-user 30 s window
            // holds the rest of the contract.
            "lookup" => 5,
            // Checkout: a buyer clicks once. 3 per window is ample for a
            // human and keeps a script from minting checkout sessions.
            "payments" => 3,
            // The buyer's standing, polled every few seconds while a
            // checkout settles (and on page load)
            "payments_me" => 10,
            // One delivery per Stripe event plus Stripe's retries after a
            // failed one. 60 leaves room for a retry burst after an outage.
            "payments_webhook" => 60,
            // Public sale counter: responses carry `max-age=30`, so a page
            // left open costs about one request per 30 s.
            "payments_stats" => 20,
            // Prot tank and goal writes: a pledge, a hide-name toggle and one
            // retry fit one window. The plan's 10 per 60 s can't be expressed
            // in the fixed 10 s window; 3 per window (the checkout precedent)
            // caps a script at 18 per minute.
            "prot_write" => 3,
            // In-app purchase verify: the app replays each unfinished store
            // transaction at launch and on every transaction update, so a
            // buyer with a small backlog needs more than checkout's 3
            "payments_store" => 10,
            // One delivery per App Store notification plus Apple's retries
            // after a failed one, as the Stripe webhook
            "payments_apple_webhook" => 60,
            // Take It Down, per address: a person files once and checks the
            // status now and then. 10 leaves room for a retry or two.
            "takedown" => 10,
            // Take It Down reviewers: the queue, a request's detail and an
            // action or two per request
            "admin_takedown" => 30,
            // Sloga TV: the app; pairing; TVs; home servers. The counters in
            // `util/tv.rs` are what bound guessing a code
            "tv" => 20,
            "tv_pair" => 10,
            "tv_device" => 30,
            "tv_home" => 30,
            _ => 20,
        }
    }
}

#[cfg(test)]
mod tests {
    //! Bucket resolution for the E2EE, MLS, Ko-fi, referral and user-edit
    //! routes, driven through the real fairing on a database-free Rocket: no
    //! session header, so the guard keys on the (empty) client address, and
    //! the limits are read back from the `X-RateLimit-*` headers the fairing
    //! stamps. The resolver runs in `on_request`, BEFORE routing, so
    //! `routed_segment` counts from the path root exactly as it does in the
    //! service.
    use super::DeltaRatelimits;
    use revolt_ratelimits::rocket::{RatelimitFairing, RatelimitStorage};
    use rocket::http::Status;
    use rocket::local::blocking::{Client, LocalResponse};

    #[rocket::get("/devices/<_target>")]
    fn devices(_target: &str) -> &'static str {
        "[]"
    }

    #[rocket::put("/keys")]
    fn keys() -> &'static str {
        "{}"
    }

    #[rocket::get("/backup/status")]
    fn backup_status() -> &'static str {
        "{}"
    }

    #[rocket::post("/groups/<_group>/join_intent")]
    fn join_intent(_group: &str) -> &'static str {
        "{}"
    }

    #[rocket::put("/key_packages")]
    fn key_packages() -> &'static str {
        "{}"
    }

    #[rocket::get("/settings")]
    fn sync_settings() -> &'static str {
        "{}"
    }

    #[rocket::post("/webhook")]
    fn kofi_webhook() {}

    #[rocket::get("/codes/<_code>")]
    fn referral_code(_code: &str) {}

    #[rocket::patch("/<_target>")]
    fn edit_user(_target: &str) {}

    #[rocket::patch("/@me/supporter")]
    fn edit_supporter() {}

    #[rocket::post("/cipher/checkout")]
    fn cipher_checkout() {}

    #[rocket::get("/cipher/@me")]
    fn cipher_me() {}

    #[rocket::get("/cipher/stats")]
    fn cipher_stats() {}

    #[rocket::post("/stripe/webhook")]
    fn stripe_webhook() {}

    fn client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount("/e2ee", rocket::routes![devices, keys, backup_status])
            .mount("/mls", rocket::routes![join_intent, key_packages])
            .mount("/sync", rocket::routes![sync_settings])
            .mount("/kofi", rocket::routes![kofi_webhook])
            .mount("/referrals", rocket::routes![referral_code])
            .mount("/users", rocket::routes![edit_user, edit_supporter])
            .mount(
                "/payments",
                rocket::routes![cipher_checkout, cipher_me, cipher_stats, stripe_webhook],
            );
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    #[rocket::put("/<_id>/afk_idle")]
    fn afk_idle_put(_id: &str) -> &'static str {
        ""
    }

    #[rocket::delete("/<_id>/afk_idle")]
    fn afk_idle_delete(_id: &str) -> &'static str {
        ""
    }

    #[rocket::put("/<_id>/rc_capable")]
    fn rc_capable_put(_id: &str) -> &'static str {
        ""
    }

    #[rocket::get("/<_id>/protected_storage")]
    fn protected_storage_get(_id: &str) -> &'static str {
        ""
    }

    #[rocket::post("/<_id>/protected_storage/release_pending")]
    fn protected_storage_release(_id: &str) -> &'static str {
        ""
    }

    /// The channel routes, on the same database-free Rocket as `client()`.
    fn channels_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount(
                "/channels",
                rocket::routes![
                    afk_idle_put,
                    afk_idle_delete,
                    rc_capable_put,
                    protected_storage_get,
                    protected_storage_release
                ],
            );
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    fn limit(response: &LocalResponse<'_>) -> u32 {
        response
            .headers()
            .get_one("X-RateLimit-Limit")
            .expect("the fairing stamps a limit")
            .parse()
            .expect("numeric limit")
    }

    fn bucket(response: &LocalResponse<'_>) -> String {
        response
            .headers()
            .get_one("X-RateLimit-Bucket")
            .expect("the fairing stamps a bucket key")
            .to_string()
    }

    #[test]
    fn device_listings_have_their_own_generous_bucket() {
        let client = client();
        let devices = client.get("/e2ee/devices/01ABC").dispatch();
        assert_eq!(devices.status(), Status::Ok);
        assert_eq!(limit(&devices), 120);

        let keys = client.put("/e2ee/keys").dispatch();
        assert_eq!(limit(&keys), 10);
        assert_ne!(
            bucket(&devices),
            bucket(&keys),
            "a listing read must not spend the key-publish budget"
        );

        let status = client.get("/e2ee/backup/status").dispatch();
        assert_eq!(
            bucket(&status),
            bucket(&keys),
            "backup status stays on the plain e2ee bucket"
        );
    }

    #[test]
    fn device_listings_for_different_users_share_one_counter() {
        let client = client();
        let a = client.get("/e2ee/devices/01AAA").dispatch();
        let b = client.get("/e2ee/devices/01BBB").dispatch();
        assert_eq!(bucket(&a), bucket(&b));
    }

    #[test]
    fn mls_routes_leave_the_shared_any_bucket() {
        let client = client();
        let intent = client.post("/mls/groups/01GRP/join_intent").dispatch();
        assert_eq!(intent.status(), Status::Ok);
        assert_eq!(limit(&intent), 60);

        // Nothing here names a group, so it spends no group's budget
        let packages = client.put("/mls/key_packages").dispatch();
        assert_eq!(limit(&packages), 60);
        assert_ne!(bucket(&packages), bucket(&intent));

        let any = client.get("/sync/settings").dispatch();
        assert_eq!(limit(&any), 20);
        assert_ne!(
            bucket(&any),
            bucket(&intent),
            "unmapped startup traffic must not compete with the call bring-up"
        );
    }

    #[test]
    fn exhausting_device_listings_leaves_key_publish_untouched() {
        let client = client();
        for _ in 0..120 {
            assert_eq!(
                client.get("/e2ee/devices/01ABC").dispatch().status(),
                Status::Ok
            );
        }
        let limited = client.get("/e2ee/devices/01ABC").dispatch();
        assert_eq!(limited.status(), Status::TooManyRequests);

        let keys = client.put("/e2ee/keys").dispatch();
        assert_eq!(keys.status(), Status::Ok);
        assert_eq!(
            keys.headers().get_one("X-RateLimit-Remaining"),
            Some("9"),
            "the e2ee bucket has spent exactly this one request"
        );
    }

    #[test]
    fn a_ten_member_bring_up_fits_one_window() {
        // The sizing math from `resolve_bucket_limit`: the lowest-leaf
        // admitter of a ten-member call reads about 66 device listings and
        // makes about 30 delivery-service calls inside one window. Every one
        // of them must answer 200, with headroom left in both buckets.
        let client = client();
        for _ in 0..66 {
            assert_eq!(
                client.get("/e2ee/devices/01ABC").dispatch().status(),
                Status::Ok
            );
        }
        for _ in 0..30 {
            assert_eq!(
                client
                    .post("/mls/groups/01GRP/join_intent")
                    .dispatch()
                    .status(),
                Status::Ok
            );
        }

        let devices = client.get("/e2ee/devices/01ABC").dispatch();
        assert_eq!(devices.status(), Status::Ok);
        assert_eq!(
            devices.headers().get_one("X-RateLimit-Remaining"),
            Some("53"),
            "67 of 120 listings spent"
        );
        let intent = client.post("/mls/groups/01GRP/join_intent").dispatch();
        assert_eq!(intent.status(), Status::Ok);
        assert_eq!(
            intent.headers().get_one("X-RateLimit-Remaining"),
            Some("29"),
            "31 of the group's 60 calls spent"
        );
        let packages = client.put("/mls/key_packages").dispatch();
        assert_eq!(packages.status(), Status::Ok);
        assert_eq!(
            packages.headers().get_one("X-RateLimit-Remaining"),
            Some("59"),
            "and none of the budget of the routes that name no group"
        );
    }

    /// Where every MLS route is counted: per group, per channel, claims on
    /// their own, the rest together. The 0.8 prefix resolves the same.
    ///
    /// Controls: moving the plain `mls` arm above the others; dropping the
    /// id from a key.
    #[test]
    fn mls_routes_are_counted_per_group_and_channel() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = client();
        for prefix in ["", "/0.8"] {
            for route in [
                "join_intent",
                "commits",
                "messages",
                "welcome",
                "history_links",
            ] {
                let path = format!("{prefix}/mls/groups/01GRP/{route}");
                for request in [
                    client.get(path.as_str()),
                    client.post(path.as_str()),
                    client.put(path.as_str()),
                ] {
                    assert_eq!(
                        DeltaRatelimits.resolve_bucket(&*request),
                        ("mls_groups", Some("01GRP")),
                        "{path}"
                    );
                }
            }
            for route in ["open_group", "text_group"] {
                let path = format!("{prefix}/mls/channels/01CHN/{route}");
                assert_eq!(
                    DeltaRatelimits.resolve_bucket(&*client.get(path.as_str())),
                    ("mls_channels", Some("01CHN")),
                    "{path}"
                );
            }
            assert_eq!(
                DeltaRatelimits
                    .resolve_bucket(&*client.post(format!("{prefix}/mls/key_packages/claim"))),
                ("mls_claim", None)
            );
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.put(format!("{prefix}/mls/key_packages"))),
                ("mls", None)
            );
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.post(format!("{prefix}/mls/groups"))),
                ("mls", None)
            );
        }

        for (name, expected) in [
            ("mls", 60),
            ("mls_groups", 60),
            ("mls_channels", 60),
            ("mls_claim", 120),
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket_limit(name),
                expected,
                "{name}"
            );
        }
    }

    /// One group used up leaves the group of a call, the claims and the
    /// other MLS routes untouched.
    ///
    /// Control: `("mls", _, _) => ("mls", None)` for everything, as before.
    #[test]
    fn one_group_never_starves_another() {
        let client = client();
        for _ in 0..60 {
            assert_eq!(
                client
                    .post("/mls/groups/01TEXT/join_intent")
                    .dispatch()
                    .status(),
                Status::Ok
            );
        }
        assert_eq!(
            client
                .post("/mls/groups/01TEXT/join_intent")
                .dispatch()
                .status(),
            Status::TooManyRequests
        );

        let call = client.post("/mls/groups/01CALL/join_intent").dispatch();
        assert_eq!(call.status(), Status::Ok);
        assert_eq!(call.headers().get_one("X-RateLimit-Remaining"), Some("59"));
        // Not mounted here: the fairing has counted it by the time it 404s
        let claim = client.post("/mls/key_packages/claim").dispatch();
        assert_ne!(claim.status(), Status::TooManyRequests);
        assert_eq!(limit(&claim), 120);
        assert_eq!(
            client.put("/mls/key_packages").dispatch().status(),
            Status::Ok
        );
    }

    /// Seat lists are counted per channel in their own bucket, for the read
    /// and the write; the other channel routes keep theirs.
    ///
    /// Control: dropping the arm answers `channels`, which has 15.
    #[test]
    fn seat_lists_have_their_own_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = channels_client();
        for prefix in ["", "/0.8"] {
            let path = format!("{prefix}/channels/01CHN/seats");
            for request in [client.get(path.as_str()), client.put(path.as_str())] {
                assert_eq!(
                    DeltaRatelimits.resolve_bucket(&*request),
                    ("protected_seats", Some("01CHN")),
                    "{path}"
                );
            }
        }
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("protected_seats"), 60);
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("channels"), 15);
        assert_eq!(
            DeltaRatelimits.resolve_bucket(&*client.put("/channels/01CHN/rc_capable")),
            ("channels", Some("01CHN"))
        );
    }

    /// AFK plan Stage 1 I-3: the idle beacon's PUT and DELETE resolve to the
    /// `afk_idle` bucket, never `channels`, so a client that has spent the
    /// channels bucket can still withdraw its idle claim.
    #[test]
    fn afk_idle_beacon_has_its_own_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = channels_client();

        // The resolver itself, before routing, exactly as `on_request` runs it.
        for request in [
            client.put("/channels/01CHN/afk_idle"),
            client.delete("/channels/01CHN/afk_idle"),
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                ("afk_idle", Some("01CHN"))
            );
        }
        assert_eq!(
            DeltaRatelimits.resolve_bucket(&*client.put("/channels/01CHN/rc_capable")),
            ("channels", Some("01CHN")),
            "the control route must still land on the channels bucket"
        );

        // Through the fairing: one counter for both methods, limit 10.
        let put = client.put("/channels/01CHN/afk_idle").dispatch();
        assert_eq!(put.status(), Status::Ok);
        assert_eq!(limit(&put), 10);
        let delete = client.delete("/channels/01CHN/afk_idle").dispatch();
        assert_eq!(delete.status(), Status::Ok);
        assert_eq!(limit(&delete), 10);
        assert_eq!(bucket(&put), bucket(&delete));

        let channels = client.put("/channels/01CHN/rc_capable").dispatch();
        assert_eq!(limit(&channels), 15);
        assert_ne!(bucket(&channels), bucket(&put));

        // Spend the whole channels bucket; the withdrawal still goes through.
        for _ in 0..14 {
            assert_eq!(
                client.put("/channels/01CHN/rc_capable").dispatch().status(),
                Status::Ok
            );
        }
        assert_eq!(
            client.put("/channels/01CHN/rc_capable").dispatch().status(),
            Status::TooManyRequests
        );
        let delete = client.delete("/channels/01CHN/afk_idle").dispatch();
        assert_eq!(delete.status(), Status::Ok);
        assert_eq!(
            delete.headers().get_one("X-RateLimit-Remaining"),
            Some("7"),
            "the afk_idle bucket has spent exactly its own three requests"
        );
    }

    /// The storage meter's read has a counter of its own, per channel, with
    /// and without the version prefix
    #[test]
    fn protected_storage_reads_have_their_own_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = channels_client();

        for request in [
            client.get("/channels/01CHN/protected_storage"),
            client.head("/channels/01CHN/protected_storage"),
            client.get("/channels/01CHN/protected_storage/members"),
            client.get("/0.8/channels/01CHN/protected_storage"),
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                ("protected_storage", Some("01CHN"))
            );
        }
        assert_eq!(
            DeltaRatelimits.resolve_bucket(&*client.get("/channels/01CHN/seats")),
            ("protected_seats", Some("01CHN")),
            "the seats route has a bucket of its own too"
        );

        let read = client.get("/channels/01CHN/protected_storage").dispatch();
        assert_eq!(read.status(), Status::Ok);
        assert_eq!(limit(&read), 10);
        let other = client.get("/channels/01OTHER/protected_storage").dispatch();
        assert_ne!(bucket(&other), bucket(&read));

        // Ten reads, then 429; the channels bucket is untouched
        for _ in 0..9 {
            assert_eq!(
                client
                    .get("/channels/01CHN/protected_storage")
                    .dispatch()
                    .status(),
                Status::Ok
            );
        }
        assert_eq!(
            client
                .get("/channels/01CHN/protected_storage")
                .dispatch()
                .status(),
            Status::TooManyRequests
        );
        let channels = client.put("/channels/01CHN/rc_capable").dispatch();
        assert_eq!(channels.status(), Status::Ok);
        assert_eq!(
            channels.headers().get_one("X-RateLimit-Remaining"),
            Some("14")
        );
    }

    /// The owner's release has a tight counter of its own, per channel,
    /// with and without the version prefix. It neither spends nor is
    /// starved by the meter's reads.
    #[test]
    fn release_pending_has_own_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = channels_client();
        let release = "/channels/01CHN/protected_storage/release_pending";

        for request in [
            client.post(release),
            client.post("/0.8/channels/01CHN/protected_storage/release_pending"),
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                ("protected_storage_release", Some("01CHN"))
            );
        }
        for request in [
            client.get("/channels/01CHN/protected_storage"),
            client.get("/channels/01CHN/protected_storage/members"),
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                ("protected_storage", Some("01CHN")),
                "the meter's reads keep their own bucket"
            );
        }

        let first = client.post(release).dispatch();
        assert_eq!(first.status(), Status::Ok);
        assert_eq!(limit(&first), 2);
        let other = client
            .post("/channels/01OTHER/protected_storage/release_pending")
            .dispatch();
        assert_eq!(other.status(), Status::Ok);
        assert_ne!(bucket(&other), bucket(&first));
        let read = client.get("/channels/01CHN/protected_storage").dispatch();
        assert_eq!(read.status(), Status::Ok);
        assert_ne!(bucket(&read), bucket(&first));

        // Two releases, then 429; the meter has spent only its own reads
        assert_eq!(client.post(release).dispatch().status(), Status::Ok);
        assert_eq!(
            client.post(release).dispatch().status(),
            Status::TooManyRequests
        );
        let read = client.get("/channels/01CHN/protected_storage").dispatch();
        assert_eq!(read.status(), Status::Ok);
        assert_eq!(
            read.headers().get_one("X-RateLimit-Remaining"),
            Some("8"),
            "the meter has spent exactly its own two reads"
        );
    }

    /// The message status routes share one `dm_status` counter per channel
    /// (limit 20), and the ack next to them stays on `channels`.
    ///
    /// Controls: the `dm_status` arm removed; its `opened` alternative
    /// removed.
    #[test]
    fn message_status_routes_have_their_own_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = channels_client();
        for prefix in ["", "/0.8"] {
            let delivered = format!("{prefix}/channels/01CHN/delivered/01MSG");
            let opened = format!("{prefix}/channels/01CHN/opened/01MSG");
            let status = format!("{prefix}/channels/01CHN/status");
            let ack = format!("{prefix}/channels/01CHN/ack/01MSG");
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.put(delivered.as_str())),
                ("dm_status", Some("01CHN")),
                "{delivered}"
            );
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.put(opened.as_str())),
                ("dm_status", Some("01CHN")),
                "{opened}"
            );
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.get(status.as_str())),
                ("dm_status", Some("01CHN")),
                "{status}"
            );
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.put(ack.as_str())),
                ("channels", Some("01CHN")),
                "{ack}"
            );
            // Other methods on the same paths are not status traffic
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.delete(delivered.as_str())),
                ("channels", Some("01CHN")),
                "DELETE {delivered}"
            );
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.delete(opened.as_str())),
                ("channels", Some("01CHN")),
                "DELETE {opened}"
            );
        }
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("dm_status"), 20);
    }

    /// Slice 3 (audit A-M1): encrypted controls spend `e2ee_controls`, typed
    /// encrypted messages keep `e2ee_messages`, and neither spends the
    /// other's counter, with and without the version prefix.
    ///
    /// Control: put the `e2ee_controls` arm below the `e2ee_messages` arm
    /// (it never matches), or drop it.
    #[test]
    fn encrypted_controls_have_their_own_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = client();
        for prefix in ["", "/0.8"] {
            let control = format!("{prefix}/e2ee/messages/control");
            let messages = format!("{prefix}/e2ee/messages");
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.post(control.as_str())),
                ("e2ee_controls", None),
                "{control}"
            );
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.post(messages.as_str())),
                ("e2ee_messages", None),
                "{messages}"
            );
            // Only the POST is a control send
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.get(control.as_str())),
                ("e2ee", None),
                "GET {control}"
            );
        }
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("e2ee_controls"), 60);
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("e2ee_messages"), 30);
    }

    #[rocket::put("/device_ledger")]
    fn device_ledger_put() -> &'static str {
        "{}"
    }

    #[rocket::get("/device_ledger/<_target>?<from>")]
    fn device_ledger_get(_target: &str, from: Option<u32>) -> &'static str {
        let _ = from;
        "{}"
    }

    #[rocket::post("/device_ledgers/fetch")]
    fn device_ledgers_fetch() -> &'static str {
        "{}"
    }

    /// The device ledger routes next to the device listing and the key
    /// publish, on the same database-free Rocket as `client()`
    fn device_ledger_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount(
                "/e2ee",
                rocket::routes![
                    device_ledger_put,
                    device_ledger_get,
                    device_ledgers_fetch,
                    devices,
                    keys
                ],
            );
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    /// The three device ledger routes each resolve to a bucket of their own,
    /// with and without the version prefix: the write 10 per window, one
    /// user's ledger 120 (the device listing's size), the batch read 20. Any
    /// other method or shape on those paths stays on the plain `e2ee` bucket,
    /// and the E2EE routes next to them keep theirs.
    ///
    /// Fails if: an arm is dropped or moved below the `e2ee` arm (its row
    /// reads "e2ee"), an arm matches a prefix instead of the whole segment,
    /// ignores the method or ignores whether a user is named, or two of the
    /// routes share a counter. The batch read's limit equals the default, so
    /// only its bucket key shows that it has a counter of its own.
    #[test]
    fn device_ledger_routes_have_their_own_buckets() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = device_ledger_client();

        // The resolver, including the versioned prefix
        for (method, path, expected) in [
            ("PUT", "/e2ee/device_ledger", "e2ee_device_ledger_put"),
            ("GET", "/e2ee/device_ledger/01USR", "e2ee_device_ledger_get"),
            ("GET", "/e2ee/device_ledger/01USR?from=5", "e2ee_device_ledger_get"),
            ("POST", "/e2ee/device_ledgers/fetch", "e2ee_device_ledgers_fetch"),
            // The write path with another method, or with a user named
            ("GET", "/e2ee/device_ledger", "e2ee"),
            ("GET", "/e2ee/device_ledger/", "e2ee"),
            ("POST", "/e2ee/device_ledger", "e2ee"),
            ("PATCH", "/e2ee/device_ledger", "e2ee"),
            ("DELETE", "/e2ee/device_ledger", "e2ee"),
            ("PUT", "/e2ee/device_ledger/01USR", "e2ee"),
            // The read path with another method
            ("HEAD", "/e2ee/device_ledger/01USR", "e2ee"),
            ("POST", "/e2ee/device_ledger/01USR", "e2ee"),
            ("DELETE", "/e2ee/device_ledger/01USR", "e2ee"),
            // The batch path with another method, or without `fetch`
            ("GET", "/e2ee/device_ledgers/fetch", "e2ee"),
            ("PUT", "/e2ee/device_ledgers/fetch", "e2ee"),
            ("DELETE", "/e2ee/device_ledgers/fetch", "e2ee"),
            ("POST", "/e2ee/device_ledgers", "e2ee"),
            ("POST", "/e2ee/device_ledgers/01USR", "e2ee"),
            // A whole segment is matched: the singular arms do not take the
            // plural path, and the plural arm does not take the singular one
            ("PUT", "/e2ee/device_ledgers", "e2ee"),
            ("GET", "/e2ee/device_ledgers/01USR", "e2ee"),
            ("POST", "/e2ee/device_ledger/fetch", "e2ee"),
            ("GET", "/e2ee/device_ledger_old/01USR", "e2ee"),
            // The E2EE routes next to them are as they were
            ("GET", "/e2ee/devices/01USR", "e2ee_devices"),
            ("PUT", "/e2ee/keys", "e2ee"),
            ("POST", "/e2ee/messages", "e2ee_messages"),
            ("POST", "/e2ee/messages/control", "e2ee_controls"),
            ("GET", "/e2ee/backup", "e2ee_backup_get"),
            ("GET", "/e2ee/backup/status", "e2ee"),
        ] {
            for prefix in ["", "/0.8"] {
                let path = format!("{prefix}{path}");
                let request = match method {
                    "POST" => client.post(path.as_str()),
                    "PUT" => client.put(path.as_str()),
                    "PATCH" => client.patch(path.as_str()),
                    "DELETE" => client.delete(path.as_str()),
                    "HEAD" => client.head(path.as_str()),
                    _ => client.get(path.as_str()),
                };
                assert_eq!(
                    DeltaRatelimits.resolve_bucket(&*request),
                    (expected, None),
                    "{method} {path}"
                );
            }
        }
        // Key fetches stay keyed by the user they name
        assert_eq!(
            DeltaRatelimits.resolve_bucket(&*client.get("/e2ee/keys/01USR")),
            ("e2ee_fetch_keys", Some("01USR"))
        );
        for (name, expected) in [
            ("e2ee_device_ledger_put", 10),
            ("e2ee_device_ledger_get", 120),
            ("e2ee_device_ledgers_fetch", 20),
            ("e2ee", 10),
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket_limit(name),
                expected,
                "{name}"
            );
        }
        assert_eq!(
            DeltaRatelimits.resolve_bucket_limit("e2ee_device_ledger_get"),
            DeltaRatelimits.resolve_bucket_limit("e2ee_devices"),
            "sized like the device listing"
        );

        // Through the fairing: three counters, apart from each other, from
        // the plain `e2ee` bucket and from the device listing
        let put = client.put("/e2ee/device_ledger").dispatch();
        assert_eq!(put.status(), Status::Ok);
        assert_eq!(limit(&put), 10);
        let read = client.get("/e2ee/device_ledger/01AAA").dispatch();
        assert_eq!(read.status(), Status::Ok);
        assert_eq!(limit(&read), 120);
        let fetch = client.post("/e2ee/device_ledgers/fetch").dispatch();
        assert_eq!(fetch.status(), Status::Ok);
        assert_eq!(limit(&fetch), 20);
        let keys = client.put("/e2ee/keys").dispatch();
        assert_eq!(keys.status(), Status::Ok);
        assert_eq!(limit(&keys), 10);
        let devices = client.get("/e2ee/devices/01AAA").dispatch();
        assert_eq!(devices.status(), Status::Ok);
        assert_eq!(limit(&devices), 120);
        let buckets = [
            bucket(&put),
            bucket(&read),
            bucket(&fetch),
            bucket(&keys),
            bucket(&devices),
        ];
        for (i, a) in buckets.iter().enumerate() {
            for b in &buckets[i + 1..] {
                assert_ne!(
                    a, b,
                    "the three ledger counters, e2ee and the listing must be distinct"
                );
            }
        }

        // Reads of different users' ledgers spend one counter
        let other = client.get("/e2ee/device_ledger/01BBB?from=3").dispatch();
        assert_eq!(other.status(), Status::Ok);
        assert_eq!(bucket(&other), bucket(&read));
        assert_eq!(
            other.headers().get_one("X-RateLimit-Remaining"),
            Some("118"),
            "the second user's read spent the first one's counter"
        );

        // One method off, or no user named, spends the plain `e2ee` counter.
        // No route here answers these, so each is counted by the fairing
        // and then finds nothing to run.
        for request in [
            client.get("/e2ee/device_ledgers/fetch"),
            client.post("/e2ee/device_ledger"),
            client.get("/e2ee/device_ledger"),
        ] {
            let response = request.dispatch();
            assert_ne!(response.status(), Status::Ok);
            assert_eq!(limit(&response), 10);
            assert_eq!(bucket(&response), bucket(&keys));
        }
        let keys = client.put("/e2ee/keys").dispatch();
        assert_eq!(keys.status(), Status::Ok);
        assert_eq!(
            keys.headers().get_one("X-RateLimit-Remaining"),
            Some("5"),
            "two key publishes and the three requests above spent the e2ee counter"
        );

        // None of that spent a ledger counter
        let put = client.put("/e2ee/device_ledger").dispatch();
        assert_eq!(
            put.headers().get_one("X-RateLimit-Remaining"),
            Some("8"),
            "two ledger writes spent"
        );
        let fetch = client.post("/e2ee/device_ledgers/fetch").dispatch();
        assert_eq!(
            fetch.headers().get_one("X-RateLimit-Remaining"),
            Some("18"),
            "two batch reads spent"
        );
    }

    /// Spending one device ledger counter to the end leaves the other two,
    /// the plain `e2ee` bucket and the device listing with all they had.
    #[test]
    fn exhausting_one_device_ledger_bucket_leaves_the_others_untouched() {
        let client = device_ledger_client();

        // Ten writes fill the window; the next is refused
        for _ in 0..10 {
            assert_eq!(
                client.put("/e2ee/device_ledger").dispatch().status(),
                Status::Ok
            );
        }
        assert_eq!(
            client.put("/e2ee/device_ledger").dispatch().status(),
            Status::TooManyRequests
        );
        let keys = client.put("/e2ee/keys").dispatch();
        assert_eq!(keys.status(), Status::Ok);
        assert_eq!(
            keys.headers().get_one("X-RateLimit-Remaining"),
            Some("9"),
            "the e2ee bucket has spent exactly this one request"
        );

        // Twenty batch reads fill their window; the next is refused
        for _ in 0..20 {
            assert_eq!(
                client.post("/e2ee/device_ledgers/fetch").dispatch().status(),
                Status::Ok
            );
        }
        assert_eq!(
            client.post("/e2ee/device_ledgers/fetch").dispatch().status(),
            Status::TooManyRequests
        );

        // 120 reads, each of another user's ledger, fill theirs; the next is
        // refused whoever it names
        for n in 0..120 {
            let path = format!("/e2ee/device_ledger/01U{n:03}");
            assert_eq!(client.get(path.as_str()).dispatch().status(), Status::Ok);
        }
        assert_eq!(
            client.get("/e2ee/device_ledger/01ZZZ").dispatch().status(),
            Status::TooManyRequests
        );

        // The device listing and the key publish still have what they had
        let devices = client.get("/e2ee/devices/01AAA").dispatch();
        assert_eq!(devices.status(), Status::Ok);
        assert_eq!(
            devices.headers().get_one("X-RateLimit-Remaining"),
            Some("119"),
            "the listing bucket has spent exactly this one request"
        );
        let keys = client.put("/e2ee/keys").dispatch();
        assert_eq!(keys.status(), Status::Ok);
        assert_eq!(
            keys.headers().get_one("X-RateLimit-Remaining"),
            Some("8"),
            "the e2ee bucket has spent exactly its own two requests"
        );
    }

    #[test]
    fn kofi_webhook_leaves_the_shared_any_bucket() {
        let client = client();
        let webhook = client.post("/kofi/webhook").dispatch();
        assert_eq!(webhook.status(), Status::Ok);
        assert_eq!(limit(&webhook), 60);

        let any = client.get("/sync/settings").dispatch();
        assert_ne!(
            bucket(&any),
            bucket(&webhook),
            "payment deliveries must not compete with unmapped startup traffic"
        );
    }

    #[test]
    fn payments_routes_split_into_their_own_buckets() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = client();

        // The resolver, including the versioned prefix
        for (method, path, expected) in [
            ("POST", "/payments/cipher/checkout", "payments"),
            ("POST", "/0.8/payments/cipher/checkout", "payments"),
            ("GET", "/payments/cipher/@me", "payments_me"),
            ("GET", "/0.8/payments/cipher/@me", "payments_me"),
            ("GET", "/payments/cipher/stats", "payments_stats"),
            ("GET", "/0.8/payments/cipher/stats", "payments_stats"),
            ("POST", "/payments/stripe/webhook", "payments_webhook"),
            ("POST", "/0.8/payments/stripe/webhook", "payments_webhook"),
        ] {
            let request = match method {
                "POST" => client.post(path),
                _ => client.get(path),
            };
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                (expected, None),
                "{method} {path}"
            );
        }

        // Checkout and @me are separate counters: polling the standing
        // never spends the tight checkout budget
        let checkout = client.post("/payments/cipher/checkout").dispatch();
        assert_eq!(checkout.status(), Status::Ok);
        assert_eq!(limit(&checkout), 3);
        let me = client.get("/payments/cipher/@me").dispatch();
        assert_eq!(me.status(), Status::Ok);
        assert_eq!(limit(&me), 10);
        assert_ne!(
            bucket(&checkout),
            bucket(&me),
            "checkout and @me must not share a counter"
        );

        let stats = client.get("/payments/cipher/stats").dispatch();
        assert_eq!(stats.status(), Status::Ok);
        assert_eq!(limit(&stats), 20);
        let webhook = client.post("/payments/stripe/webhook").dispatch();
        assert_eq!(webhook.status(), Status::Ok);
        assert_eq!(limit(&webhook), 60);
        let any = client.get("/sync/settings").dispatch();
        let buckets = [
            bucket(&checkout),
            bucket(&me),
            bucket(&stats),
            bucket(&webhook),
            bucket(&any),
        ];
        for (i, a) in buckets.iter().enumerate() {
            for b in &buckets[i + 1..] {
                assert_ne!(
                    a, b,
                    "payments, payments_me, stats, webhook and any must be distinct counters"
                );
            }
        }

        // Checkout: the third request exhausts the window and the fourth is
        // refused
        for _ in 0..2 {
            assert_eq!(
                client.post("/payments/cipher/checkout").dispatch().status(),
                Status::Ok
            );
        }
        assert_eq!(
            client.post("/payments/cipher/checkout").dispatch().status(),
            Status::TooManyRequests
        );

        // @me keeps its own budget after checkout is exhausted: 9 more fit
        // the window (10 in all), the next is refused
        for _ in 0..9 {
            assert_eq!(
                client.get("/payments/cipher/@me").dispatch().status(),
                Status::Ok
            );
        }
        assert_eq!(
            client.get("/payments/cipher/@me").dispatch().status(),
            Status::TooManyRequests
        );

        // Neither the public counter nor Stripe's deliveries are spent by them
        assert_eq!(
            client.get("/payments/cipher/stats").dispatch().status(),
            Status::Ok
        );
        assert_eq!(
            client.post("/payments/stripe/webhook").dispatch().status(),
            Status::Ok
        );
    }

    #[rocket::post("/prot/checkout")]
    fn prot_checkout() {}

    #[rocket::get("/prot/@me")]
    fn prot_me() {}

    #[rocket::get("/prot/orders/<_order_id>")]
    fn admin_prot_order(_order_id: &str) {}

    #[rocket::post("/prot/adjust")]
    fn admin_prot_adjust() {}

    /// The Prot payment and admin routes, on the same database-free Rocket
    /// as `client()`
    fn prot_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount("/sync", rocket::routes![sync_settings])
            .mount(
                "/payments",
                rocket::routes![prot_checkout, prot_me, cipher_checkout, cipher_me],
            )
            .mount(
                "/admin",
                rocket::routes![admin_prot_order, admin_prot_adjust],
            );
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    #[test]
    fn prot_payments_routes_use_the_payments_buckets() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = prot_client();

        // The resolver, including the versioned prefix
        for (method, path, expected) in [
            ("POST", "/payments/prot/checkout", "payments"),
            ("POST", "/0.8/payments/prot/checkout", "payments"),
            ("GET", "/payments/prot/@me", "payments_me"),
            ("GET", "/0.8/payments/prot/@me", "payments_me"),
            ("GET", "/admin/prot/orders/x", "any"),
            ("POST", "/admin/prot/adjust", "any"),
        ] {
            let request = match method {
                "POST" => client.post(path),
                _ => client.get(path),
            };
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                (expected, None),
                "{method} {path}"
            );
        }

        // Through the fairing: checkout 3 per window, the wallet 10, and
        // they are separate counters
        let checkout = client.post("/payments/prot/checkout").dispatch();
        assert_eq!(checkout.status(), Status::Ok);
        assert_eq!(limit(&checkout), 3);
        let me = client.get("/payments/prot/@me").dispatch();
        assert_eq!(me.status(), Status::Ok);
        assert_eq!(limit(&me), 10);
        assert_ne!(
            bucket(&checkout),
            bucket(&me),
            "Prot checkout and the Prot wallet must not share a counter"
        );

        // No new buckets: the Prot routes spend the Cipher routes' counters,
        // and the admin routes the shared "any" one
        let cipher_checkout = client.post("/payments/cipher/checkout").dispatch();
        assert_eq!(bucket(&cipher_checkout), bucket(&checkout));
        let cipher_me = client.get("/payments/cipher/@me").dispatch();
        assert_eq!(bucket(&cipher_me), bucket(&me));
        let any = client.get("/sync/settings").dispatch();
        let order = client.get("/admin/prot/orders/x").dispatch();
        assert_eq!(order.status(), Status::Ok);
        assert_eq!(bucket(&order), bucket(&any));
        let adjust = client.post("/admin/prot/adjust").dispatch();
        assert_eq!(adjust.status(), Status::Ok);
        assert_eq!(bucket(&adjust), bucket(&any));
        assert_ne!(bucket(&any), bucket(&checkout));
        assert_ne!(bucket(&any), bucket(&me));

        // One Prot and one Cipher checkout so far: a second Prot checkout
        // fills the window of 3 and the next is refused
        assert_eq!(
            client.post("/payments/prot/checkout").dispatch().status(),
            Status::Ok
        );
        assert_eq!(
            client.post("/payments/prot/checkout").dispatch().status(),
            Status::TooManyRequests
        );

        // The wallet keeps its own budget after checkout is exhausted: one
        // Prot and one Cipher read so far, 8 more fit the window, the next
        // is refused
        for _ in 0..8 {
            assert_eq!(
                client.get("/payments/prot/@me").dispatch().status(),
                Status::Ok
            );
        }
        assert_eq!(
            client.get("/payments/prot/@me").dispatch().status(),
            Status::TooManyRequests
        );
    }

    #[rocket::get("/channels/<_channel_id>/tank")]
    fn prot_tank(_channel_id: &str) {}

    #[rocket::post("/channels/<_channel_id>/contribute")]
    fn prot_contribute(_channel_id: &str) {}

    #[rocket::put("/channels/<_channel_id>/tier")]
    fn prot_tier(_channel_id: &str) {}

    #[rocket::post("/goals/<_goal_id>/pledges")]
    fn prot_pledge(_goal_id: &str) {}

    #[rocket::delete("/goals/<_goal_id>/pledges/<_pledge_id>")]
    fn prot_withdraw(_goal_id: &str, _pledge_id: &str) {}

    #[rocket::put("/servers/<_server_id>/contributor")]
    fn prot_contributor(_server_id: &str) {}

    #[rocket::post("/prot/tanks/<_tank_id>/terminate")]
    fn admin_prot_terminate(_tank_id: &str) {}

    /// The Prot tank and goal routes, on the same database-free Rocket as
    /// `client()`
    fn prot_tank_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount("/sync", rocket::routes![sync_settings])
            .mount("/payments", rocket::routes![prot_checkout])
            .mount("/admin", rocket::routes![admin_prot_terminate])
            .mount(
                "/prot",
                rocket::routes![
                    prot_tank,
                    prot_contribute,
                    prot_tier,
                    prot_pledge,
                    prot_withdraw,
                    prot_contributor
                ],
            );
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    /// Every POST, PUT and DELETE under /prot resolves to `prot_write`
    /// (limit 3, one counter per session whatever the channel, server or
    /// goal), every GET stays on `any`, and the Prot admin and wallet routes
    /// keep their buckets
    #[test]
    fn prot_routes_use_the_prot_buckets() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = prot_tank_client();

        // The resolver, including the versioned prefix: every route of the
        // Prot router
        let writes = [
            ("POST", "/channels/01CHN/contribute"),
            ("PUT", "/channels/01CHN/tier"),
            ("POST", "/channels/01CHN/goals"),
            ("POST", "/servers/01SRV/goals"),
            ("PUT", "/servers/01SRV/contributor"),
            ("POST", "/goals/01GOL/pledges"),
            ("DELETE", "/goals/01GOL/pledges/01PLG"),
            ("POST", "/goals/01GOL/cancel"),
            ("POST", "/goals/01GOL/launch"),
        ];
        let reads = [
            "/channels/01CHN/tank",
            "/servers/01SRV/goals",
            "/goals/01GOL",
        ];
        for prefix in ["/prot", "/0.8/prot"] {
            for (method, route) in writes {
                let path = format!("{prefix}{route}");
                let request = match method {
                    "POST" => client.post(path.as_str()),
                    "PUT" => client.put(path.as_str()),
                    _ => client.delete(path.as_str()),
                };
                assert_eq!(
                    DeltaRatelimits.resolve_bucket(&*request),
                    ("prot_write", None),
                    "{method} {path}"
                );
            }
            for route in reads {
                let path = format!("{prefix}{route}");
                assert_eq!(
                    DeltaRatelimits.resolve_bucket(&*client.get(path.as_str())),
                    ("any", None),
                    "GET {path}"
                );
            }
        }
        for (method, path, expected) in [
            ("POST", "/admin/prot/tanks/01TNK/terminate", "any"),
            ("POST", "/0.8/admin/prot/tanks/01TNK/terminate", "any"),
            ("POST", "/payments/prot/checkout", "payments"),
            ("GET", "/payments/prot/@me", "payments_me"),
        ] {
            let request = match method {
                "POST" => client.post(path),
                _ => client.get(path),
            };
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                (expected, None),
                "{method} {path}"
            );
        }
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("prot_write"), 3);

        // Through the fairing: limit 3, one counter for every write route
        // and every target, distinct from the reads and from checkout
        let contribute = client.post("/prot/channels/01AAA/contribute").dispatch();
        assert_eq!(contribute.status(), Status::Ok);
        assert_eq!(limit(&contribute), 3);
        let tank = client.get("/prot/channels/01AAA/tank").dispatch();
        assert_eq!(tank.status(), Status::Ok);
        assert_eq!(limit(&tank), 20);
        assert_ne!(
            bucket(&tank),
            bucket(&contribute),
            "reading a tank must not spend the write budget"
        );
        let any = client.get("/sync/settings").dispatch();
        assert_eq!(bucket(&tank), bucket(&any));

        // A different channel, method and route (and the versioned prefix,
        // which 404s here after the fairing has counted it) spend the same
        // counter
        let tier = client.put("/prot/channels/01BBB/tier").dispatch();
        assert_eq!(tier.status(), Status::Ok);
        assert_eq!(bucket(&tier), bucket(&contribute));
        let versioned = client.post("/0.8/prot/goals/01GOL/pledges").dispatch();
        assert_eq!(limit(&versioned), 3);
        assert_eq!(bucket(&versioned), bucket(&contribute));

        // Three writes fill the window; the fourth is refused, whatever the
        // route
        for request in [
            client.delete("/prot/goals/01GOL/pledges/01PLG"),
            client.put("/prot/servers/01SRV/contributor"),
            client.post("/prot/goals/01OTHER/pledges"),
        ] {
            assert_eq!(request.dispatch().status(), Status::TooManyRequests);
        }

        // The reads, checkout and the admin route keep their own budgets
        assert_eq!(
            client.get("/prot/channels/01AAA/tank").dispatch().status(),
            Status::Ok
        );
        let checkout = client.post("/payments/prot/checkout").dispatch();
        assert_eq!(checkout.status(), Status::Ok);
        assert_eq!(limit(&checkout), 3);
        assert_ne!(bucket(&checkout), bucket(&contribute));
        let terminate = client.post("/admin/prot/tanks/01TNK/terminate").dispatch();
        assert_eq!(terminate.status(), Status::Ok);
        assert_eq!(bucket(&terminate), bucket(&any));
    }

    #[rocket::post("/prot/store/intent")]
    fn prot_store_intent() {}

    #[rocket::post("/prot/store/intent/<_intent_id>/cancel")]
    fn prot_store_intent_cancel(_intent_id: &str) {}

    #[rocket::post("/prot/store/verify")]
    fn prot_store_verify() {}

    #[rocket::post("/apple/notifications")]
    fn apple_notifications() {}

    /// The in-app Prot routes and the App Store notification receiver, on
    /// the same database-free Rocket as `client()`
    fn prot_store_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount("/sync", rocket::routes![sync_settings])
            .mount(
                "/payments",
                rocket::routes![
                    prot_store_intent,
                    prot_store_intent_cancel,
                    prot_store_verify,
                    apple_notifications,
                    prot_me,
                    stripe_webhook
                ],
            );
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    /// Verify (POST /payments/prot/store/verify) resolves to `payments_store`
    /// (limit 10) by its 4th segment, so the intent and its cancel stay on
    /// the tight `payments` budget; the App Store notifications resolve to
    /// `payments_apple_webhook` (limit 60), a counter apart from Stripe's
    #[test]
    fn prot_store_routes_split_into_their_own_buckets() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = prot_store_client();

        // The resolver, including the versioned prefix
        for (method, path, expected) in [
            ("POST", "/payments/prot/store/verify", "payments_store"),
            ("POST", "/0.8/payments/prot/store/verify", "payments_store"),
            ("POST", "/payments/prot/store/intent", "payments"),
            ("POST", "/0.8/payments/prot/store/intent", "payments"),
            (
                "POST",
                "/payments/prot/store/intent/01INTENT/cancel",
                "payments",
            ),
            (
                "POST",
                "/0.8/payments/prot/store/intent/01INTENT/cancel",
                "payments",
            ),
            (
                "POST",
                "/payments/apple/notifications",
                "payments_apple_webhook",
            ),
            (
                "POST",
                "/0.8/payments/apple/notifications",
                "payments_apple_webhook",
            ),
            ("GET", "/payments/prot/@me", "payments_me"),
            ("GET", "/0.8/payments/prot/@me", "payments_me"),
            ("POST", "/payments/prot/checkout", "payments"),
            ("POST", "/payments/stripe/webhook", "payments_webhook"),
            // Must NOT match: "verify" anywhere but the segment after
            // payments/prot/store, or under another resource
            ("POST", "/payments/prot/store", "payments"),
            ("POST", "/payments/prot/verify", "payments"),
            ("POST", "/payments/prot/checkout/verify", "payments"),
            ("POST", "/payments/prot/store/intent/verify", "payments"),
            ("POST", "/payments/prot/store/01INTENT/verify", "payments"),
            (
                "POST",
                "/0.8/payments/prot/store/01INTENT/verify",
                "payments",
            ),
            ("POST", "/payments/cipher/store/verify", "payments"),
            ("POST", "/payments/applestore/notifications", "payments"),
            ("POST", "/apple/notifications", "any"),
            // S5b's /prot write arm keeps its paths and never sees /payments
            ("POST", "/prot/store/verify", "prot_write"),
            ("POST", "/0.8/prot/store/verify", "prot_write"),
            ("GET", "/prot/store/verify", "any"),
        ] {
            let request = match method {
                "POST" => client.post(path),
                _ => client.get(path),
            };
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                (expected, None),
                "{method} {path}"
            );
        }
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("payments_store"), 10);
        assert_eq!(
            DeltaRatelimits.resolve_bucket_limit("payments_apple_webhook"),
            60
        );

        // Through the fairing: verify 10 per window, the intent 3, Apple's
        // notifications 60, each its own counter
        let verify = client.post("/payments/prot/store/verify").dispatch();
        assert_eq!(verify.status(), Status::Ok);
        assert_eq!(limit(&verify), 10);
        let intent = client.post("/payments/prot/store/intent").dispatch();
        assert_eq!(intent.status(), Status::Ok);
        assert_eq!(limit(&intent), 3);
        let cancel = client
            .post("/payments/prot/store/intent/01INTENT/cancel")
            .dispatch();
        assert_eq!(cancel.status(), Status::Ok);
        assert_eq!(
            bucket(&cancel),
            bucket(&intent),
            "a cancel spends the intent's counter"
        );
        let apple = client.post("/payments/apple/notifications").dispatch();
        assert_eq!(apple.status(), Status::Ok);
        assert_eq!(limit(&apple), 60);
        let stripe = client.post("/payments/stripe/webhook").dispatch();
        assert_eq!(stripe.status(), Status::Ok);
        let me = client.get("/payments/prot/@me").dispatch();
        assert_eq!(me.status(), Status::Ok);
        let any = client.get("/sync/settings").dispatch();
        let buckets = [
            bucket(&verify),
            bucket(&intent),
            bucket(&apple),
            bucket(&stripe),
            bucket(&me),
            bucket(&any),
        ];
        for (i, a) in buckets.iter().enumerate() {
            for b in &buckets[i + 1..] {
                assert_ne!(
                    a, b,
                    "verify, intent, both webhooks, the wallet and any must be distinct counters"
                );
            }
        }

        // The versioned prefix (which 404s here after the fairing has
        // counted it) spends the same verify counter
        let versioned = client.post("/0.8/payments/prot/store/verify").dispatch();
        assert_eq!(limit(&versioned), 10);
        assert_eq!(bucket(&versioned), bucket(&verify));

        // Two verifies so far: 8 more fill the window of 10, the 11th is
        // refused
        for _ in 0..8 {
            assert_eq!(
                client
                    .post("/payments/prot/store/verify")
                    .dispatch()
                    .status(),
                Status::Ok
            );
        }
        assert_eq!(
            client
                .post("/payments/prot/store/verify")
                .dispatch()
                .status(),
            Status::TooManyRequests
        );

        // The intent still answers: an intent and a cancel so far, one more
        // fills the window of 3 and the next is refused
        assert_eq!(
            client
                .post("/payments/prot/store/intent")
                .dispatch()
                .status(),
            Status::Ok
        );
        assert_eq!(
            client
                .post("/payments/prot/store/intent/01INTENT/cancel")
                .dispatch()
                .status(),
            Status::TooManyRequests
        );

        // Apple's and Stripe's deliveries are spent by neither
        assert_eq!(
            client
                .post("/payments/apple/notifications")
                .dispatch()
                .status(),
            Status::Ok
        );
        assert_eq!(
            client.post("/payments/stripe/webhook").dispatch().status(),
            Status::Ok
        );
    }

    #[test]
    fn referral_code_lookups_share_one_tight_counter() {
        let client = client();
        let first = client.get("/referrals/codes/AAAA").dispatch();
        assert_eq!(first.status(), Status::Ok);
        assert_eq!(limit(&first), 10);

        let second = client.get("/referrals/codes/BBBB").dispatch();
        assert_eq!(
            bucket(&first),
            bucket(&second),
            "walking the code space must spend one counter"
        );

        for n in 2..10 {
            let path = format!("/referrals/codes/C{n:03}");
            assert_eq!(client.get(path.as_str()).dispatch().status(), Status::Ok);
        }
        let limited = client.get("/referrals/codes/ZZZZ").dispatch();
        assert_eq!(limited.status(), Status::TooManyRequests);

        let webhook = client.post("/kofi/webhook").dispatch();
        assert_eq!(
            webhook.status(),
            Status::Ok,
            "exhausting code lookups leaves the Ko-fi bucket untouched"
        );
    }

    #[test]
    fn supporter_toggle_does_not_spend_the_profile_edit_budget() {
        let client = client();
        let toggle = client.patch("/users/@me/supporter").dispatch();
        assert_eq!(toggle.status(), Status::Ok);
        assert_eq!(limit(&toggle), 20);

        let profile = client.patch("/users/@me").dispatch();
        assert_eq!(profile.status(), Status::Ok);
        assert_eq!(limit(&profile), 2);
        assert_ne!(
            bucket(&toggle),
            bucket(&profile),
            "the badge toggle must not share the profile-edit counter"
        );

        let other = client.patch("/users/01ABC").dispatch();
        assert_eq!(limit(&other), 2, "editing by id stays on user_edit");

        // Two profile saves exhaust the window; the toggle still answers.
        assert_eq!(client.patch("/users/@me").dispatch().status(), Status::Ok);
        assert_eq!(
            client.patch("/users/@me").dispatch().status(),
            Status::TooManyRequests
        );
        assert_eq!(
            client.patch("/users/@me/supporter").dispatch().status(),
            Status::Ok
        );
    }

    #[rocket::get("/<_id>/audit_log")]
    fn audit_log_get(_id: &str) -> &'static str {
        "{}"
    }

    #[rocket::get("/<_id>/bans")]
    fn bans_get(_id: &str) -> &'static str {
        "{}"
    }

    #[rocket::patch("/<_id>")]
    fn server_patch(_id: &str) -> &'static str {
        "{}"
    }

    /// The server routes, on the same database-free Rocket as `client()`.
    fn servers_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount(
                "/servers",
                rocket::routes![audit_log_get, bans_get, server_patch],
            );
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    /// Every import POST resolves to `import_start`, for every source; every
    /// import GET stays on `import`. The resolver runs before routing, so no
    /// import routes need mounting.
    #[test]
    fn import_starts_share_the_tight_bucket_for_every_source() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = servers_client();

        for path in [
            "/import/discord/template",
            "/import/discord/jobs/01JOB/stickers",
            "/import/stoat/server",
            "/import/fluxer/server",
            "/import/matrix/server",
            "/0.8/import/stoat/server",
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.post(path)),
                ("import_start", None),
                "POST {path}"
            );
        }
        for path in [
            "/import/discord/active",
            "/import/discord/jobs/01JOB",
            "/import/stoat/challenge",
            "/import/fluxer/challenge",
            "/import/matrix/challenge",
            "/0.8/import/stoat/challenge",
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.get(path)),
                ("import", None),
                "GET {path}"
            );
        }

        // Through the fairing: one shared counter of 5 for every source, so
        // switching source cannot reset the start budget. Nothing is mounted
        // under /import, so each request 404s after the fairing has counted it.
        let first = client.post("/import/stoat/server").dispatch();
        assert_eq!(limit(&first), 5);
        let discord = client.post("/import/discord/template").dispatch();
        assert_eq!(bucket(&first), bucket(&discord));
        for path in [
            "/import/fluxer/server",
            "/import/matrix/server",
            "/import/stoat/server",
        ] {
            assert_ne!(
                client.post(path).dispatch().status(),
                Status::TooManyRequests
            );
        }
        assert_eq!(
            client.post("/import/discord/template").dispatch().status(),
            Status::TooManyRequests
        );

        let poll = client.get("/import/stoat/challenge").dispatch();
        assert_ne!(poll.status(), Status::TooManyRequests);
        assert_eq!(limit(&poll), 30);
        assert_ne!(bucket(&poll), bucket(&first));
    }

    /// The routes of a Protected server have their own buckets, per server
    /// and for every method; what is under `protected_channels` counts with
    /// it. Everything else on the server stays on `servers`, so its owner can
    /// kick while seats change.
    ///
    /// Controls: moving the plain `servers` arm above them; matching `extra`
    /// by prefix (the last two cases).
    #[test]
    fn protected_server_routes_have_their_own_buckets() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = servers_client();
        for prefix in ["", "/0.8"] {
            for (route, expected) in [
                ("protected_state", "protected_state"),
                ("protected_members", "protected_server"),
                ("protected_channels", "protected_server"),
                ("protected_channels/reserve", "protected_server"),
                ("seat_request", "seat_request"),
                ("bans/01USR", "servers"),
                ("members/01USR", "servers"),
                ("protected", "servers"),
                ("seat_requests", "servers"),
            ] {
                let path = format!("{prefix}/servers/01SRV/{route}");
                for request in [
                    client.get(path.as_str()),
                    client.post(path.as_str()),
                    client.put(path.as_str()),
                    client.delete(path.as_str()),
                ] {
                    assert_eq!(
                        DeltaRatelimits.resolve_bucket(&*request),
                        (expected, Some("01SRV")),
                        "{path}"
                    );
                }
            }
        }

        for (name, expected) in [
            ("protected_state", 30),
            ("protected_server", 20),
            ("seat_request", 5),
            ("servers", 5),
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket_limit(name),
                expected,
                "{name}"
            );
        }

        // Through the fairing: a used-up change bucket leaves the owner's
        // other routes alone. Nothing is mounted under these paths, so each
        // request 404s after it was counted
        for _ in 0..20 {
            assert_ne!(
                client
                    .put("/servers/01SRV/protected_members")
                    .dispatch()
                    .status(),
                Status::TooManyRequests
            );
        }
        assert_eq!(
            client
                .post("/servers/01SRV/protected_channels")
                .dispatch()
                .status(),
            Status::TooManyRequests
        );
        assert_eq!(
            client.get("/servers/01SRV/bans").dispatch().status(),
            Status::Ok
        );
    }

    /// GET /servers/<id>/audit_log resolves to its own per-server bucket;
    /// every other method on that path, and every other server route, stays
    /// on the `servers` bucket.
    #[test]
    fn audit_log_read_has_its_own_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = servers_client();

        // The resolver itself, before routing, exactly as `on_request` runs it.
        assert_eq!(
            DeltaRatelimits.resolve_bucket(&*client.get("/servers/01SRV/audit_log")),
            ("audit_log", Some("01SRV"))
        );
        assert_eq!(
            DeltaRatelimits.resolve_bucket(&*client.get("/0.8/servers/01SRV/audit_log")),
            ("audit_log", Some("01SRV")),
            "the legacy 0.8 prefix resolves the same bucket"
        );
        for request in [
            client.post("/servers/01SRV/audit_log"),
            client.put("/servers/01SRV/audit_log"),
            client.patch("/servers/01SRV/audit_log"),
            client.delete("/servers/01SRV/audit_log"),
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                ("servers", Some("01SRV")),
                "a non-GET on the audit_log path stays on the servers bucket"
            );
        }
        assert_eq!(
            DeltaRatelimits.resolve_bucket(&*client.get("/servers/01SRV/bans")),
            ("servers", Some("01SRV"))
        );
        assert_eq!(
            DeltaRatelimits.resolve_bucket(&*client.patch("/servers/01SRV")),
            ("servers", Some("01SRV"))
        );
        assert_eq!(
            DeltaRatelimits.resolve_bucket(&*client.get("/servers/01SRV")),
            ("servers", Some("01SRV"))
        );

        // Through the fairing: audit_log is limit 10, the rest stay at 5.
        let audit = client.get("/servers/01SRV/audit_log").dispatch();
        assert_eq!(audit.status(), Status::Ok);
        assert_eq!(limit(&audit), 10);

        let bans = client.get("/servers/01SRV/bans").dispatch();
        assert_eq!(bans.status(), Status::Ok);
        assert_eq!(limit(&bans), 5);
        assert_ne!(bucket(&audit), bucket(&bans));

        let edit = client.patch("/servers/01SRV").dispatch();
        assert_eq!(edit.status(), Status::Ok);
        assert_eq!(limit(&edit), 5);
        assert_eq!(bucket(&edit), bucket(&bans));

        // Spend the rest of the audit_log window; the servers bucket is
        // untouched by it: 2 of its 5 were spent above, the read below is
        // the third.
        for _ in 0..9 {
            assert_eq!(
                client.get("/servers/01SRV/audit_log").dispatch().status(),
                Status::Ok
            );
        }
        assert_eq!(
            client.get("/servers/01SRV/audit_log").dispatch().status(),
            Status::TooManyRequests
        );
        let bans = client.get("/servers/01SRV/bans").dispatch();
        assert_eq!(bans.status(), Status::Ok);
        assert_eq!(
            bans.headers().get_one("X-RateLimit-Remaining"),
            Some("2"),
            "the servers bucket has spent exactly its own three requests"
        );
    }

    #[rocket::get("/games?<source>&<q>")]
    fn lookup_games(source: Option<&str>, q: Option<&str>) -> &'static str {
        let _ = (source, q);
        "[]"
    }

    /// The lookup routes, on the same database-free Rocket as `client()`.
    fn lookup_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount("/lookup", rocket::routes![lookup_games])
            .mount("/sync", rocket::routes![sync_settings]);
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    /// GET /lookup/games resolves to the tight `lookup` bucket (limit 5),
    /// one counter for every source and query, and never to `any`.
    #[test]
    fn lookup_games_has_its_own_tight_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = lookup_client();

        // The resolver itself, before routing, exactly as `on_request` runs it.
        for request in [
            client.get("/lookup/games?source=steam&q=portal"),
            client.get("/lookup/games?source=wow&q=thunderfury"),
            client.get("/lookup/games"),
            client.get("/0.8/lookup/games?source=lol&q=ahri"),
        ] {
            assert_eq!(DeltaRatelimits.resolve_bucket(&*request), ("lookup", None));
        }
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("lookup"), 5);

        // Through the fairing: limit 5, distinct from the shared any bucket.
        let first = client.get("/lookup/games?source=steam&q=a").dispatch();
        assert_eq!(first.status(), Status::Ok);
        assert_eq!(limit(&first), 5);

        let any = client.get("/sync/settings").dispatch();
        assert_eq!(limit(&any), 20);
        assert_ne!(
            bucket(&any),
            bucket(&first),
            "lookups must not share the any bucket"
        );

        // Switching source or query spends the same counter.
        for (n, source) in ["wow", "lol", "steam", "wow"].iter().enumerate() {
            let path = format!("/lookup/games?source={source}&q=q{n}");
            let response = client.get(path.as_str()).dispatch();
            assert_eq!(response.status(), Status::Ok);
            assert_eq!(bucket(&response), bucket(&first));
        }
        assert_eq!(
            client
                .get("/lookup/games?source=lol&q=zed")
                .dispatch()
                .status(),
            Status::TooManyRequests
        );

        // The shared any bucket is untouched by the spent lookups.
        let any = client.get("/sync/settings").dispatch();
        assert_eq!(any.status(), Status::Ok);
        assert_eq!(
            any.headers().get_one("X-RateLimit-Remaining"),
            Some("18"),
            "the any bucket has spent exactly its own two requests"
        );
    }

    #[rocket::get("/@me/upcoming?<from>&<to>&<limit>")]
    fn events_upcoming(from: Option<i64>, to: Option<i64>, limit: Option<i64>) -> &'static str {
        let _ = (from, to, limit);
        "[]"
    }

    #[rocket::get("/server/<_server>?<from>&<to>")]
    fn events_list(_server: &str, from: Option<i64>, to: Option<i64>) -> &'static str {
        let _ = (from, to);
        "[]"
    }

    /// The calendar routes, on the same database-free Rocket as `client()`.
    fn events_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount("/events", rocket::routes![events_upcoming, events_list]);
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    /// GET and HEAD /events/@me/upcoming resolve to their own `events_me` bucket
    /// (limit 10); the per-server calendar reads stay on `events`.
    #[test]
    fn upcoming_events_have_their_own_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = events_client();

        // The resolver itself, before routing, exactly as `on_request` runs it.
        for path in [
            "/events/@me/upcoming?from=0&to=1",
            "/events/@me/upcoming",
            "/0.8/events/@me/upcoming?from=0&to=1&limit=5",
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.get(path)),
                ("events_me", None),
                "GET {path}"
            );
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.head(path)),
                ("events_me", None),
                "HEAD {path}"
            );
        }
        for path in [
            "/events/server/01SRV?from=0&to=1",
            "/0.8/events/server/01SRV?from=0&to=1",
            "/events/event/01EVT",
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.get(path)),
                ("events", None),
                "GET {path}"
            );
        }
        assert_eq!(
            DeltaRatelimits.resolve_bucket(&*client.post("/events/server/01SRV")),
            ("events_create", Some("01SRV")),
            "event creation keeps its own per-server bucket"
        );
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("events_me"), 10);

        // Through the fairing: limit 10, a counter distinct from `events`.
        let upcoming = client.get("/events/@me/upcoming?from=0&to=1").dispatch();
        assert_eq!(upcoming.status(), Status::Ok);
        assert_eq!(limit(&upcoming), 10);

        let list = client.get("/events/server/01SRV?from=0&to=1").dispatch();
        assert_eq!(list.status(), Status::Ok);
        assert_eq!(limit(&list), 30);
        assert_ne!(
            bucket(&upcoming),
            bucket(&list),
            "the upcoming list must not share the per-server read counter"
        );

        // A HEAD is answered by the GET handler, so it spends the same counter.
        let head = client.head("/events/@me/upcoming?from=0&to=1").dispatch();
        assert_eq!(head.status(), Status::Ok);
        assert_eq!(limit(&head), 10);
        assert_eq!(bucket(&head), bucket(&upcoming));
        assert_eq!(head.headers().get_one("X-RateLimit-Remaining"), Some("8"));

        // Eight more fit the window (ten in all); the next is refused.
        for _ in 0..8 {
            assert_eq!(
                client
                    .get("/events/@me/upcoming?from=0&to=1")
                    .dispatch()
                    .status(),
                Status::Ok
            );
        }
        assert_eq!(
            client
                .get("/events/@me/upcoming?from=0&to=1")
                .dispatch()
                .status(),
            Status::TooManyRequests
        );

        // The per-server reads are untouched by the spent upcoming budget.
        let list = client.get("/events/server/01SRV?from=0&to=1").dispatch();
        assert_eq!(list.status(), Status::Ok);
        assert_eq!(
            list.headers().get_one("X-RateLimit-Remaining"),
            Some("28"),
            "the events bucket has spent exactly its own two requests"
        );
    }

    #[rocket::post("/requests")]
    fn takedown_requests() {}

    #[rocket::post("/status")]
    fn takedown_status() {}

    #[rocket::post("/info")]
    fn takedown_info() {}

    #[rocket::get("/takedown/requests")]
    fn admin_takedown_list() {}

    #[rocket::post("/takedown/requests/<_id>/remove")]
    fn admin_takedown_remove(_id: &str) {}

    /// The Take It Down routes, public and staff, on the same database-free
    /// Rocket as `client()`
    fn takedown_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount("/sync", rocket::routes![sync_settings])
            .mount(
                "/takedown",
                rocket::routes![takedown_requests, takedown_status, takedown_info],
            )
            .mount(
                "/admin",
                rocket::routes![admin_takedown_list, admin_takedown_remove, admin_prot_order],
            );
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    #[test]
    fn takedown_routes_have_their_own_buckets() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = takedown_client();

        // The resolver, including the versioned prefix
        for (method, path, expected) in [
            ("POST", "/takedown/requests", "takedown"),
            ("POST", "/0.8/takedown/requests", "takedown"),
            ("POST", "/takedown/status", "takedown"),
            ("POST", "/takedown/info", "takedown"),
            ("GET", "/takedown/config", "takedown"),
            ("GET", "/admin/takedown/requests", "admin_takedown"),
            ("GET", "/0.8/admin/takedown/requests", "admin_takedown"),
            ("GET", "/admin/takedown/requests/01ABC", "admin_takedown"),
            (
                "POST",
                "/admin/takedown/requests/01ABC/remove",
                "admin_takedown",
            ),
            // Other admin routes keep the shared bucket
            ("GET", "/admin/prot/orders/x", "any"),
        ] {
            let request = match method {
                "POST" => client.post(path),
                _ => client.get(path),
            };
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                (expected, None),
                "{method} {path}"
            );
        }
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("takedown"), 10);
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("admin_takedown"), 30);

        // Through the fairing: the form, the status lookup and add-info
        // share one counter of 10
        let form = client.post("/takedown/requests").dispatch();
        assert_eq!(form.status(), Status::Ok);
        assert_eq!(limit(&form), 10);
        let status = client.post("/takedown/status").dispatch();
        assert_eq!(bucket(&status), bucket(&form));
        let info = client.post("/takedown/info").dispatch();
        assert_eq!(bucket(&info), bucket(&form));

        let staff = client.get("/admin/takedown/requests").dispatch();
        assert_eq!(staff.status(), Status::Ok);
        assert_eq!(limit(&staff), 30);
        let any = client.get("/sync/settings").dispatch();
        let other_admin = client.get("/admin/prot/orders/x").dispatch();
        assert_eq!(bucket(&other_admin), bucket(&any));
        assert_ne!(bucket(&staff), bucket(&form));
        assert_ne!(bucket(&staff), bucket(&any));
        assert_ne!(bucket(&form), bucket(&any));

        // Three spent; seven more fit the window and the next is refused
        for _ in 0..7 {
            assert_eq!(
                client.post("/takedown/status").dispatch().status(),
                Status::Ok
            );
        }
        assert_eq!(
            client.post("/takedown/requests").dispatch().status(),
            Status::TooManyRequests
        );

        // The staff and shared buckets are untouched
        assert_eq!(
            client.get("/admin/takedown/requests").dispatch().status(),
            Status::Ok
        );
        assert_eq!(client.get("/sync/settings").dispatch().status(), Status::Ok);
    }

    #[rocket::post("/passkey/login/start")]
    fn passkey_login_start() {}

    #[rocket::post("/passkey/login/finish")]
    fn passkey_login_finish() {}

    #[rocket::delete("/passkey/<_id>")]
    fn passkey_remove(_id: &str) {}

    #[rocket::post("/session/login")]
    fn session_login() {}

    /// The passkey routes next to password login, on the same database-free
    /// Rocket as `client()`
    fn passkey_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount(
                "/auth",
                rocket::routes![
                    passkey_login_start,
                    passkey_login_finish,
                    passkey_remove,
                    session_login
                ],
            );
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    /// Fails if: the passkey arm is dropped or moved below the auth arm (the
    /// rows read "auth" / "auth_delete"), the limit is left to the default
    /// (20), or a passkey route gets a counter of its own (the burst below
    /// would not run out).
    #[test]
    fn passkey_routes_have_their_own_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = passkey_client();

        // The resolver, including the versioned prefix
        for (method, path, expected) in [
            ("POST", "/auth/passkey/register/start", "passkey"),
            ("POST", "/auth/passkey/register/finish", "passkey"),
            ("POST", "/auth/passkey/login/start", "passkey"),
            ("POST", "/auth/passkey/login/finish", "passkey"),
            ("POST", "/auth/passkey/assert/start", "passkey"),
            ("GET", "/auth/passkey", "passkey"),
            ("PATCH", "/auth/passkey/01ABC", "passkey"),
            // Not the generous sign-out counter
            ("DELETE", "/auth/passkey/01ABC", "passkey"),
            ("POST", "/0.8/auth/passkey/login/start", "passkey"),
            ("POST", "/0.8/auth/passkey/login/finish", "passkey"),
            ("DELETE", "/0.8/auth/passkey/01ABC", "passkey"),
            // A route that may come later still lands here
            ("POST", "/auth/passkey/signup/start", "passkey"),
            // The rest of /auth is as it was
            ("POST", "/auth/session/login", "auth"),
            ("PUT", "/auth/mfa/ticket", "auth"),
            ("POST", "/auth/account/create", "auth"),
            ("DELETE", "/auth/session/01ABC", "auth_delete"),
            // A whole segment is matched, not a prefix
            ("POST", "/auth/passkeys/login/start", "auth"),
        ] {
            let request = match method {
                "POST" => client.post(path),
                "PUT" => client.put(path),
                "PATCH" => client.patch(path),
                "DELETE" => client.delete(path),
                _ => client.get(path),
            };
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                (expected, None),
                "{method} {path}"
            );
        }
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("passkey"), 15);
        assert_eq!(
            DeltaRatelimits.resolve_bucket_limit("passkey"),
            DeltaRatelimits.resolve_bucket_limit("auth"),
            "sized like the auth bucket"
        );

        // Through the fairing, with no session: both sign-in steps and the
        // removal spend one counter, keyed by the caller's address, and
        // password login keeps its own
        let start = client.post("/auth/passkey/login/start").dispatch();
        assert_eq!(start.status(), Status::Ok);
        assert_eq!(limit(&start), 15);
        let finish = client.post("/auth/passkey/login/finish").dispatch();
        assert_eq!(finish.status(), Status::Ok);
        assert_eq!(bucket(&finish), bucket(&start));
        assert_eq!(
            finish.headers().get_one("X-RateLimit-Remaining"),
            Some("13"),
            "the second step spent the first step's counter"
        );
        let login = client.post("/auth/session/login").dispatch();
        assert_eq!(login.status(), Status::Ok);
        assert_ne!(bucket(&login), bucket(&start));

        // Two spent; thirteen more fit the window, then every passkey route
        // is refused before it runs
        for _ in 0..13 {
            assert_eq!(
                client.post("/auth/passkey/login/finish").dispatch().status(),
                Status::Ok
            );
        }
        for refused in [
            client.post("/auth/passkey/login/finish"),
            client.post("/auth/passkey/login/start"),
            client.delete("/auth/passkey/01ABC"),
        ] {
            assert_eq!(refused.dispatch().status(), Status::TooManyRequests);
        }

        // Password login is untouched
        assert_eq!(
            client.post("/auth/session/login").dispatch().status(),
            Status::Ok
        );
    }

    /// Fails if: a recovery route leaves the passkey counter (the passkey
    /// arm is narrowed or moved below the auth arm), or an add-an-email
    /// route stops resolving to "auth" (it sits under /auth/account, not
    /// /auth/passkey, so the passkey arm does not match it) or falls to
    /// "any".
    #[test]
    fn recovery_and_add_email_routes_resolve_to_their_buckets() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = passkey_client();

        // The resolver, including the versioned prefix. Every route here is
        // a POST.
        for (path, expected) in [
            ("/auth/passkey/recover/send", "passkey"),
            ("/auth/passkey/recover/start", "passkey"),
            ("/auth/passkey/recover/finish", "passkey"),
            ("/0.8/auth/passkey/recover/send", "passkey"),
            ("/0.8/auth/passkey/recover/start", "passkey"),
            ("/0.8/auth/passkey/recover/finish", "passkey"),
            // The rest of sign-up shares it too
            ("/auth/passkey/signup/code", "passkey"),
            ("/auth/passkey/signup/resend", "passkey"),
            ("/auth/passkey/signup/options", "passkey"),
            ("/auth/passkey/signup/finish", "passkey"),
            // Add an email: an account route, on the login and MFA counter
            ("/auth/account/email/add/start", "auth"),
            ("/auth/account/email/add/finish", "auth"),
            ("/0.8/auth/account/email/add/start", "auth"),
            ("/0.8/auth/account/email/add/finish", "auth"),
        ] {
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*client.post(path)),
                (expected, None),
                "POST {path}"
            );
        }

        // Through the fairing. Nothing is mounted at these paths, so each
        // request 404s after the fairing has counted it. With no session,
        // recovery is keyed by the caller's address and spends the counter
        // passkey sign-in spends.
        let login = client.post("/auth/passkey/login/start").dispatch();
        assert_eq!(limit(&login), 15);
        let send = client.post("/auth/passkey/recover/send").dispatch();
        assert_eq!(limit(&send), 15);
        assert_eq!(bucket(&send), bucket(&login));
        let finish = client.post("/auth/passkey/recover/finish").dispatch();
        assert_eq!(bucket(&finish), bucket(&login));
        assert_eq!(
            finish.headers().get_one("X-RateLimit-Remaining"),
            Some("12"),
            "recovery spent the passkey counter"
        );

        // Add an email spends the counter password login spends, not the
        // passkey one
        let password = client.post("/auth/session/login").dispatch();
        assert_eq!(limit(&password), 15);
        let add_start = client.post("/auth/account/email/add/start").dispatch();
        assert_eq!(limit(&add_start), 15);
        assert_eq!(bucket(&add_start), bucket(&password));
        let add_finish = client.post("/auth/account/email/add/finish").dispatch();
        assert_eq!(bucket(&add_finish), bucket(&password));
        assert_eq!(
            add_finish.headers().get_one("X-RateLimit-Remaining"),
            Some("12"),
            "add-an-email spent the auth counter"
        );
        assert_ne!(bucket(&add_start), bucket(&send));
    }

    #[rocket::post("/guest")]
    fn guest_create() {}

    #[rocket::post("/guest/upgrade/start")]
    fn guest_upgrade_start() {}

    #[rocket::post("/guest/upgrade/finish")]
    fn guest_upgrade_finish() {}

    /// The guest routes next to password login and passkey sign-in, on the
    /// same database-free Rocket as `client()`
    fn guest_client() -> Client {
        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount(
                "/auth",
                rocket::routes![
                    guest_create,
                    guest_upgrade_start,
                    guest_upgrade_finish,
                    session_login,
                    passkey_login_start
                ],
            );
        Client::untracked(rocket).expect("rocket builds without a database")
    }

    /// Fails if: the guest arm is dropped or moved below the auth arm (the
    /// rows read "auth"), the limit is left to the default (20) or raised to
    /// the auth one, a guest route gets a counter of its own (the burst
    /// below would not run out), or the arm matches a prefix instead of the
    /// whole segment.
    #[test]
    fn guest_routes_have_their_own_bucket() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let client = guest_client();

        // The resolver, including the versioned prefix
        for (method, path, expected) in [
            ("POST", "/auth/guest", "guest"),
            ("POST", "/auth/guest/upgrade/start", "guest"),
            ("POST", "/auth/guest/upgrade/finish", "guest"),
            ("POST", "/0.8/auth/guest", "guest"),
            ("POST", "/0.8/auth/guest/upgrade/start", "guest"),
            ("POST", "/0.8/auth/guest/upgrade/finish", "guest"),
            // Not the generous sign-out counter, whatever the method
            ("DELETE", "/auth/guest", "guest"),
            ("DELETE", "/auth/guest/upgrade/start", "guest"),
            // The rest of /auth is as it was
            ("POST", "/auth/session/login", "auth"),
            ("POST", "/auth/account/create", "auth"),
            ("PUT", "/auth/mfa/ticket", "auth"),
            ("POST", "/auth/passkey/login/start", "passkey"),
            ("DELETE", "/auth/session/01ABC", "auth_delete"),
            // A whole segment is matched, not a prefix
            ("POST", "/auth/guests", "auth"),
            ("POST", "/auth/guestbook/upgrade/start", "auth"),
        ] {
            let request = match method {
                "POST" => client.post(path),
                "PUT" => client.put(path),
                "DELETE" => client.delete(path),
                _ => client.get(path),
            };
            assert_eq!(
                DeltaRatelimits.resolve_bucket(&*request),
                (expected, None),
                "{method} {path}"
            );
        }
        assert_eq!(DeltaRatelimits.resolve_bucket_limit("guest"), 5);
        assert!(
            DeltaRatelimits.resolve_bucket_limit("guest")
                < DeltaRatelimits.resolve_bucket_limit("auth"),
            "tighter than the auth bucket"
        );

        // Through the fairing, with no session: creation and both upgrade
        // steps spend one counter, keyed by the caller's address, and
        // password login and passkey sign-in keep their own
        let create = client.post("/auth/guest").dispatch();
        assert_eq!(create.status(), Status::Ok);
        assert_eq!(limit(&create), 5);
        let start = client.post("/auth/guest/upgrade/start").dispatch();
        assert_eq!(start.status(), Status::Ok);
        assert_eq!(bucket(&start), bucket(&create));
        let finish = client.post("/auth/guest/upgrade/finish").dispatch();
        assert_eq!(finish.status(), Status::Ok);
        assert_eq!(bucket(&finish), bucket(&create));
        assert_eq!(
            finish.headers().get_one("X-RateLimit-Remaining"),
            Some("2"),
            "the upgrade steps spent the creation's counter"
        );
        let login = client.post("/auth/session/login").dispatch();
        assert_eq!(login.status(), Status::Ok);
        assert_ne!(bucket(&login), bucket(&create));
        let passkey = client.post("/auth/passkey/login/start").dispatch();
        assert_eq!(passkey.status(), Status::Ok);
        assert_ne!(bucket(&passkey), bucket(&create));

        // Three spent; two more fit the window, then every guest route is
        // refused before it runs
        for _ in 0..2 {
            assert_eq!(
                client.post("/auth/guest").dispatch().status(),
                Status::Ok
            );
        }
        for refused in [
            client.post("/auth/guest"),
            client.post("/auth/guest/upgrade/start"),
            client.post("/auth/guest/upgrade/finish"),
        ] {
            assert_eq!(refused.dispatch().status(), Status::TooManyRequests);
        }

        // Password login and passkey sign-in are untouched
        assert_eq!(
            client.post("/auth/session/login").dispatch().status(),
            Status::Ok
        );
        assert_eq!(
            client.post("/auth/passkey/login/start").dispatch().status(),
            Status::Ok
        );
    }

    #[rocket::post("/pair")]
    fn tv_pair() {}

    #[rocket::post("/pair/approve")]
    fn tv_pair_approve() {}

    #[rocket::get("/device/servers")]
    fn tv_device_servers() {}

    #[rocket::post("/home/checkin")]
    fn tv_home_checkin() {}

    #[rocket::delete("/devices/<_id>")]
    fn tv_remove_device(_id: &str) {}

    /// Fails if: a TV arm is dropped or falls behind the general one, a limit
    /// changes, starting and deciding a pairing count apart, or an arm matches
    /// a prefix instead of the whole segment.
    #[test]
    fn tv_routes_have_their_own_buckets() {
        use revolt_ratelimits::ratelimiter::RatelimitResolver;

        let rocket = rocket::build()
            .manage(RatelimitStorage::new(DeltaRatelimits))
            .attach(RatelimitFairing)
            .mount("/", revolt_ratelimits::rocket::routes())
            .mount(
                "/tv",
                rocket::routes![
                    tv_pair,
                    tv_pair_approve,
                    tv_device_servers,
                    tv_home_checkin,
                    tv_remove_device
                ],
            );
        let client = Client::untracked(rocket).expect("rocket builds without a database");

        // The resolver, including the versioned prefix
        for (method, path, expected) in [
            ("GET", "/tv", "tv"),
            ("GET", "/tv/servers/01ABC", "tv"),
            ("POST", "/tv/servers/01ABC/sign_in", "tv"),
            // A whole segment is matched, not a prefix
            ("DELETE", "/tv/devices/01ABC", "tv"),
            ("POST", "/tv/pair", "tv_pair"),
            ("POST", "/tv/pair/01ABC/poll", "tv_pair"),
            ("POST", "/tv/pair/approve", "tv_pair"),
            ("DELETE", "/tv/device", "tv_device"),
            ("GET", "/tv/device/servers", "tv_device"),
            ("DELETE", "/tv/home", "tv_home"),
            ("POST", "/tv/home/checkin", "tv_home"),
        ] {
            for prefix in ["", "/0.8"] {
                let path = format!("{prefix}{path}");
                let request = match method {
                    "POST" => client.post(path.as_str()),
                    "DELETE" => client.delete(path.as_str()),
                    _ => client.get(path.as_str()),
                };
                assert_eq!(
                    DeltaRatelimits.resolve_bucket(&*request),
                    (expected, None),
                    "{method} {path}"
                );
            }
        }
        for (bucket, limit) in [
            ("tv", 20),
            ("tv_pair", 10),
            ("tv_device", 30),
            ("tv_home", 30),
        ] {
            assert_eq!(DeltaRatelimits.resolve_bucket_limit(bucket), limit, "{bucket}");
        }

        // Through the fairing: four counters, and one for all of pairing
        let pair = client.post("/tv/pair").dispatch();
        assert_eq!(pair.status(), Status::Ok);
        assert_eq!(limit(&pair), 10);
        let approve = client.post("/tv/pair/approve").dispatch();
        assert_eq!(bucket(&approve), bucket(&pair));
        assert_eq!(
            approve.headers().get_one("X-RateLimit-Remaining"),
            Some("8")
        );
        let device = client.get("/tv/device/servers").dispatch();
        assert_eq!(limit(&device), 30);
        let home = client.post("/tv/home/checkin").dispatch();
        assert_eq!(limit(&home), 30);
        let app = client.delete("/tv/devices/01ABC").dispatch();
        assert_eq!(limit(&app), 20);
        let mut buckets = vec![bucket(&pair), bucket(&device), bucket(&home), bucket(&app)];
        buckets.sort();
        buckets.dedup();
        assert_eq!(buckets.len(), 4);
    }
}
