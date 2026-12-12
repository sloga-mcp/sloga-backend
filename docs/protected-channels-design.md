# Protected Channels: Design Contract (Slice 1, Foundation)

Status: **W0 CONTRACT** (written 2026-10-01 against `origin/acutest` 781122d9, desktop
`origin/master` f566be7, frontend `origin/main` 49ac438d).
Source of truth for scope: the approved plan `cozy-cooking-pretzel.md` ("Protected Channels:
Roadmap + Slice 1"). This document pins every format, rule and surface that the later waves
(W1 backend data, W2 backend routes, W3 native, W4 SDK + frontend) implement. Where this
document and the plan disagree, the plan wins on scope and this document wins on formats;
report the disagreement.

**S2 additions (S2-W0, 2026-10-26, #187).** Slice 2 (membership hardening) is added to this
contract against branch `feat/protected-s2` at `be915a8d`, from the approved plan
`protected-s2-membership-plan.md` (decisions S2-D1 to S2-D44; S2a is what the beta needs,
S2b the follow-ups). New text is marked **DECISION (S2-W0)**; S1 text that an S2 decision
replaces is kept and marked "S2 replaces". S2b items are marked "[S2b]" and are specified as
formats only unless stated. The S2 index entries are #187 to #239 (section 12; #212 to #223
are the fix round of the S2-W0 wave audit, #224 to #232 its second round, #233 the S2-W1
wave audit, #234 to #239 the S2-W3 native doc pass).

**S2-W3 native doc pass (2026-11-12, #234 to #239).** Text marked "As built (S2-W3)" records
what the native wave does at desktop `feat/protected-s2-native` `876c034`, read from the
code; where it differs from earlier text here, the earlier text is kept and the difference
is stated. It covers the S3-N0 envelope v2 decoder (3.6.1), the native command and storage
changes (8.2 to 8.4), the 4.4.1 rules as built, the #223 supersession, and a release note
(rolling back past S2 is unsafe, 8.2).

**S4 additions (S4-W0, 2026-11-11, #240).** Slice 4 (history sharing, protecting a channel
that already has messages, the opt-in wipe of the pre-protect history, text tables in key
backup) is added to this contract from the approved plan `protected-s4-history-plan.md`
(decisions S4-D1 to S4-D23 and S4-D2b; approved 2026-10-25 with every recommended default,
O-1 to O-18; its plan-audit items are cited here as S4-PA-1 to S4-PA-21 and its re-review items
as S4-RR-1 to S4-RR-7). S4 stacks on S2: it consumes S2's v2 seat list and its `history:`,
`history_boundary:` and `pre_history:` lines (4.1.1), S2's catch-up pager (6.3) and S2's
events. New text is marked **DECISION (S4-W0)**; text that S4 changes is kept and marked "S4
replaces" or "S4 extends". S4b items are marked "[S4b]" (own-device history in hidden mode
over Olm, O-4; the native confirmation before an honest new device of a seated user walks
history, O-17); everything else is S4a. What the plan did not settle was put to the S4-W0
crypto-lens audit; its rulings are recorded in #283 and its fixes in #285 to #299. The S4
index entries are #240 to #325 (section 12; #300 is the planner's 40 KiB cap ruling,
#301 to #309 the second fix round, #310 to #316 the S4-W2 doc pass, #317 to #325 the S4-W3
doc pass).

**S4-W2 backend doc pass (2026-11-21, #310 to #316).** Text marked "As built (S4-W2)" records
what the S4 backend waves W1 and W2 built on `feat/protected-s4` (base `952b007b` plus the W2
lanes), read from the code. Where it differs from earlier S4 text, the earlier text is kept
and the difference is stated, except where a planner ruling replaces it (F1, F2 and F3 of
the W1 wave audit's fix round; R-REJOIN, R-WELCOME and R-WIPEJOB of W2): that text is
rewritten in place and says so. It also carries the server half of the minimum text
protocol (the S4 plan's 2026-11-11 appendix, 8.3 "Text protocol").

**S4-W3 native doc pass (2026-11-23, #317 to #325).** Text marked "As built (S4-W3)" records
what the S4 native wave W3 built on `feat/protected-s4-native` (base `94ba1c84`, read at
`b688f121`) and the backend's `MlsCommitInfo.created_at` (lane W3-BE on `feat/protected-s4`),
read from the code. Where it differs from earlier S4 text, the earlier text is kept and the
difference is stated, except where the W3 wave audit and its fix lanes replaced a rule: 3.14.7
"Merged roster", the step 9 bullet of 3.9 "S4" and the provenance claim of the 3.14.2 seal are
rewritten in place and say so. Nothing of S4 is landed or enabled. R31 and #321 list what is
still open before the `history_setting` flag may be turned on.

**S3 additions (S3-B0, 2026-11-27, #326 to #338).** Slice 3 (encrypted channel files) is
added to this contract against branch `feat/protected-s3` at acutest `9fae0181`, from the
approved plan `protected-s3-attachments-plan.md` (decisions D-1 to D-13; its plan-audit items
are cited as S3-PA, e.g. S3-PA M-1) and the backend wave contracts
`protected-s3-BE-addendum.md` ("Pinned names"). New text is marked **DECISION (S3-B0)** where
the plan or the addendum did not fix it, and "S3" elsewhere; S1 text that S3 changes is kept
and marked "S3 replaces" or "S3 extends". The server side is section 7.7; the amendments are
in 1.1, 1.3 (R35, R36), 2.6, 2.7, 3.6, 7.1, 7.3 and 7.6. Native and client details stay in
the plan (sections 2.3, 2.4, 2.7 and the "Pinned signatures" table); this document records only
what the server and the envelope must agree on. Nothing of S3 is landed or enabled.

**S3 fix round BE-FR1 (2026-11-28, #339 to #343).** The B0+B1 wave audit accepted #327,
#330, #331, #333 and #334, and #332 except "zeroes the storage doc" (overturned, #339). The
fix round adds `ProtectedStorageShareFull` (#340), the per-channel egress budget (#341) and
`server_id` on the blob row, which amends R36 (#342), and corrects the drift the audit found
(#343). Text it changes is rewritten in place and marked "BE-FR1"; the amendments are in 1.3
(R36), 2.7, 7.1, 7.6 and 7.7 (7.7.12 is new).

**S3 wave B2 and fix round BE-FR2 (2026-11-30, #344 to #351).** The two autumn routes are
built (branch commit `1fee9e4a`) and the B2 wave audit's fix round is applied on top.
Section 7.7 now describes them as built: the upload contract (#344), the upload check order
with `SendMessage` and the lost signer (#345), the spawned task and the upload deadlines
(#346), the per-member egress share, which replaces the per-user hourly budget of #341
(#347), the fetch order (#348), the sentences owed from BE-FR1 and the re-key rule (#349),
the accepted residuals (#350) and the client-facing answers (#351). Text it changes is
rewritten in place and marked "B2" or "BE-FR2"; the amendments are in 7.1, 7.6 and 7.7
(7.7.13 and 7.7.14 are new). Nothing of S3 is deployed or enabled.

**S3 wave B3 and fix round BE-FR3 (2026-12-01, #352 to #360).** The send with files, the
claim and the delete paths are built (branch commit `73ea25f9`) and the B3 wave audit's fix
round is applied on top: the answers of a send with `blob_ids` (#352), insert first and claim
second (#353), a held blob stays claimable (#354), marks before the row delete (#355), the
channel cascade's mark after its commit (#356), marks in pages (#357), what the reconciler
must treat as gone (#358), the root advert (#359) and the client's send rules (#360). Text it
changes is rewritten in place and marked "B3" or "BE-FR3"; the amendments are in 2.6, 7.1,
7.3 and 7.7. Nothing of S3 is deployed or enabled.

**S3 wave B4 (2026-12-01, #361 to #371).** The reconciler is built on top of `1e590fbd`. This
document now describes it as built: the task (#361), what arm (b) judges and never judges
(#362), why its grace is enough (#363), the sweep (#364), rows that cannot be decoded (#365),
the listings and their index (#366), no sweep of stale multipart uploads (#367) and the
flag-on checklist (#368). It also corrects who can carry `blob_ids` (#369), adds the client
rules owed to 9.2 (#370) and the drift left over from BE-FR3 (#371). Text it changes is
rewritten in place and marked "B4"; the amendments are in 1.1, 2.6, 2.7, 3.10, 7.1, 7.5, 7.7
and 9.2 (7.7.15 is new). The `attachments` flag must not go on before B4 is deployed. Nothing
of S3 is deployed or enabled.

**S3 fix round BE-FR4 (2026-12-01, #372 to #378).** The B4 wave audit's fix round is applied on
top of `2e36c7cc`: the reason `Reconciled` and the ages a `Deleted` row waits before its object
is destroyed (#372; the 24 hours confirmed by the owner, #381), the sweep's caps, the database
breaker and the fairer mark fallback (#373), the legal hold read again and again (#374), the
timeout on the object delete (#375), "nothing was stored" against "possibly delivered" (#376),
the longer flag-on checklist with a rollback floor (#377), and the new tests and residuals
(#378). Text it changes is rewritten in place and marked "BE-FR4"; the amendments are in 1.3
(R36), 3.10, 7.3, 7.5, 7.7 and 9.2. Nothing of S3 is deployed or enabled.

**S3 wave B5 (2026-12-01, #379 to #381).** The storage meter's two delta reads are built on top
of `b7265c1d`: the channel's storage for seated members (#379) and the owner's breakdown per
member (#380), both in 7.7.16 (new). The owner answered "Yes, 24 hours" for the wait of a
`Reconciled` row (#381; 7.7.5, 7.7.15). Nothing of S3 is deployed or enabled.

**S3 fix round B5-FR (2026-12-02, #382).** The B5 audit's fixes on top of `319f358d`. By the
owner's word ("Yes, sent files only") the owner's list counts the files in sent messages only;
a row that cannot be true is left out and counted, and the answer then says `partial`; the
list's read has a time limit; new tests for a staff owner and a second session; the flag-on
checklist gains the same flags on delta and autumn (#382; 7.7.15, 7.7.16). Text it changes is
marked "B5-FR". Nothing of S3 is deployed or enabled.

**S3c, Phase 4 slice 2 (2026-12-11, #384).** Chunked uploads of channel files, built on top of
`232644c3`: the `ProtectedChannel` session kind, `reserved_until`, the daily release cap and the
owner's release of uploads under way, all in 7.7.17 (new). It closes the `upload_sessions`
question of 7.7.10 (OD-R5-1). Text it changes is marked "Phase 4 slice 2"; the amendments are in
7.7.1, 7.7.3, 7.7.5, 7.7.9, 7.7.10, 7.7.13, 7.7.14 and 7.7.16. `[features.e2ee_attachments]`
ships with `enabled = false`.

How to read it:

- **MUST / MUST NOT / SHOULD** are normative.
- Every choice the plan did not fix is marked **DECISION (W0):** so the wave audit can check
  it. Section 12 indexes them.
- "Server" means the delta/database backend; "native" means `e2ee-core` (+ the Tauri command
  layer in `src-tauri/src/e2ee.rs`); "bridge" means `components/client/e2ee.ts`; "SDK" means
  stoat.js.
- Related documents: `docs/e2ee-design.md` (device model, section 8 enforcement notes),
  `docs/e2ee-media-mls-plan.md` (MLS stack this reuses: section 1.2 to 1.5, 2, 3, 5.6).

---

## 0. Conventions used by every format below

### 0.1 Identifier charsets

| Name | Format | Length | Notes |
|---|---|---|---|
| user id, channel id, server id, message id | ULID, Crockford base32, UPPERCASE, `[0-9A-HJKMNP-TV-Z]` | 26 | as minted by the server today |
| client message id (`cid`) | ULID, same charset, minted by the SENDER's native layer | 26 | see 3.6 |
| device id | lowercase hex `[0-9a-f]` | 32 | `is_valid_device_id` (existing) |
| group id | lowercase hex `[0-9a-f]` | 64 | `is_valid_group_id` (existing); text derivation in 3.1 |
| Ed25519 public key | b64 of 32 bytes | 43 | the vodozemac identity key, as already published |
| Ed25519 signature | b64 of 64 bytes | 86 | |

**b64** everywhere in this document means the standard alphabet (`A-Z a-z 0-9 + /`),
**unpadded**, canonical (`base64::engine::general_purpose::STANDARD_NO_PAD`, the house
encoding of the existing E2EE and MLS models). Decoders MUST reject padding, whitespace,
the URL-safe alphabet and non-canonical trailing bits.

### 0.2 Integers and times

Integers in canonical text are ASCII decimal, no sign, no leading zeros (`0` itself is `0`),
no separators. Timestamps are milliseconds since the Unix epoch, UTC. Epochs are MLS epochs
(`u64` natively, `i64` server-side, always `0 <= epoch <= 2^53 - 1` so JSON numbers survive
JavaScript).

### 0.3 Newline-canonical payloads

Every signed text payload in this document follows the house pattern of
`models/mls/model.rs` and `e2ee-core/src/canonical.rs`:

- UTF-8; lines joined by a single LF (`0x0A`); **no trailing LF**; no CR; nothing trimmed.
- The first line is a versioned domain-separation context string.
- Every field is charset-constrained so it can never contain LF, `,` or `:` where those are
  separators. Builders MUST **reject** an out-of-charset input; nothing is ever escaped.
- Labeled lines are `label:value` with no space after the colon.
  **DECISION (W0):** the new formats use labeled lines (the `identity_payload` style) rather
  than the bare positional lines of the MLS builders, because two of them carry lists that
  can be empty and an empty labeled line (`replies:`) is unambiguous on sight.

### 0.4 Context strings (WIRE FORMAT, never rename)

| Literal | Used for | Section |
|---|---|---|
| `sloga/text/v1` | MLS exporter label for the epoch key | 3.3 |
| `sloga-text-v1` | AAD context field | 3.5 |
| `sloga-text-sig-v1` | message signature payload | 3.7 |
| `sloga-text-group-v1` | text group id derivation | 3.1 |
| `sloga-seat-list-v1` | seat list body | 4.1 |
| `sloga-owner-handover-v1` | owner handover statement | 4.6 |
| `sloga-seat-list-v2` | seat list body v2 (S2) | 4.1.1 |
| `sloga-text-group-v2` | text group id derivation v2 (S2) | 3.1.1 |
| `sloga-channel-authority-v1` | channel authority (S2) | 4.10 |
| `sloga-text-commit-ad-v2` | commit `authenticated_data` v2 (S2) | 3.12.1 |
| `sloga-text-join-v1` | Text join intent payload (S2) | 3.13 |
| `sloga-owner-succession-v1` | owner succession statement ([S2b], format only) | 4.11 |
| `sloga/text/history/v1` | MLS exporter label for the history key (S4) | 3.14.1 |
| `sloga-text-history-link-v1` | history link AD context field (S4) | 3.14.5 |
| `sloga-text-history-link-sig-v1` | history link signature payload (S4) | 3.14.5 |

The first three are fixed by the plan. The last three are **DECISION (W0)**. Like the
existing `acutest:e2ee:*` literals, each is a protocol constant: changing one is a protocol
migration with a compatibility matrix, never a find-and-replace. Native and server each
carry their own copy and the section 5 vectors pin them byte-for-byte.

**DECISION (S2-W0), #188.** The last six rows are S2's (plan S2-D1 to S2-D6). No S1 literal
is renamed: every v1 builder and parser stays, for flag-off and dev data (7.1 `formats_v2`).
Section 5.8 pins the six new literals byte for byte.

**DECISION (S4-W0), #241.** The last three rows are S4's; their names are the plan's (S4-D1
and its pinned cross-file contracts). No S1 or S2 literal is renamed. The seal label of the
native history-key table, `sloga-text-history-key` (3.14.2), is a local store constant like
W3's `sloga-text-epoch-key`, not a wire literal; 5.9 pins it with the three above.

---

## 1. Scope and threat model

### 1.1 Slice 1 scope

**In:** the `protected` channel flag and an admin-granted entitlement; the owner protects a
channel and seats members explicitly with an owner-signed seat list; one MLS **text** group
per protected channel; encrypted text send, receive and history on Tauri desktop
(Windows/macOS); fail-closed refusals on server and client; a static shield and a "Not
available on this device" state; flag `[features.protected_channels]`, OFF by default.

**Out (refused or absent in S1):** attachments (refused), message edits (refused), history
for new members or new devices, billing, Android/Linux/Electron/iOS/web composers, franking,
animation, the permission-loss reconciler, admin delegation of signing, whole-server mode,
protecting a channel that already has messages.

**HOLD (plan finding 12):** no production flag-on and no non-admin grant until S2 ships. S1
does not react to a seated member losing ViewChannel (see 6.4); the owner sees "seated without
access" and must unseat by hand.

**HOLD (W2 audit A2, #178):** no flag-on of `[features.protected_channels]` at all, beta
included, before residual R24 (the Call-create oracle, 1.3) is fixed in S2.

**S2 (S2-W0, #190, #201).** Both HOLDs stay until S2a has landed, its live leg has passed
and the owner says go (plan; a production flag-on is a separate go). S2a replaces 6.4 with
the reconciler and closes R24 with the viewer-bound group id (3.1.1); the R24 fix applies to
channels on a v2 list, and a channel enters v2 only while `formats_v2` is on (7.1, #218), so
flipping that flag is part of lifting the HOLD.

**S4 (S4-W0, #240).** S4a takes three items out of "Out": history for new members and for a
member's new device, under the owner's per-channel setting, default visible (3.14); protecting
a channel that already has messages, with a permanent "protected from here" divider and an
opt-in, owner-signed deletion of the earlier unencrypted history (4.1.1, 7.2, 9.5); and text
tables in key backup (8.5; O-7 taken as S4a). Still out: own-device history in hidden mode
([S4b], O-4), a plaintext cache for kicked members (O-5), content search over the pre-protect
plaintext (O-12) and threads in a protected channel (O-11). **Rollout:** S4 adds the flag
`history_setting` (7.1) beside S2's `formats_v2`; both stay off in production and flip only
when every protected device runs S4. The HOLDs above are unchanged.

**S3 (S3-B0, #326). S3 replaces "attachments (refused)" in "Out".** Attachments are no
longer refused outright: a protected channel carries **encrypted channel files**, AE2A
ciphertext blobs owned by the channel (7.7), whose keys ride only inside the encrypted
envelope (3.6 "S3"). What stays refused, forever: the plaintext `attachments` field on a
protected send (7.3), plaintext Autumn uploads into a protected channel, and `blob_ids` on
anything that is not a protected send (2.6 "S3"). The slices, in order (D-1): **S3a** files up
to 20 MB on the existing one-shot path; **S3b** up to 90 MB for the channel scope only (DMs
stay 20 MiB); **S3c** up to the D-13 tiers (7.7.9) on Phase 4's chunked sessions. **Rollout:**
a separate flag `[features.protected_channels] attachments` (default `false`, 7.1 "S3") gates
the file routes. It stays off until every protected device carries the envelope v2 decoder
(S3-N0, landed in S2 native, 3.6.1), and S9 makes delta refuse to start with both
`attachments` and S9's franking on until the S3 plus S9 file item lands (S9-D14a). The HOLDs
above are unchanged. What else must hold before the flag goes on is in 7.7.15 (B4, #368).

### 1.2 Trust model

The server is a **Delivery Service plus directory**: it stores ciphertext, arbitrates one
commit per epoch, keeps the seat registry and relays the owner-signed seat list. It holds no
group secret, epoch secret, exporter output, epoch key or message key, ever (locked decision
4 of the media plan, unchanged).

The trust anchor is the **owner-signed seat list** plus the owner identity **pinned on each
member's device** (section 4). Membership growth requires the signed list; membership
shrinkage needs no signature.

A hostile or compromised server (or an operator with database access):

| Can | Cannot |
|---|---|
| Read all metadata: who is seated, who sends, when, to which channel, ciphertext length, and reactions (plaintext emoji metadata, 7.4) | Read message text or reply targets (both inside the ciphertext) |
| Withhold, delay, reorder or drop messages, commits and Welcomes (availability) | Make a member accept a message under a forged sender: the Ed25519 signature is checked against the identity key bound in the sender's MLS leaf at that epoch (3.9) |
| Strip the `protected` flag in API responses | Make a pinned client send plaintext or upload a file: the local protected pin (9.4) refuses |
| Withhold a server-forced removal (kick/ban/leave) or falsely clear `pending_removals` | Make a member re-admit the removed user without a newer signed list (6.2 forced-removal memory) |
| Suppress an owner unseat from MEMBERS: refuse to sequence every commit from the owner's device and keep serving the old list to every other member. Members stay green; the owner's own shield goes `unverified` (residual R11) | Do so once ANY commit carrying the newer list is sequenced: every text commit embeds the committer's full signed seat list in MLS `authenticated_data` (3.12), and every member verifies and adopts it under its owner pin before decrypting |
| Make a member decrypt a commit whose embedded seat list is forged or signed by an unpinned key, or use an older embedded list to re-admit someone a newer list dropped | Every receiver verifies the embedded list BEFORE decrypting, and a failure is a poisoned epoch, loud (3.12.3). An older valid list is never adopted, and Adds are always checked against the newest held list (3.12.3 steps 3 and 6) |
| Serve an older seat list to a client that has seen a newer one | Make that client accept it: anti-rollback (4.4) |
| Claim a different owner (`server.owner`) | Make a client accept a seat list from a non-pinned signer without a pinned-key handover or a blocking native confirmation (4.5) |
| Inject plaintext messages into a protected channel's history | Make them render as normal messages: they render as a loud marker (9.3) |
| Relay a Welcome for a different channel's group | Make the joiner accept it: the text group id is derived from the channel id (3.1) and checked before any key derivation |
| Register an extra device for a seated user (directory control) | Do so invisibly: a "new device joined" marker is shown; see residual R1 |

**S4 (S4-W0, #242).** On a channel protected with history (a non-empty boundary B, 4.1.1)
the row "Inject plaintext messages" is qualified, and two rows are added:

| Can | Cannot |
|---|---|
| Inject a plaintext row whose id is at or below the signed boundary B (it mints the ids) | Make it render below the divider or as protected: it shows above the permanent "Messages above weren't protected" divider with the trust of an unprotected channel (residual R29); after a wipe, for any id above B, and for any ULID time after the earliest held list's `issued_at`, it is the red marker (9.5) |
| Store, withhold or drop history links (3.14) | Read one: a link is AEAD ciphertext under an MLS exporter output the server never holds, and a device removed from the group cannot open the link of its removal epoch or any later one (3.14.1) |
| Serve a moved boundary, an un-wiped list or a list that marks injected plaintext as old | Make a client accept it: B, `pre_history` and `history` live in the owner-signed, anti-rollback seat list; B is immutable and never later than the list's `issued_at` (4.1.1, 4.4.1) |

The Delivery Service rule is unchanged: no group secret, exporter output or key is ever
server-side. History links are ciphertext (3.14) and the key-backup text section rides inside
the existing passphrase-sealed backup (8.5). Visible history WIDENS R1 and R3 (S4-D2b; 1.3).

### 1.3 Documented residuals (accepted for S1)

- **R1. Injected extra device of a seated user.** The server controls the device directory. A
  device it registers for a seated user U will be TOFU-pinned and admitted by members (U is on
  the signed list and within `device_cap`), and can then read the channel. This is the same
  risk as E2EE DMs. Mitigation: a visible "new device joined" marker (9.3) and slice-5 safety
  numbers. Not closed in S1.
  **S4 (S4-W0, S4-D2b, #243): widened by visible history.** Before S4 an injected device
  read from its join epoch on. On a channel whose history is visible it walks the history-link
  chain (3.14) back to the most recent point history became visible and reads everything
  visible from there. An MLS exporter cannot exclude a member, so an injected device running
  attacker code derives `hist_key(j)` from its own leaf like any member. Mitigations: the "new
  device joined" marker says the device can read the channel's history (9.5); the owner's
  visible-mode copy says so (9.5); and [S4b] (O-17) an HONEST client on a new device of an
  already-seated user walks history only after a native confirmation on one of that user's
  existing devices, when one exists. That is a speed bump against account takeover through
  the real app, NOT a fix for R1, whose mitigation stays device verification and safety
  numbers.
- **R2. Non-repudiation.** Messages are signed with the long-term vodozemac identity key, so
  authorship is provable to third parties (unlike deniable Olm). This is deliberate (it is
  what S9 franking and reporter-side reports build on) and must be stated in the consent copy.
- **R3. Megolm-like epoch-key retention.** Native keeps every epoch key it ever derived
  (`mls_text_epoch_keys`) so history stays readable. Compromise of a device's store reveals
  all history that device could read; there is no forward secrecy at rest. MLS forward
  secrecy still covers the in-transit handshake.
  **S4 (S4-W0, S4-D2b, S4-RR-7, #243): widened.** With visible history, compromising ANY
  current member device's store opens all visible history of the channel through the
  server-stored links, which are kept for the group's lifetime (O-6), not only what that device
  derived itself. A compromised key backup whose text section carries history keys (8.5) opens
  the same. Removal still bounds it: a device removed at epoch r cannot open the link held at
  epoch r + 1 or any later one (3.14.1). Native keeps history keys like epoch keys (S4-D4).
- **R4. History lost on logout or a new device until S4.** Text tables are excluded from key
  backup in S1. A new device of a seated user reads only messages from its join epoch on.
  **S4 (S4-W0, S4-D10, #244): closed once the key-backup text section ships (8.5, S4a).** A
  restore brings back the channel's epoch and history keys (re-sealed under the fresh master,
  `source = 'backup'`), its lists, chains, authorities and pins; groups restore as `left`, the
  device rejoins through the normal join path, and it fills the gap between the restored
  epochs and its new join epoch through the link chain when history was visible (6.3 "S4").
  What remains: a section dropped for size (`text_truncated`), epochs truncated oldest first,
  a gap in hidden mode (own-device forwarding is [S4b], O-4), and kicked or banned users who
  log out without a backup (no plaintext cache, O-5). A NEW device of a seated user without a
  backup reads pre-join history only through the chain, so only while history is visible.
- **R5. Welcome stranded by the queue budget until S2.** A Welcome dropped by the per-device
  E2EE queue depth cap leaves the joiner without group state. The joiner's join-intent retry
  (3 retries, media plan 1.4 step 5) then ends in the loud failure state; catch-up is S2.
  **S2 (S2-W0, #203): closed in S2a.** Text commits store their Welcome
  (`MlsCommit.welcome`, 2.5); `deliver()` exempts `mls_welcome` envelopes from the queue
  DEPTH limit (the bytes limit stays) and logs a skip at `warn`; and a device that
  `member_added` lists but that saw no Welcome within 20 s fetches it from
  `GET /mls/groups/:id/welcome` (7.2). Text join intents stay outstanding for 24 h and the
  joiner re-broadcasts with backoff (6.3 "Async Text join"), so silence is never a red state
  (9.1). What remains: a Welcome whose commit row was pruned (R9) is gone (the route gives
  the unknown-group answer and the device sends a rejoin intent), and the route needs
  OpenMLS to keep the KeyPackage private key long enough for a Welcome processed up to 24 h
  late (plan O-12: a spike precedes S2-W1).
- **R6. Length and timing metadata.** Ciphertext length tracks plaintext length (no padding in
  S1, **DECISION (W0)**); send times, sender ids and reactions are visible to the server
  (reply targets are not: they are inside the ciphertext).
- **R7. Colluding removed member + server.** A removed member keeps the epoch keys of the
  epochs it was a member of and can sign valid messages at those epochs. A colluding server
  can insert them into history at any position. Live injection is caught (3.9 step 9); a
  forged backdated history entry is not, beyond the timestamp-skew marker (3.9 step 11).
  **S4 (S4-W0, S4-D5, S4-PA-16, #245; amended by fix F4, #288).** The 3.9 step 9 time
  clause reads the `first_seen_at` of the first held epoch without the sender's leaf. For a
  `backup` row that is the device's own stored value (kept by the restore), and the verdict
  stays `RemovedSender` (red). For a `history_link` row the value is the MINIMUM signed
  `observed_at` across the candidates that carried the accepted keys (3.14.7), and a verdict
  resting on it is INFORMATIONAL only: the grey marker "Timing of this message can't be
  verified", never red. The tradeoff, stated: a removed sender colluding with the server can
  backdate into history anyway (above), so a red verdict on imported timing protected little,
  while one lying writer could otherwise paint honest history red with a small `observed_at`.
  **As built (S4-W3, #319, #323).** `history_link_disputed` rows are informational in the same
  way, and a restore keeps a link-sourced epoch link-sourced (8.5), so a backup and restore
  cannot turn a writer's claimed time into a red verdict. An imported epoch does not mask a
  later local observation either: the red clause is still applied to the first `derived` or
  `backup` epoch without the sender's leaf above it (3.9 "S4" step 9).
- **R8. Server-forced removal is availability-trust.** Kick, ban, leave and account deletion
  remove the user from the group only if the server reports them (6.3). The security-bearing
  removal is the owner's signed unseat, itself subject to R11.
  **S2 (S2-W0, #195, #199, #222).** The Text commit transaction labels each removed device
  (`removed_reasons`, 6.1). Native derives `rejoin` and `own_user` itself and uses the
  server's label only where it cannot check (`pending_removal`, `pending_device`, `revoked`,
  `idle`); it records forced-removal memory whenever the label is `pending_removal`, missing
  or unknown (6.2). Residual cost: the label is unsigned and per-recipient, so a hostile
  server can send members different labels (divergent memory) or label a kick as something
  else (no memory). That is no stronger than its existing power never to report the kick at
  all.
- **R9. Commit retention.** Text commits older than `commit_retention_days` (default 30) are
  pruned. A device offline longer than that cannot catch up and must rejoin (history for the
  gap is lost until S2/S4). **DECISION (W1.5):** `commit_retention_days = 0` means pruning is
  DISABLED (Text commits are kept forever), mirroring `default_device_cap = 0` = unlimited
  (2.5, 7.1).
  **How a pruned gap looks on the wire (W2c, #164; W3 M5).** The server does NOT answer a
  commit fetch from a pruned epoch with 404. `GET /mls/groups/:id/commits?from_epoch=e`
  answers 200 with the commits that still exist from `e` upward, so a pruned gap shows as a
  first commit whose `epoch` is greater than `e`, or as an empty `commits` list while
  `current_epoch >= e`. The bridge classifies either as desync (catch-up failed: wipe and
  rejoin, state `left`, 2.5); it never skips ahead.
  **S2 (S2-W0, #203).** The bridge's catch-up pager (6.3 "Catch-up pager") refuses any page
  that is not contiguous, so a pruned gap always ends in `catch_up_failed`, then `left`,
  then the join path, and async join with stored Welcomes (R5) makes that rejoin work
  without a member being online at the same moment. A leaf failure on a commit behind the
  server tip whose only cause is an unpinned or revoked identity is
  `CatchUpLeafUnresolvable` (left, then rejoin), never poisoned (8.4). History for a pruned
  gap stays lost until S4.
  **S4 (S4-W0, S4-D9, #246).** A device that rejoined after its commits were pruned fills
  the gap through the history-link chain when history was visible for those transitions (6.3
  "S4"); in hidden mode the gap stays lost ([S4b], O-4). Links are never pruned with commits
  (2.8), but a link held at epoch e' >= 1 can only be WRITTEN while commit e' is stored (the
  route reads its `history_visible`, 6.1 "S4"), so a transition whose commit was pruned before
  anyone wrote its link has none.
- **R10. Send-time check races.** The server's epoch and membership checks on send (7.3) are
  not atomic with commit arbitration; a send can land at epoch `e` while a commit to `e+1`
  wins. Receivers handle this (3.9 step 9).
- **R11. A hostile server can suppress an owner's unseat (rewritten in W0 fix round 2).** The
  server chooses which commits it sequences and serves `GET .../seats`. It can refuse to
  sequence the owner's Remove commit and keep serving the old list. It cannot forge or
  rewrite a seat list, and every text commit embeds the committer's full signed list in its
  `authenticated_data` (3.12). So the moment ANY commit that carries the newer list is
  sequenced (the owner's Remove, any later owner Update, or a commit by any member that
  fetched the new list), every member verifies and adopts it before decrypting, and its
  `_encrypt` refuses until the unseated user's leaves are removed.
  **Precise extent:** an honest delivery service refuses any commit whose embedded list is
  not its newest (6.1), so with an honest server a stale committer cannot commit at all
  until it holds the newest list. A HOSTILE server can still sequence commits from members it
  keeps on the old list, so to suppress the unseat it must (a) refuse every commit from the
  owner's device and (b) keep every other member on the old list, indefinitely. That is
  narrower than the round-1 position, but it is not "the whole group must stall". The owner
  detects it: its own commits never win, and its own `_encrypt` refuses (the unseated user
  is off its list), so its shield goes `unverified`. Members detect nothing until an owner
  commit is sequenced. Closing this fully (owner-signed epoch attestations, S2) is deferred.
  **S2 (S2-W0):** deferred again, out of S2 (plan section G, O-14: post-beta).
- **R12. Owner device loss freezes seat changes.** If the owner's pinned device is lost
  (logout, wipe, dead hardware), nothing can sign a new seat list, create a successor group
  or sign a handover. **DECISION (W0-fix):** in S1, seat changes FREEZE. Existing members keep
  chatting, and server-forced removals and member-committed Removes of pending-removal users
  still work. But no one can be seated or unseated by list, and a poisoned group cannot be
  replaced (the channel then stays `resecuring`). Recovery (succession, handover from a lost
  device) is S2.
  **W0-fix3, corrected in W0-fix4:** the lost owner device's leaf stays in the group. The DS
  refuses every Remove of the current list signer's device except the rejoin case (6.1), and
  receivers accept such a Remove only with a verified rejoin intent from that device
  (3.12.3 step 6). A lost device sends no rejoin intent, so its leaf is never removed, even
  if the device was revoked. That is deliberate. (A device can never remove itself: OpenMLS
  `CannotRemoveSelf`.) The current list stays valid because the signer-leaf check runs only
  when a NEWER list is adopted (4.4), so every later commit, which still embeds that
  owner-signed list, keeps being accepted and members keep chatting. Removing the owner's
  device would instead have made every later commit unverifiable and killed the channel. A
  device that merely WIPED its state (not lost) recovers through the rejoin case (6.3).
  **S2 replaces (S2-W0, #197, #198): R12 is closed in S2a for an owner who still has any
  device.** The channel authority's `owner_devices` (4.10) lets any listed owner device sign
  the next list without a handover, and a single-device owner recovers with
  `_seat_list_sign(recovery: true)` from a new device of the owner user, behind a native
  "Take over signing" dialog; members confirm it with the S1 same-user dialog (4.7). While
  the signing device is revoked (logout, `DELETE /e2ee/keys/:id`, suspension), the channel's
  open Text group carries `signer_lost` and sends pause (6.3 "Owner signing device lost").
  The "lost device's leaf is never removed" rule above holds only until a list signed by
  another device, carrying a higher authority that omits the lost device, lands: that write
  turns the lost device into an ordinary pending device (`pending_device_removals`), which
  any member removes (6.1 rule 3a). What remains: an owner whose account is deleted loses
  the server (S2a keeps account deletion deleting owned servers, with a warning, S2-D43;
  cross-user succession is S2b); a suspended owner is R28.
- **R13. Inactive devices keep their compromise.** The Update cadence (3.11) is per device
  and triggered on open or send. A device that is never opened and never sends never issues
  an Update, so a past compromise of that device's leaf stays exploitable until it updates
  or is removed. Accepted for S1; S2 may add owner-driven Removes of long-idle devices.
  **S2 (S2-W0):** unchanged in S2a. S2b (S2-D34, O-11) evaluates `update_due` on every
  drain, exposes `member_refreshed`, and may evict devices idle past `idle_device_days`
  (Remove rule 7, reason `idle`).
- **R14. Denial of service (restated in W0-fix3).**
  - *Hostile server:* it can always deny service. It can refuse every commit or send, or
    sequence a commit whose embedded list fails verification so receivers take the
    poisoned-epoch path. The 3.12 checks make each of these a loud failure, never a silent
    acceptance; they cannot keep the channel available.
  - *Repeated eviction (W0-fix5; qualified in W0-fix6):* **against an HONEST DS**, a member
    cannot repeatedly evict a device (including the owner's) by reusing that device's
    rejoin intent. Every intent is consumed by the commit that uses it, and the intents of
    added devices are consumed at admission (2.5 step 5). Rule 6 also only counts an intent
    created after the device's latest (re-)Add (`member_added`). Each eviction therefore
    needs a fresh rejoin intent signed by the device itself, which only a device that really
    wiped its state sends.
    A HOSTILE DS can replay an old signed intent in `rejoin_intents`. Receivers partly catch
    that (corrected in W0-fix7). Native records every consumed rejoin-intent signature per
    group and refuses a replay (`ReplayedRejoinIntent`, poisoned path, 3.12.3 step 6), but
    that record is each device's OWN history. A device that processed the original eviction
    refuses the replay. A device that joined later has no record and merges it. So a replay
    can produce SPLIT verdicts across members: older devices take the poisoned path, newer
    joiners merge.
    This is hostile-DS-only (an honest DS consumed the intent, 2.5 step 5), and the split
    surfaces LOUDLY on the older devices (`ReplayedRejoinIntent`, `unverified`). It is
    therefore a loud fork plus a DoS, never a silent eviction seen by everyone.
  - *Malicious seated member, honest server (restated in W0-fix4):* the member cannot embed a
    fake, old or tampered list (the AD check sits inside the commit transaction, 3.12.2).
    It also cannot get a Remove of the owner's device or of arbitrary users MERGED. The DS
    checks only the declared `removed` list (6.1). A commit whose actual removes differ from
    its declaration (under-declared) or whose declaration lists a device it does not really
    remove (over-declared) passes the DS but fails every receiver's declaration binding
    (3.12.3 step 6). That includes the undeclared same-commit replacement: Remove(X) plus
    Add(X's claimed KeyPackage) with empty declarations has an empty CREDENTIAL diff, but
    every receiver refuses it twice over (W0-fix8):
    - the proposal-level rule, because an Add credential equals a Remove target;
    - the leaf-identity diff, because X's replaced leaf counts as remove plus add against
      empty declarations.

    The precise claim is therefore not "cannot remove" but "any attempt, declared or not,
    becomes a poisoned epoch at every honest receiver, never a silent removal, a silent
    replacement, or a silently cleared pending removal".
    Exactly as in calls, the member CAN force a successor group: it submits a commit the DS
    accepts (the DS cannot see inside the ciphertext) but members cannot process, such as a
    mis-declared commit, a bad leaf credential, an over-cap Add, an off-list Add or malformed
    MLS content (3.12.3 step 6, poisoned path).
    Successor creation is owner-device-only (6.1). While the owner's device is available this
    is a liveness cost (members show `resecuring` until the owner's device recreates the
    group, and history before the successor stays readable locally). With the owner's device
    lost it is a freeze (R12). The offending member stays identifiable as the committer; S2
    may add owner-driven expulsion.
- **R15. Protect vs plaintext-send compensation (MongoDB; DECISION (W1.5)).** A plaintext send
  racing protect is inserted before its guard write; if protect won, the row is deleted
  again. A crash or failed delete in between leaves one never-broadcast plaintext message,
  authored before protect, stored in the protected channel, and a fetch can read it briefly
  before the delete. Backstop: protected-channel history reads drop or flag any row without
  `encrypted` (W2), and clients never render it as protected (9.4). W2 chose DROP (#139,
  7.5); a dropped row can shorten the oldest history page (R19). **(W2a audit, #155)**
  `message_query` reads the channel's `protected` flag BEFORE it fetches the rows, so a
  history read that starts just before protect lands and fetches just after it can serve a
  stray once, within a window of microseconds. Accepted: a second flag read on the hot
  history path is not worth closing it, and the stray is never rendered as protected (9.4).
  **S4 (S4-W0, S4-D12, #247).** On a channel protected with a boundary B, a crash-left stray
  with `_id <= B` is truthful pre-protect plaintext: it is SERVED above the divider like every
  pre-boundary row (7.5 "S4"), not dropped. A stray with `_id > B` (a send that lost its race
  with protect and whose compensating delete failed) is dropped and reported as before, and
  renders red if any path serves it (9.5). On a channel protected while empty R15 is unchanged.
- **R16. Server ownership transfer racing protect (DECISION (W2), #144).** `server_edit`
  refuses a changed `owner` while any channel of the server is protected (7.4), but that
  refusal is a read and the transfer's write is unconditional. Both orders:
  - *transfer first:* protect's claim on the `servers` document, filtered on
    `{ _id: server, owner: signer_user_id }` (2.5, #143), matches nothing, so protect is
    refused (`NotOwner`);
  - *protect first:* the transfer can still land on a stale "none protected" read. Then
    `server.owner` and the pinned owner differ. Clients never take the owner from
    `server.owner` after first sight (4.5), so a list signed by the new owner raises the
    native `OwnerChanged { same_user: false }` (4.4, 8.4; a client verdict, not a server
    error), which is final in S1, and seat changes freeze as in R12.

  It fails closed and loud: nobody is seated or unseated silently. Succession is S2.
  **S2 (S2-W0):** unchanged in S2a. S2b's `POST /servers/:id/ownership_transfer` (S2-D25)
  closes it with one owner-filtered transaction.
- **R17. Suspension and disabling keep seats (DECISION (W2), #147).** Only kick, ban, leave
  and account deletion release seats (6.3). Suspending or disabling an account releases
  nothing and adds no pending removal; that user's seats and leaves stay until the owner
  unseats them by list. Handled in S2.
  **S2 replaces (S2-W0, #202; plan S2-D13 as amended).** Suspension, self-disable and
  scheduled deletion still release no seat, but each funnels into `Account::disable`, which
  deletes every session and so revokes every device; with S2-D17a (while `formats_v2` is on,
  #219) every revocation queues a pending device removal in each Text group holding that
  device (6.3 "Device revocation"), so the user's leaves are removed while the seat stays.
  Unsuspending restores nothing by itself: the user's new devices join under the existing
  seat through the normal join path. When the suspended user signs a channel's current list,
  R28 applies.
- **R18. Seat rows of deleted accounts are kept (DECISION (W2), #147).** `User::delete`
  releases the user's seats (6.3) but deletes no `channel_seats` row: each stays as a
  released seat, counted against `slot_cap` while cooling (2.3) and kept afterwards. The
  deleted user stays on the signed list until the owner signs one without them; the pending
  removal lets any member remove their leaves (6.1).
- **R19. A dropped stray shortens the oldest history page (DECISION (W2), #139).** History
  reads drop stored rows without `encrypted` after the page is fetched (R15 backstop, 7.5),
  so a page that held one returns fewer rows than its `limit`. Strays predate protect (R15:
  authored before the guard write; protect requires an empty channel, 7.2), so only the
  OLDEST page of a channel can be short, and what is missing from it is only strays. A
  client paging backward reaches that page last and loses nothing by treating it as the
  start of history. A client paging FORWARD from the start of the channel gets it first, so
  W4 must not end forward paging on a short page alone.
  **S4 replaces the reasoning above (S4-W0, S4-D15, S4-D17, S4-PA-15, #248).** With
  pre-boundary rows served, strays sit just after B, in the MIDDLE of a channel's history, so
  a short page is no longer only the oldest one. The fix is server-side: both drivers' history
  and search queries carry the servable predicate (7.5 "S4"), so a page is full unless the
  history is exhausted, and the post-filter is only a backstop that no longer reports
  wipe-pending drops to Sentry. Clients also end backward and forward paging ONLY on an empty
  page or a server `has_more: false`, never on a short page (9.5).
- **R20. Server delete cleans only listed channels (DECISION (W2), #155).** `Server::delete`
  runs the protected cascade over the ids in `server.channels` (#142, 7.5), but the Mongo
  bulk delete removes channel rows by their `server` field. A protected channel missing
  from `server.channels` therefore loses its channel row and keeps its protected rows
  (entitlement, seats, seat list, Text group, commits) as orphans. They hold no key
  material (the server never does) and nothing can reach them once the channel row is gone.
  Partial cleanup is also accepted: when one channel's cascade fails, the channels before it
  are already cleaned and the deletion aborts before the broadcast and the row deletes, so
  the server survives. That fails closed: a cleaned channel keeps `protected: true`
  (plaintext still refused) with no seats or group (no encrypted send either), and a retry
  completes the deletion (the protected cascade is idempotent: deleting rows that are
  already gone is a no-op).
  **Narrowed in the W2 audit fix round (C4, C8; #180).** `Server::delete` now runs the
  cascade over the UNION of `server.channels` and the channel ids of the server's
  entitlements (`fetch_entitled_channel_ids`, a `channel_id` projection). Protect needs an
  entitlement, so a protected channel missing from `server.channels` is cleaned too, and
  the orphan case above no longer arises for any channel protect could have flagged. The
  partial-cleanup case stands (C8): a server delete that fails part way leaves the
  channels already cleaned `protected: true` with no entitlement, seat list or group
  (plaintext and encrypted sends both refused). The repair is to retry the server delete.
- **R21. One join-intent payload for both planes (W2c, #168; S2).** Call and Text join
  intents sign the same `acutest:e2ee:mls-join:v1` payload
  (`mls_join_intent_payload(user_id, device_id, group_id, key_package_ref)`), which carries
  no plane or kind. A Call intent and a Text intent are told apart only by the group id they
  name, and Text group ids are derived from the channel id (3.1) while Call ids are random.
  A per-plane context string (a `...:mls-join-text:v1` literal, a protocol migration, 0.4)
  is deferred to S2.
  **CLOSED by S2-D6 (S2-W0, #194, #218)** on every channel whose list is v2: a Text join
  intent there signs `sloga-text-join-v1` (3.13), which names the channel and the
  generation, and Text routes refuse the shared payload for it. A channel whose list is
  still v1 keeps the S1 payload.
- **R22. Orphan Call commits at an evicted Text id (W2c, #168).** A Text create evicts a
  Call group squatting on its derived id, with that group's commits and join intents, in
  the same atomic unit as its insert (3.1). The Call commit path is not one transaction
  with that eviction, so a Call commit racing it can still land a `mls_commits` row at the
  evicted id afterwards, and nothing sweeps it. Commit rows are keyed
  `{group_id}:{epoch}` (`MlsCommit::composite_id`), so such a stray shares the Text group's
  id space: it is returned by the Text commit fetch, and a Text commit that reaches the
  stray's epoch meets it in the existing-row check (2.5 step 0) as `Lost { winning: <the
  stray> }`, which receivers cannot process (fail closed: a poisoned epoch or a wedged
  committer, loud, never plaintext). The b6 lane (B47) reported that such rows do not block
  the next Text commit; this document does not confirm that for a stray at a later epoch.
  OPEN for the W2 audit: whether the eviction must also fence late Call commits, or a sweep
  is needed.
  **FIXED in the W2 audit fix round (A1, #177).** The W2 audit confirmed the attack on Mongo
  (the Call commit insert is not transactional, so a stray survives or races the eviction)
  and that it chains through every generation. Text commit rows are now MARKED in storage,
  and every Text read and check considers marked rows only; an unmarked row at a Text id is
  replaced inside the Text commit transaction (2.5 "Text commit marker"). A stray can no
  longer win a Text epoch or be served by the Text fetch. What remains: (a) a Text row
  written before the marker existed (dev databases only; nothing shipped) reads as unmarked,
  so it is never served and is replaced if its epoch is committed again (a backfill
  migration is a followup); (b) a stray at an epoch the Text group never reaches stays in
  `mls_commits` until the Text prune deletes it (2.5, R9), unread by every route.
- **R23. Revoked devices keep their leaves and their cap slot until removed (W2c, #171;
  S2 beta BLOCKER, item 2).** `E2EEIdentity::revoke_device` (also run on logout and session
  revocation) deletes the identity, KeyPackages and queued envelopes, but adds NO pending
  removal on any Text group, so nothing forces a Remove of the revoked device's leaf. The
  DS would accept one (3.12.2 rule 4), but S1 native never stages a revoked-only Remove
  (6.2, W3 D26), so in practice the leaf leaves only through another case (the user's own
  other device, a pending removal, an owner unseat, a rejoin). Until it is removed, the leaf
  still counts toward its user's enforced device cap: the join-intent route counts every
  member device of the user (`join_intent.rs`, `member_devices_of(..).count()`), so a user
  who revoked a device and set up a new one can be refused `DeviceCapReached` until that
  leaf leaves through one of those cases. S2 makes revocation add a pending removal (beta
  blocker).
  **CLOSED in S2a once `formats_v2` is flipped (S2-W0, #196, #200, #202, #212, #219).**
  While the flag is on, a revocation queues a pending device removal (two passes around the
  identity delete, 6.3); the join-intent route's cap count excludes devices that are pending
  removal (the Add that follows must remove them in the same commit, Add-clears-pending); an
  Add needs the added device's identity to exist inside the commit transaction; and native
  may stage a Remove of a device the server lists in `pending_device_removals` (6.2).
  **Until the flag flips, R23 stays open:** the revocation hook writes nothing while it is
  off, because S1 natives never stage those Removes (W3 D26) and a pending entry would
  freeze every send.
- **R24. A Call create is an oracle on hidden protected channels (W2 audit A2, #178; S2;
  HOLD, 1.1).** Text group ids are public functions of the channel id (3.1), and
  `POST /mls/groups` with a CALL kind takes any client-chosen id. A caller who cannot view
  channel X can still compute `text_group_id(X, g)` and create a Call group at it: the
  answer (`Created` vs `InvalidOperation`; with `supersedes`, `NotFound` vs
  `FailedValidation`) tells whether hidden X has a Text group at generation `g`, so whether
  X is protected and how many successors it has had. This breaks the goal of decision 1
  (6.1 invariant: a non-viewer learns nothing about a hidden channel) for that one route;
  no content leaks. The root fix is S2's:
  bind the 3.1 derivation to material only a viewer holds (for example the hash of the
  genesis seat list), which also removes the squat (B47) and R22 at the root. It changes
  the native derivation and the 5.5 vectors, so it is not in S1. **No flag-on, beta
  included, before R24 is fixed.**
  **CLOSED by S2-D1b (S2-W0, #190, #218)** on every channel whose list is v2: a Text group
  id is `text_group_id_v2(channel, g, salt)` (3.1.1), where the salt is a line of the signed
  seat list that only viewers (`GET .../seats`) and members (commit AD) see, so a non-viewer
  cannot compute any generation's id and a Call create at a guessed id learns nothing. What
  remains (#222): a viewer of the channel, seated or not, can compute the ids (a viewer
  already sees `protected`) and so learns the generation count (`as_of_generation` and the
  text-group state count every successor); the server knows everything; a channel whose list
  is still v1 (protected before the flag flip; dev data only) keeps public ids.
  `GET .../text_group` serves `pending_device_removals` (whose `created_at` dates a logout),
  `signer_lost` (which also reveals an owner's suspension) and `join_requests` to SEATED
  callers only (7.2), so an unseated viewer learns none of those.
- **R25. The `Active` entitlement predicate is checked in the route only (W2 audit A4,
  #178; S5).** Text group create, a new device's join intent and every commit with `added`
  require an `Active` entitlement (6.1), but the route reads it outside the driver
  transaction that applies the change. An entitlement that stops being `Active` between
  that read and the transaction lets at most the one racing create or Add per request land.
  S1 writes no state but `Active` (2.2), so in S1 the window is small; S5, which adds
  `Grace`, `Frozen` and `Deleted`, replaces these predicates and must move the check into
  the transactions.
- **R26. Role-edit releases need no reason, and the reason rule reveals protection (S2-W0,
  #205; plan S2-R1).** Kicks, bans and seat PUTs that release someone need a reason in a
  server with a protected channel (`RemovalReasonRequired`, 6.3), but a permission or role
  edit that makes the reconciler release a seat needs none (the edit is not a removal; the
  release is recorded as `ProtectedSeatRelease` with cause `access_lost`). The refusal
  itself tells a moderator who can see no protected channel that the server has one.
  Accepted: a seat-keyed rule would be worse (it would tell whether the target holds a
  seat).
  **Kick-vs-protect race (S2-W2; W2 wave audit ruling 7, ACCEPTED).** The reason check
  reads the server's protected channels before the kick writes anything, outside any
  transaction, so a protect landing between that read and the removal lets ONE kick through
  without a reason (like R16's stale read). The kick still releases the seat and queues the
  pending removal (6.3); only the reason is missing from its `MemberKick` entry. A ban
  checks the same way, right before `ServerBan::create`.
- **R27. A stolen owner device can act as the owner (S2-W0, #191; plan S2-R3; rewritten in
  the fix round, #216).** Any device in the newest authority's `owner_devices` may sign the
  next list, and members accept it with no dialog. A thief holding such a device with a live
  session can (1) seat attackers: its next list adds them and members admit them, and the
  only native dialog is the thief's own; and (2) sign authority v+1 that drops the owner's
  other devices, after which the owner's recovery list (4.9) reaches members as a same-user
  confirmation that looks exactly like a thief's would, so members cannot tell which side is
  honest. Revoking a listed device that is NOT the current signer sets no `signer_lost`, and
  the device stays eligible in members' natives until the owner signs an authority without
  it. An honest server stops a revoked device at the directory (its identity and session are
  gone, so it cannot PUT); a hostile server can keep relaying its lists. **S2a detection:**
  the server reports to the owner every `owner_devices` member of the stored authority that
  has no registered identity or whose listed key differs from the directory key
  (`revoked_owner_devices`, 7.2, #231), and the owner UI prompts "Re-sign your signing
  devices" (an authority without them, 9.2); every owner-user device raises an alert when a
  held authority drops THIS device, and a notice when another device of the owner changes
  the authority, and on every list another owner device signs that seats someone ("Your
  other device X seated Y", 4.4.1 rule 9, #227). It is the S1 exposure of a stolen single
  owner device, multiplied by the number of listed devices; the detection shortens the
  window, it does not close it.
  **As built (S2-W3, #236).** The "drops THIS device" alert is a stored per-channel flag
  (`mls_text_owner_alerts`, 8.2), set in the same transaction as the adoption that drops
  the device, so a commit whose decryption half is then refused cannot lose it; it fires
  only for a device that WAS signing (the pinned owner device, or listed in the held
  authority), so a never-listed owner-user device is never alerted. What stays open by
  design: a member that skipped list versions cannot check the authority's `prev` or the
  #225 signer-device rule (both need the held version + 1, 4.4.1 "As built"), so it accepts
  any authority whose named signer is an entry of the authority it holds. A thief with a
  listed owner device signs such authorities, and a hostile server chooses which lists each
  member sees. Detection, not prevention.
  **Step 3b verification race (S2-W2; W2 wave audit ruling 1, ACCEPTED).** The route
  verifies a CHANGED authority against the signer device's directory key BEFORE the write
  transaction (4.3 step 3b), comparing with the stored authority it read outside the
  transaction, and skips verification only for an authority EQUAL to the one it read. For
  the driver to then see that same authority as a change, the stored authority would have
  to move backward between the two reads. The planner forbids that: a change is the stored
  version + 1 with `prev` = the stored body's hash, and an authority is never dropped (step
  4c). The channel-delete cascade makes re-protecting the same channel id impossible, so the
  stored authority never starts over. An unverified authority therefore never lands as a
  change. Optional hardening, not built: pass the signer's directory key into
  `SeatListWriteInput` and compare it inside the transaction.
- **R28. A suspended or banned owner pauses their channels (S2-W0, #197; plan S2-R4).**
  Suspension revokes every device of the owner (R17), including the one that signed the
  current list, so every protected channel they own carries `signer_lost` and refuses sends
  (the copy "The owner's account is unavailable", 9.2, derived at read time from the owner's
  account flags, #222) until the owner is reinstated and recovers from a device, or the
  server is deleted. In S2a a staff ban of an owner goes through server deletion. S2b
  succession resolves it.
- **R29. The server mints message ids, so it can inject plaintext at or below the boundary
  (S4-W0, plan S4-R1, #249).** On a channel protected with history, a hostile server can
  insert a plaintext row whose id is at or below the signed boundary B and whose ULID time is
  not after the earliest held list's `issued_at`. It renders above the permanent divider as an
  ordinary unprotected message, which is the trust that part of the channel always had; it
  never renders below the divider unflagged, and after a wipe every plaintext row is red
  (9.5). The 2-minute sign-time clock tolerance (4.1.1, S4-RR-3) lets B lie up to 2 minutes
  after the owner's clock, inside this residual. A hostile server can also collect several
  valid owner-only version-1 geneses during the protect retry loop (4.9 "S4"); the one it
  applies is still a real owner-signed boundary, and a replayed older one only has a smaller,
  stricter B.
- **R30. R11 extends to the history setting (S4-W0, plan S4-R2, #249).** A hostile DS can
  keep sequencing commits that embed an older list saying `history:visible` after the owner
  signed `hidden`, so writers keep building links; only the owner can detect it (R11). Native
  narrows it: a transition counts as visible only when BOTH the list embedded in its commit AND
  the newest list the device holds when it processes that commit say visible (3.14.3), so a
  member that adopted the `hidden` list never writes another link. Links already written cannot
  be recalled, and any member can leak what it reads anyway (the owner copy says so, 9.5).
- **R31. A member and the server can forge the roster of a history epoch (S4-W0 fix F11,
  #295).** A joiner derives `roster(G, e)` from a link's `added` and `removed` (3.14.7 step
  4) and checks them against the commit's declarations, which the server records unsigned. A
  hostile server together with any member of epoch e + 1 (who holds the keys to write the
  link) can therefore make a joiner accept a false `roster(e)`, and beyond commit retention a
  lying writer alone can. Identity keys must still match the joiner's pins (step 3), so the
  forgery can add or hide the leaf of a real device, never put words in another user's mouth:
  messages are signed by leaf-bound identity keys, and a hidden leaf's messages show as
  unverifiable. The contest (3.14.6) lets an honest member of e + 1 object.
  **Amended in S4-W0 fix round 2 (#302).** One first writer can no longer cut history by
  forging the roster: candidates carrying the same keys are merged (3.14.7), and a disagreement
  only widens vouching below to the union of their rosters and greys that epoch's senders.
  What remains: when the forger's candidate is the only one carrying those keys (no honest
  candidate stored for that holder), a hostile server together with that member can still show
  a joiner a false `roster(e)` within commit retention, or the member alone beyond it; the pins
  still bind every entry to a real device.
  **Amended in S4-W3 (as built, #320, #321).** The merge no longer replaces the candidates'
  rosters by their union: every roster they derive is kept, the level below is derived from
  each on its own, and a disputed epoch is stored with its candidate rosters (3.14.7 "Merged
  roster"). With ONE forger among honest writers of a holder, on a device that was not
  restored, a forged `added` or `removed` neither stops the walk nor makes an honest sender of
  that epoch unreadable; while the epoch is disputed its senders are unverified. "Cannot cut
  history" holds only with that qualification. What remains:
  - (a) **A restored disputed epoch.** Key backup does not carry the candidate rosters (8.5).
    After a restore a disputed epoch has only its recorded roster: an honest sender whose leaf
    was only in another candidate is `UnknownSender`, every epoch a later walk imports below it
    stays disputed, and that walk derives from the recorded roster alone, so a forged entry in
    it can again stop the walk. **Open, and a precondition for turning `history_setting` on:**
    the backup text section must carry the candidates.
  - (b) **A forged extra leaf.** A forged roster that only ADDS a leaf still fits the
    honest links below and holds every honest sender, so no probe contradicts it. It keeps
    those epochs disputed (senders unverified, messages readable) until a link below stops
    deriving from it or the walk ends.
  - (c) **Two colluders.** A writer together with a probe author, or the server together with
    a member, can have the true roster pruned or outranked (the R32 and R34 class).
  - (d) **A sole forged writer.** When the forger's candidate is the only one carrying those
    keys the epoch is imported undisputed with the false roster (the residual stated above).
- **R32. Five colluding seated users can fill every candidate slot (S4-W0 fix F14,
  #298).** Slots are one per writer user, five per holder epoch (3.14.6). Five colluding
  members of epoch e' that each write first can take every slot, so no honest candidate is
  stored; the search (3.14.7 "Evidence") accepts none of theirs without evidence, and
  history before that epoch is unavailable to joiners: a loss of availability, never a forged
  import. The server refuses a writer added after the holder epoch (6.1 "S4"), so the
  colluders must have been members then.
  **Amended in S4-W0 fix round 2 (#301, #302).** A planted probe counts only when its
  author did not write a candidate carrying the same keys, but five colluders can split those
  roles (R34). A joiner then imports the colluders' keys for that span and reads the messages
  they planted, attributed to them by their pinned keys, instead of the real history of that
  span; never another user's words. If an honest candidate for the same holder also has
  evidence, the walk stops `conflict` (loud) instead.
  **Amended in S4-W2 (L2 of the W1 wave audit, #311): the byte caps.** The per-user cap is
  the group cap divided by five (7.1 "S4"), so five colluding seated users, or long honest
  use of one group, can fill the GROUP cap; every later honest link of that group is then
  refused (`FailedValidation`, 2.8) until a successor group exists, and history of the later
  transitions is unavailable to joiners. Links already stored stay readable. A loss of
  availability, never a forged import. Not taken: exempting the first candidate of each
  holder epoch from the group cap.
- **R33. A restore resets replay dedupe (S4-W0 fix F13, #297).** `mls_text_seen` is not
  restored (8.5), so a restored device does not know the `cid` bindings it made before, and
  against a hostile server a message replayed across the restore is not caught natively
  (3.10). An honest server's durable `cid` index (2.7 step 4) still refuses a duplicate.
- **R34. Two colluders can forge evidence (S4-W0 fix round 2, HIGH 1, #301).** A probe
  counts as evidence only when its author is not a writer of any candidate carrying the same
  keys, but two colluding members of an epoch can split the roles: one writes a link carrying
  forged keys, the other stores a message encrypted under the forged text key (the server
  stores any ciphertext) to serve as the probe. If no honest candidate for that holder has
  evidence, a joiner accepts the forged keys for that epoch and reads the planted message,
  attributed to its real author by the pinned key; if an honest candidate also has evidence,
  the walk stops `conflict` (loud). The forged keys never decrypt the real messages of that
  epoch, which show as undecryptable to that joiner.
  **As built (S4-W3, #320).** The same split also steers the ROSTER of a disputed epoch: a
  probe prunes the candidate rosters that lack its sender, and it counts for a roster only
  when its author wrote none of the links on the way to that roster (3.14.7 "Merged roster"),
  so one forger's own message cannot have the true roster dropped, but a forging writer plus
  a second user who plants the message can; when only the false roster is left, the epoch is
  imported undisputed with it (R31 (c)).
  A step takes at most 3 probes (8.3 "S4"), so the bridge must not spend them on authors who
  cannot qualify (3.14.7 "Evidence").
- **R35. Channel files leak metadata and outlive removal (S3-B0, #338; plan 2.1, D-12).**
  The server sees, per file, the uploader user and device, the channel, the exact ciphertext
  size (AE2A has no padding, R6), the upload time, the blob-to-message map and **which device
  fetched which file and when** (new against DMs, whose blobs are fetched once). It can
  withhold a file or drop it from quota and delete bookkeeping, but it cannot read one,
  substitute bytes (the ref's `digest` and AE2A's per-chunk tags) or make a file show in
  another channel or a DM (scoped native rows, plan 2.4). A removed member keeps every file
  already fetched and can decrypt any blob of an epoch they held if they still obtain it (R3);
  a colluding server could hand them old blobs. Sloga stops serving them at once (live
  access, 7.7.3). Copy: "Removing someone stops them getting new messages and files. Files
  they already opened stay on their devices."
- **R36. A legal hold does not survive a server delete (S3-B0, #333; amended BE-FR1, #342).**
  The server legal hold (2.9) is keyed by server. As B0 wrote it, the blob sweep found a row's
  server through its channel, so a hold did not survive a CHANNEL delete. BE-FR1 replaces
  that: every blob row carries the `server_id` it was reserved under (7.7.1), and the sweep
  reads the hold of that id (7.7.6), so the files of a channel deleted while its server is
  held now wait for the hold to clear. What remains: server deletion deletes the hold row
  itself (2.9), so the files of a deleted server are swept like any other. Evidence that must
  outlive a server delete needs S9's per-row `held` flag set before the delete (7.7.1); a
  system-wide hold is S9b's. **BE-FR4 (#374): so a server delete under a hold ends in the files
  being destroyed (7.7.6). Whether it may is an owner / S9 decision owed before the files flag
  goes on (7.7.15).**

---

## 2. Data model (W1)

### 2.1 The `protected` channel flag

- `protected: bool` on `Channel::TextChannel` (`#[serde(default, skip_serializing_if = "crate::if_false")]`
  or the local equivalent), on `PartialChannel` (`Option<bool>`), on the v0 `Channel::TextChannel`
  and in `util/bridge/v0.rs` both directions.
- NOT in `FieldsChannel`, `DataEditChannel` or `DataCreateServerChannel`: no client route can
  set or clear it except `PUT /channels/:id/protect` (7.2).
- **One-way invariant.** Once true it is never false. `Channel::update` MUST refuse a partial
  with `protected: Some(false)` on a protected channel (`ChannelProtected`); setting it true is
  only done by the protect route. No migration ever writes false.
- Only server `TextChannel`s can be protected (not DMs, groups, voice-only or forum channels).

**S4 additions (S4-W0, S4-D14, #250).** `Channel::TextChannel` gains
`protected_history: Option<ProtectedHistory>` (serde default, omitted when `None`; additive,
no migration) on the database model, on `PartialChannel`, on the v0 `Channel::TextChannel` and
in `util/bridge/v0.rs` both directions:

```
ProtectedHistory { boundary: String, wipe: HistoryWipe }
HistoryWipe = None | Requested { at: Timestamp, by: String } | Done { at: Timestamp, count: u64 }
```

- **DECISION (S4-W0):** `HistoryWipe` serializes internally tagged, `#[serde(tag = "state",
  rename_all = "snake_case")]`: `{ "state": "none" }`, `{ "state": "requested", "at", "by" }`,
  `{ "state": "done", "at", "count" }`.
- Written only by protect with a non-empty boundary (B and the wipe state derived from the
  SIGNED genesis: `pre_history:kept` gives `None`, `wiped` gives `Requested`, 7.2 "S4"), by the
  wipe route (`Requested`) and by the `history_wipes` job (`Done`, 7.5 "S4"). Not in
  `FieldsChannel`, `DataEditChannel` or `DataCreateServerChannel`; `guard_protected_partial`
  refuses a partial that carries it from any other writer (`ChannelProtected`). A channel
  protected while empty never carries it.
- `boundary` never changes once written; `wipe` only moves `None -> Requested -> Done`
  (requesting again is idempotent; nothing moves back).
- Carried by the protect `ChannelUpdate` (7.2) and by `ChannelUpdate { protected_history }`
  when the wipe is requested and when it is done (7.5 "S4").
- Informational for clients: they take the boundary and the wipe state from the VERIFIED seat
  list (native `TextChannelState.history_boundary` and `pre_history`, 8.3 "S4"), never from
  this field. The server reads it for `is_servable` (7.5 "S4").
- **As built (S4-W2): the `Box`.** The field is `Option<Box<ProtectedHistory>>` on the
  database and the v0 `Channel::TextChannel` and on both `PartialChannel`s. The wire and
  serde shapes are exactly the ones above. **DECISION (planner, S4-W1):** the `Box` is kept,
  for stack margin (the deep route tests already run close to the 2 MiB test stack).
- **As built (S4-W2): two Mongo encodings of `wipe.at`.** The protect and wipe transactions
  and the job's `complete_history_wipe` (7.5 "S4") write `at` as Int64 unix milliseconds, the
  encoding of every typed `Timestamp` write. A `db.update_channel(.., PartialChannel {
  protected_history }, ..)` writes it through `$set` as an ISO 8601 string; no S4 writer uses
  that path. Typed reads accept both. No query ranges over or compares `wipe.at`, and none
  may: the two encodings do not compare. The Reference driver keeps the full `Timestamp`.

### 2.2 `channel_entitlements` (new collection, both drivers)

Type name `ChannelEntitlement`.

| Field | Type | Notes |
|---|---|---|
| `_id` | String | ULID |
| `channel_id` | String | **unique index** |
| `server_id` | String | |
| `source` | enum `ChannelEntitlementSource` | S1: `AdminGrant` only. Reserved for S5: `Prot`, `Crowdfund` |
| `slot_cap` | u32 | `1..=100` (**DECISION (W0)**: capped at the S1 group leaf cap) |
| `device_cap` | `Option<u32>` | `None` = use `default_device_cap`; `0` = unlimited (still bounded by 100 leaves) |
| `state` | enum `ChannelEntitlementState` | S1: `Active`. Reserved: `Grace`, `Frozen`, `Deleted` (S5) |
| `granted_by` | String | privileged user id |
| `created_at` | Timestamp | |

Effective device cap = `entitlement.device_cap.unwrap_or(config.default_device_cap)`.

### 2.3 `channel_seats` (new collection, both drivers)

Type name `ChannelSeat`.

| Field | Type | Notes |
|---|---|---|
| `_id` | String | `{channel_id}:{user_id}` |
| `channel_id` | String | index (**DECISION (W0)**: explicit fields beside the composite id, for queries) |
| `user_id` | String | index |
| `seated_at` | Timestamp | last time the seat became active |
| `released_at` | `Option<Timestamp>` | set on release |
| `cooldown_until` | `Option<Timestamp>` | `released_at + 14 days` |

- A seat is **active** when `released_at` is `None`; it is **cooling** when released and
  `now < cooldown_until`. Seats used = active + cooling. `SEAT_COOLDOWN_DAYS = 14`.
- Seat claims are **atomic**: the conditional count (`seats used + newly seated <= slot_cap`)
  and the writes happen under the driver's atomicity primitive (Mongo transaction or a
  conditional update on a per-channel counter; Reference driver under its single Mutex).
  Racing claims MUST NOT exceed `slot_cap` (W1/W2 test: concurrent claims).
- **DECISION (W0):** re-seating a user whose own seat is still cooling reactivates that row and
  consumes no additional slot.
- **Bots and staff can never be seated.** Bot = `user.bot.is_some()` (refused `IsBot`).
  **DECISION (W0):** staff = `user.privileged == true` (refused `InvalidOperation`).
- The server owner occupies a seat like anyone else (**DECISION (W0)**, confirmed by the main
  session in the W0 fix round).
- **Consequence (W0-fix):** because the signer must be seated (4.1) and a privileged account
  can never be seated, **a privileged (staff) account cannot own a protected channel**: the
  protect route refuses a privileged owner (`InvalidOperation`). The live leg therefore needs a
  NON-privileged account as the server owner; the privileged account is only the one that
  grants the entitlement.

**S2 additions (S2-W0, #201, #205; plan S2-D10, S2-D21).** `ChannelSeat` gains two optional
fields (serde default, omitted when `None`; no data migration):

| Field | Type | Notes |
|---|---|---|
| `release_cause` | `Option<SeatReleaseCause>` | `OwnerUnseat`, `ServerRemoval`, `AccessLost`, `DeviceNeverJoined` (snake_case on the wire); written by every release: the S1 server-forced paths write `ServerRemoval`, the owner's list unseat `OwnerUnseat`, the reconciler `AccessLost`. The enum lives in `protected_channels/model.rs` |
| `keys_received_at` | `Option<Timestamp>` | set by the Text commit transaction when the user's FIRST device is added (it already writes added users' seat rows); a re-seat while the seat is still cooling keeps it, or sets it to `released_at` when it was `None` (#233) |

- **An unused seat frees at once (S2-D21, O-3).** A release while `keys_received_at` is
  `None` writes `release_cause = DeviceNeverJoined` and NO cooldown (`cooldown_until` stays
  `None`; the slot is free immediately). Spec: "a slot is used the moment a member's device
  first receives the keys". A pre-S2 seat has `None`: the release treats it as received when
  the user has, or per `member_added` ever had, a device in the channel's Text group, so old
  seats keep their cooldown.
- **Access-loss releases cool 14 days** like the others (O-4); otherwise a role removal
  would bypass slot cooldowns.
- `channel_seats._id = {channel}:{user}`, so a re-seat overwrites `release_cause` (and
  `keys_received_at`, except while cooling, #233); the `ProtectedSeatsUpdate` and
  `ProtectedSeatRelease` audit entries (7.5) are the history (S9 needs seat-at-time).
  Re-seating a seat that is still cooling keeps `keys_received_at` (the slot was already
  used; a cooling seat with no stamp gets its release time), so its next release cools
  again; only a re-seat after a no-cooldown release or after the cooldown expired clears it
  (#233).
- Suspension never releases a seat (`Suspended` is not a cause; R17).

### 2.4 `channel_seat_lists` (new collection, both drivers)

Type name `SeatList`. Newest only: `_id = channel_id`.

| Field | Type | Notes |
|---|---|---|
| `_id` | String | channel id |
| `version` | i64 | from the body; `>= 1` |
| `body` | String | the exact canonical body of 4.1, byte-for-byte as signed |
| `signer_user_id` | String | equals the body's `signer_user_id` |
| `signer_device_id` | String | equals the body's `signer_device_id` |
| `signature` | String | b64, 64 bytes |
| `handovers` | `Vec<SignedHandover>` | **DECISION (W0)**: append-only chain, max 16 (4.6) |
| `updated_at` | Timestamp | |

`SignedHandover { body: String, signature: String }`.

**S2 additions (S2-W0, #189, #191).** `SeatList` gains `authority: Option<SignedAuthority>`
(serde default, omitted when `None`), with
`SignedAuthority { body: String, signature: String }`: the channel authority (4.10) whose
SHA-256 the stored body's `authority:` line names (v2 lists only; a v1 row never has one).
`body` stays the exact signed bytes of either format (4.1 or 4.1.1), and `version` is still
the body's. [S2b] `pending_succession` is reserved for S2-D23 and not specified here.

### 2.5 `MlsGroup` changes

- `kind: MlsGroupKind` with `enum MlsGroupKind { Call, Text }`, `#[serde(default)]`,
  `impl Default` = `Call`. Serialized as `"Call"` / `"Text"`.
- `pending_removals: Vec<MlsPendingRemoval>`, `#[serde(default, skip_serializing_if = "Vec::is_empty")]`.
  `MlsPendingRemoval { user_id: String, created_at: Timestamp }`. Only meaningful on Text groups.
- `generation: Option<u32>`, `#[serde(default, skip_serializing_if = "Option::is_none")]`
  (**DECISION (W0-fix)**): `Some(g)` on every Text group (3.1), `None` on Call groups. Stored
  from the create request after the server checks it (6.1) and returned by the text-group
  state route so joiners check exactly that generation.
- `seat_list_ad_sha256: Option<String>` (**DECISION (W0-fix3)**): `Some` on every open Text
  group. It is the lowercase hex SHA-256 of the `commit_ad` (3.12.1) built from the channel's
  newest stored seat-list row. It is written in the SAME transaction as every seat-list row
  change (see "Seat-list writes" below). It exists so the commit transaction can test the AD
  with a field filter on the group document (3.12.2).
- `MlsCommit` gains `rejoin_intents: Vec<MlsJoinIntent>` (**DECISION (W0-fix4)**,
  `#[serde(default, skip_serializing_if = "Vec::is_empty")]`). These are copies of the stored
  signed join intents that justified a rejoin-case Remove (6.1). They are copied into the
  commit row inside the commit transaction, so they survive the intent row's deletion and
  reach every receiver through the envelope and the commit fetch (3.12.3 step 6).

**Commit transaction (DECISION (W0-fix4)).** This replaces every earlier "inside the CAS"
wording for Text groups. Transactions are available: the deployment runs a replica set
(`rs0`), and the driver already uses them (`channels/ops/mongodb.rs`,
`server_members/ops/mongodb.rs`). Today's Mongo `insert_mls_commit` reads the group outside
any transaction, decides the winner by `insert_one` on the unique commit `_id`, applies effects
by `replace_one` of a stale clone, and has a repair loop. That shape CANNOT host the new checks:
a hash check there either wedges the repair loop or silently reverts concurrent writes of
`seat_list_ad_sha256` / `pending_removals`. Pinned shape:

- **(a) Text `insert_mls_commit` = ONE multi-document Mongo transaction**, retried as a whole
  on `TransientTransactionError` (and `UnknownTransactionCommitResult` for the commit step),
  at most 5 attempts. After that, the existing database error. The committer then runs the
  outcome-recovery procedure below (W0-fix5); it does NOT blindly treat the error as lost.
  Inside the transaction, in order:
  0. **existing-row check (DECISION (W0-fix7); position pinned in W0-fix8):** if a commit row
     already exists at `{group}:{epoch}`, return `Lost { winning: <that row> }` immediately.
     Since the W2 audit fix round (#177) only a TEXT-MARKED row counts, in the route and in
     the driver ("Text commit marker" below); an unmarked row there is a stray, replaced in
     step 3.
     **Exact order (route and driver):**
     1. ACCESS checks first: the caller is not a bot; the session is bound to the
        submitting device (`assert_bound_session`); and the caller passes the commit-fetch
        authorization (seated AND ViewChannel, 6.1 "Commit fetch"). The returned winning row
        is commit data, so without these first any account that derives a `group_id` could
        read commit rows.
     2. THEN the existing-row check.
     3. THEN every VALIDITY check: committer membership, the AD compare, the Remove/Add
        rules, the growth gate and `pending_removal`.

     This is what makes "resubmit the identical bytes" idempotent: a resubmit of a commit that
     already won always gets its own row back, even when the group's state has since moved
     on so far that the validity checks would now refuse it. A committer that was removed in
     between still passes the access checks while it remains seated with ViewChannel; if it
     no longer does, it gets the access refusal, which the bridge handles as desync
     (wipe-and-rejoin). Inside the driver transaction, this check is the first statement;
     the route's access checks have already run;
  1. read the group;
  2. check `open`, `current_epoch == e - 1`, `seat_list_ad_sha256 == SHA-256(AD)` (else
     `stale_seat_list`), `pending_removals` (Adds refused while non-empty), the Remove rule
     (6.1), the enforced device cap and the 100-leaf cap, and the revoked-identity lookups the
     Remove rule needs (see "Revoked-identity lookup" below). The two caps answer the route's
     own types, `DeviceCapReached { max }` and `MlsCallFull { max: 100 }` (W2 audit A5,
     #177; they were `FailedValidation`), so a race only this re-check catches looks the
     same to the client;
     **S2 replaces** "Adds refused while non-empty" in this step: an Add is allowed when the
     same commit removes every device that `pending_removals` or `pending_device_removals`
     names (Add-clears-pending), and the per-user cap counts every post-commit leaf (6.1 "S2
     additions", #212, #223);
  3. delete an UNMARKED row at `{group}:{epoch}` if there is one (#177; logged once the
     transaction commits as `AUDIT mls_text_stray_replaced group=<id> epoch=<n>`, ids only),
     then `insert_one` the commit row and mark it (its unique `_id` still arbitrates a racing
     same-epoch insert: a duplicate-key abort retries, and the next attempt's step 0 returns
     `Lost` with the winning row);
  4. a field-level `update_one` filtered on
     `{ _id, open: true, current_epoch: e - 1, seat_list_ad_sha256: h }` with
     `$set { current_epoch: e, members: <roster computed from the group read in step 1> }`
     and `$pull { pending_removals: { user_id: { $in: <users with no remaining device> } } }`.
     The same `$set` also maintains `member_added` (W0-fix5, below): each added device gets
     an entry `{ user_id, device_id, epoch: e, at: now }`, and each removed device's entry is
     dropped. `matched_count == 0` aborts the transaction (a concurrent writer won);
  5. **consume join intents (DECISION (W0-fix5))**: `delete_many` on `mls_join_intents` for
     the composite ids of (i) every ADDED device, mirroring the Call path's admission
     consumption, and (ii) every intent consumed by a rule-6 (rejoin) Remove in this commit.
     It is inside the transaction, so it cannot be lost or applied without the commit.

  Then commit the transaction. A Text commit needs no repair loop: the insert, the effects and
  the intent consumption are atomic.

**Text commit marker (W2 audit A1, R22 fix, #177).** Commit rows of both planes share one
id space, `{group_id}:{epoch}`, so a Call-plane row that lands at a Text group's id (R22)
must never count as a Text commit. The marker is STORAGE-LEVEL, not a field of `MlsCommit`
(a new struct field would have broken every `MlsCommit` literal in other lanes' files):

- **Mongo** stamps `kind: "Text"` on the `mls_commits` document, inside the Text commit
  transaction, right after the typed insert. `MlsCommit` decoding ignores the key. Call rows
  and rows written before the marker are unmarked.
- **Reference** stores a Text row under the map key `text:{group}:{epoch}` and every other
  row under its plain id; the stored `MlsCommit::id` stays `{group}:{epoch}`, so readers of
  the values (sweeps, prunes, cascades, the Call-plane fetch) are unaffected.

`fetch_mls_text_commits_from(group, from_epoch, limit)` (both drivers) returns marked rows
only. It is the read behind the route's step 0 check, the route's re-read of a `Won` commit
(for its stored `rejoin_intents`), and the Text commit fetch (6.1); the driver's step 0
reads marked rows only too. `fetch_mls_commits_from` stays the Call plane's read (every row
under the id). In the other direction, Mongo's Call-path `Lost` reads (stale epoch and
duplicate key) skip Text-marked rows, so a Call submitter whose group read raced a squat
eviction never receives a Text commit as its winner (Reference's Call path reads plain keys
only, so it never sees a Text row). Cost: two extra Mongo writes per Text commit (the
stray delete, a no-op when there is none, and the marker). The marker is invisible in the
type, so a future rewrite of the commit row through a typed `replace_one` would drop it;
none exists today. Residuals: R22 (a) and (b) (1.3).

**`member_added` (DECISION (W0-fix5))**: a new Text-only `MlsGroup` field
`member_added: Vec<MlsMemberAdded { user_id, device_id, epoch: i64, at: Timestamp }>`
(`#[serde(default, skip_serializing_if = "Vec::is_empty")]`). The creator's entry is written at
group create (epoch 0). It is how the server knows when each member device was last added,
which rule 6 needs (3.12.2): a rejoin intent counts only if its `created_at` is AFTER that
device's `member_added.at`. An intent left over from before the device's latest (re-)Add can
therefore never justify evicting it again.

Maintenance rules (**DECISION (W0-fix6)**):
- ~~drop, then add~~ (W0-fix6) is **UNREACHABLE** (**DECISION (W0-fix7)**, made receiver-true in
  W0-fix8): a Text commit may NOT remove and re-add the same device. This holds at BOTH
  layers:
  - the DS, on the DECLARATIONS: `commits_submit.rs` already refuses a device that appears in
    both `added` and `removed`, and the driver refuses "added device already a member" (6.1
    Add row);
  - every RECEIVER, on the ACTUAL commit (3.12.3 step 6): an Add whose credential equals a
    Remove target, or any replaced leaf identity not matched by the declarations, is
    `CommitDeclarationMismatch`, poisoned path. So an UNDECLARED same-commit replacement,
    which the DS cannot see, is never merged by an honest member, and `member_added` never
    has to represent it.

  A re-Add is always a later commit. So removed entries are dropped and added entries are
  inserted without overlap.
- **missing entry means refused:** a current member device with NO `member_added` entry
  (for example a group created before this field existed, or a bug) can NEVER be evicted
  under rule 6. Rule 6 is refused for it rather than treating "no entry" as "added at time
  zero". (Such a device can still be removed by the other cases.)

**Commit outcome recovery (DECISION (W0-fix5)).** A transaction can commit while its response
is lost (`UnknownTransactionCommitResult`, or a network error after commit), and a resubmit
after a lost response returns `Lost { winning: <the committer's own commit> }`. Treating either
as lost would discard a commit that actually won. So on (i) any database or transport error
from the submit, or (ii) a `Lost` whose `winning.committer` is this device, the bridge fetches
the stored commit for `{group}:{epoch}` (`GET /mls/groups/:id/commits?from_epoch=epoch`).
**Rewritten in W0-fix6 (DECISION (W0-fix6)).** The comparison is an exact comparison of the
stored base64 `commit` STRING (stored verbatim by `commits_submit.rs`) against the base64 of
the bytes native persisted with the pending stage (below):

- **present, committer is this `(user, device)`, string identical**: call `_commit_won`.
- **present, another committer**: call `_commit_lost` and rebase.
- **present, committer is this device, string DIFFERENT from our persisted stage** (for
  example we re-staged after a crash, and an earlier stage won): this device's MLS state can
  no longer follow the group. Take the **wipe-and-rejoin path**: discard this group's local
  MLS state (epoch keys for history are kept), send a rejoin intent, and let another member
  remove the stale leaf (rule 6). This is NOT poisoned: the group is fine, only this device
  is out of step.
- **absent**: this does NOT mean lost. Resubmit the IDENTICAL bytes. The existing-row check
  that runs first (step 0 above, route and driver) makes this idempotent: a duplicate
  returns `Lost` with the stored winner, which is then classified by the rules above. Repeat
  (with backoff) until the result is definitive: `Won`, a classified `Lost`, or a definitive
  refusal (`stale_seat_list`, `FailedValidation`, ...).
- **After any definitive refusal (DECISION (W0-fix7)),** the bridge re-fetches `{group}:{epoch}`
  ONCE before calling `_commit_lost`. If the row now exists, it is classified by the rules
  above instead; this covers a refusal that raced the original winning insert.
- **A 404 on resubmit or refetch** (the group is gone, or we were removed; a commit row
  pruned past retention does NOT answer 404: the fetch answers 200 without that epoch, R9,
  #164, and is classified the same way) counts as desync and goes to **wipe-and-rejoin**, never
  `_commit_won`.
- If a fetch fails, retry it with backoff; never guess.

**Native contract (W3).** Native persists the serialized commit bytes together with the pending
stage, in a `mls_text_pending_commits (group_id, epoch, commit_b64)` row written in the same
SQLite transaction as the stage. Then:

- after a crash, `e2ee_text_pending_commit(group_id)` returns `{ epoch, commit_b64 }`, so the
  bridge can resubmit identical bytes or compare;
- `e2ee_text_commit_won(group_id, won_epoch, stored_commit_b64)` merges ONLY if
  `stored_commit_b64` equals the persisted string, else `OwnCommitMismatch`, which means
  wipe-and-rejoin;
- when `_process` meets a commit from this device (an echo or a refetch), it does not try to
  decrypt it (OpenMLS refuses with `CannotDecryptOwnMessage`). It compares with the persisted
  stage instead: equal means merge as won, otherwise `OwnCommitMismatch` and wipe-and-rejoin.
  If a `CannotDecryptOwnMessage` reaches the error path anyway (**DECISION (W0-fix7)**), native
  FIRST compares the commit bytes with the persisted stage. If they are equal, it merges
  (the `_commit_won` path). Only a mismatch, or no persisted stage at all, gives
  `OwnCommitMismatch` and wipe-and-rejoin. It is never poisoned.

**Wipe-and-rejoin, and "holds a leaf" (DECISION (W0-fix7)).**
- *Holds a leaf* means the OpenMLS group is loaded and operational AND this device's own leaf
  is present in its current epoch. Only then is the native group state `active`.
- *Every path that leaves this device without a leaf* moves the group to the new native state
  `left` and wipes the group's MLS state BEFORE any `_join`. Those paths are:
  - `removed_self` from `_process`;
  - the server's `not_member` refusal (`ProtectedChannelResecuring { reason: "not_member" }`);
  - an R9 catch-up failure (commits pruned past retention);
  - `OwnCommitMismatch`;
  - a 404 on resubmit or refetch.
- *Wiped:* the OpenMLS group, its pending stage (`mls_text_pending_commits`) and its
  `mls_text_self` row. *Kept:* every CHANNEL-scoped table, namely `mls_text_seat_lists`,
  `mls_text_owner_pins`, `mls_text_forced_removals`, `mls_text_seen`,
  `mls_text_consumed_rejoin_intents`, plus `mls_text_epoch_keys` for history (R3).
- `_join` is refused (`AlreadyMember`) only in `active`; from `left` (and `none`) it is
  allowed. So a removed or desynced device can never be wedged by the eviction-loop guard
  (6.3).

This is the same rule the native code documents for dangling stages
(`mls_call_pending_commit_epoch`, `mls/mod.rs`): never "won" unless the DS shows our own
commit at that epoch.

**Scope:** S1 applies this recovery to TEXT commits only. Changing the Call path would touch
`mlsCallSession.ts` and require an `rtc-mutations.py` run; it is an S2 follow-up (10).
- **(b) Never `replace_one` of a clone. Field-level writes for BOTH kinds** (recommended
  option, adopted). The Call path keeps its insert-then-apply structure and repair loop, but
  its apply step becomes a field-level `update_one` (`$set { current_epoch, members }`,
  filtered on `{ _id, open: true, current_epoch: e - 1 }`) instead of `replace_one`. So it can
  never clobber `kind`, `generation`, `pending_removals` or `seat_list_ad_sha256`. W1
  obligation: a test that a Call commit applied over a group document carrying the new fields
  leaves them byte-identical.
- **(c) Seat-list writes are one transaction each.** Protect, a seat PUT, a handover append
  and Text group create each write the `channel_seat_lists` row, the `channel_seats` rows, and
  the open Text group's `seat_list_ad_sha256` / `pending_removals` in ONE Mongo transaction,
  with the same retry rule (rewritten for these transactions in W2, below). A seat PUT and a
  commit transaction both write the group document,
  so Mongo's write-conflict detection serializes them: the loser retries and then sees the
  other's result. This is what makes "embedded list versions never decrease along epochs"
  (3.12.2) true.
  **Retry budget (DECISION (W2), #150).** Every `protected_channels` driver transaction
  (including protect, the seat PUT, a handover append and Text group create) is NOT limited
  to 5 attempts. It is retried
  as a whole on `TransientTransactionError` for as long as a **10 s budget** allows (with a
  backstop of 100 attempts), sleeping a capped, jittered exponential backoff between
  attempts: 20, 40, 80, 160, then 320 ms every time, each wait drawn from the upper half
  of that value. The commit step is still retried on `UnknownTransactionCommitResult` at
  most 5 times. After that the existing database error is returned (and the bridge re-PUTs
  the same bytes, 4.9). Why: a loser of a write conflict sees the winner's result only once
  the winner COMMITS, and under load a winning transaction was measured at 0.3 to 2.3 s from
  its first write to its commit. Five attempts (about 0.3 s of backoff) ran out while the
  winner was still open, so a race with a definite answer surfaced as `DatabaseError` (W2
  finding R#17). The Text commit transaction of (a) keeps its 5 attempts (#130).
  Consequence (W2a audit, #155): under contention a seat PUT or protect can take up to
  about 10 s to answer. When the budget runs out the route answers 5xx (`DatabaseError`),
  which the bridge treats like any 5xx: it re-PUTs the same bytes (4.9).
- **(d) Reference driver: lock order** (extended in W0-fix5, W1 and W2) `channels ->
  messages -> channel_entitlements -> servers -> server_members -> channel_seat_lists ->
  channel_seats -> mls_groups -> mls_commits -> mls_join_intents -> e2ee_identities ->
  e2ee_queue` (the per-collection mutexes in `drivers/reference.rs`; `e2ee_queue` appended
  in the W2 audit fix round for the A6 eviction, 3.1, #178). Every path that holds more than
  one of these takes them in this order and holds them for the whole operation.
  - The Text commit path takes `channel_seat_lists` (read), `mls_groups`, `mls_commits`,
    `mls_join_intents` (rule-6 lookup and consumption) and `e2ee_identities` (revoked
    lookup).
  - Seat-list writes take `channel_seat_lists`, `channel_seats` and `mls_groups`.
  - **Prefix (DECISION (W2), #150).** W1 prefixed `channels` (protect sets the flag with the
    genesis list), `messages` (protect refuses a channel holding a message) and
    `channel_entitlements` (the slot cap read with the seat claims). W2 inserts `servers`
    (protect's owner check) and `server_members` (the membership of every newly claimed
    user) after `channel_entitlements` (#143). Protect holds all eight from `channels` to
    `mls_groups`; the seat PUT holds `channel_entitlements`, `server_members`,
    `channel_seat_lists`, `channel_seats` and `mls_groups`. No other Reference path holds
    `servers` or `server_members` together with another of these locks.
  - The existing Call path's "groups -> commits -> intents" order is a suffix of this order,
    so it stays valid.
- **Race closure (DECISION (W2), #143).** On Mongo, a transaction that only READS a
  document it depends on also writes it (`$inc txn_serial`), so the dependency cannot
  write-skew.
  - **Protect** refuses a channel that has threads (`InvalidOperation`), and claims the
    `servers` document filtered on `{ _id: server, owner: signer_user_id }`; matching
    nothing refuses it (`NotOwner`: the server is gone or the owner changed, R16).
  - **Protect and the seat PUT** claim the `server_members` document of every newly claimed
    or reactivated user, filtered on `{ _id.server, _id.user, pending_deletion_at:
    { $exists: false } }` (the `fetch_member` filter); matching nothing refuses that user
    (`FailedValidation`).
  - **Claim (write) order on Mongo:** `mls_groups` (the open Text group) -> `servers`
    (protect only) -> `server_members` (sorted by user id) -> the seat-list row and
    `channel_seats`. The Reference driver takes every lock up front in the (d) order.
  - **The Text commit transaction takes NO member claim.** Its conditional seat-row write
    already refuses an Add once a kick's first release (6.3) has landed.
  - **Thread race:** `create_thread` inserts the thread, then IMMEDIATELY holds the parent
    through `hold_thread_parent_unprotected(parent_id)` (`$inc txn_serial` filtered on
    `protected != true`; Reference: a check under the `channels` lock), BEFORE
    `join_thread_if_absent`, the `ChannelCreate` publish, the `thread_id` stamp and the
    ThreadCreated system message. If the parent is protected it deletes the thread row
    through the driver and returns `ChannelProtected`, nothing else. A publish before the
    hold would leave a phantom thread under a protected parent in bonfire's thread cache
    until reconnect.
    **Clean-up retry (W2 audit B1 (c), #182).** The delete goes through
    `delete_refused_thread`: every failed attempt is reported to Sentry (thread and parent
    ids only, never the name) and the delete is retried ONCE. If both attempts fail, the
    route returns the delete's error instead of `ChannelProtected`, and the thread row
    stays: the only way a thread under a protected parent can exist. It was never announced
    and has no member, and the database floor and every route judge it by its parent
    (#182), so it takes no plaintext.
  - **Gate:** unpaced MONGODB race tests (seat PUT vs kick, protect vs kick, protect vs
    `create_thread`, protect vs ownership transfer) resolve EVERY round without
    `DatabaseError`.

  No path takes them in another order.
- **Mongo Call repair loop and Text groups (W0-fix5).** The existing Call-path repair loop
  (the loser-side re-application of a winner's effects) MUST never apply effects to a Text
  group: it filters on `kind: "Call"`, or checks the kind of the group it re-reads, and skips
  a Text group. Text effects are only ever applied inside the Text commit transaction.
- **Revoked-identity lookup (DECISION (W0-fix4)).** The Remove rule's "revoked device" case is evaluated
  by looking up the device's E2EE identity INSIDE the transaction. If the identity exists at
  that moment (for example it re-registered, or the revocation has not landed), that case does
  not apply. The Remove is then refused (`FailedValidation`) unless another case covers it.
  The committer does `_commit_lost` and does NOT retry on that ground; the leaf is removed
  later by another case or stays. There is no retry loop.
- Per-kind constants: `MAX_MLS_GROUP_MEMBERS = 100` stays the Call ceiling; new
  `MAX_MLS_TEXT_GROUP_MEMBERS = 100` (leaves, counting every device). Both derive from
  `MAX_MLS_WELCOME_RAW_SIZE` (256 KiB); raising the text one is S10.
- Every `MlsGroup` struct literal (`groups_create.rs`, `voice_join.rs` x2, `member_edit.rs`,
  `mls/tests.rs`) sets `kind: MlsGroupKind::Call`. Every `fetch_open_mls_group_for_channel`
  caller passes a kind (`voice/mod.rs`, `voice-ingress/src/api.rs`, `reconcile.rs`,
  `routes/mls/group_open.rs`, the Mongo conflict path, tests).
- Per-user device rule inside `insert_mls_commit` (both drivers) becomes per-kind: Call = 1
  device per user (unchanged, existing structure); Text = the **enforced device cap**, checked
  inside the Text commit transaction (below). **DECISION (W0):** the limit is passed into the
  driver, so it is enforced there and not only in the route. **DECISION (W0-fix3):** enforced device cap = `min(signed-list
  device_cap, effective entitlement cap)`, where `0` means unlimited in either operand
  (so `min(0, x) = x` and only `min(0, 0) = 0` = unlimited). It is still bounded by 100
  leaves. It is never looser than the limit clients enforce (the signed value, 6.2), so an
  honest DS never sequences an Add that members must refuse as over-cap. Since W0-fix4 the
  signed value may be below the entitlement cap (4.1), so the min is usually the signed value.
- `sweep_mls_groups` (both drivers) never closes or deletes Text groups. New driver method
  `prune_mls_text_commits(older_than: Timestamp) -> Result<u64>` deletes `mls_commits` rows of
  Text groups with `created_at < older_than` (crond, daily, cutoff `now - commit_retention_days`).
  **DECISION (W1.5):** `commit_retention_days = 0` disables pruning; crond MUST NOT call
  `prune_mls_text_commits` when it is `0` (a cutoff of `now - 0` would delete every commit and
  strand every catch-up).
  **The crond task (W2 lane B43, #174).** `crates/daemons/crond/src/tasks/prune_mls_text_commits.rs`
  runs daily, registered in crond's `main.rs` beside `prune_mls_key_packages`. Each run
  reads `commit_retention_days` and: `0` = disabled, the primitive is never called (Text
  commits kept forever); a window reaching past the earliest representable time prunes
  nothing (no panic); otherwise it deletes Text commits created before `now - days`. Call
  commits are never touched. It reads neither `e2ee_enabled` nor
  `protected_channels.enabled`: pruning runs whatever the flags (#147). A failed run is an
  error, and the task wrapper retries it (the delete is idempotent).
- Close paths (`room_finished`, reconcile, `join_intent.rs` closes) touch Call groups only.

**S2 additions to `MlsGroup`, `MlsCommit` and `MlsJoinIntent` (S2-W0, #196, #197, #203; plan
section 5).** All additive, `#[serde(default, skip_serializing_if = ...)]`, Text-only, no
data migration. A Call commit applied to a group document carrying them leaves them
byte-identical (the field-level rule of (b) above):

| Field | Type | Notes |
|---|---|---|
| `MlsGroup.pending_device_removals` | `Vec<MlsPendingDeviceRemoval { user_id, device_id, created_at }>` | a SEPARATE field from `pending_removals`, so an older binary ignores it instead of reading it as user-wide (S2-D17a) |
| `MlsGroup.signer_lost` | `Option<MlsSignerLost { user_id, device_id, cause, at }>` | the device that signed the current list was revoked (S2-D17d, 6.3). The stored `cause` is only `device_revoked` ([S2b] `user_removed`); `account_unavailable` is never stored: `GET .../text_group` derives it at read time from the signer user's account flags (`UserFlags` `SuspendedUntil`, `Deleted`, `Banned`) (#222). COPIED into every successor created while it is set; only the 4.3 step-7 seat-list write clears it (#213) |
| `MlsGroup.rejoin_readd` | `Vec<{ user_id, device_id, at, protocol }>` | written by a rule-6 eviction, consumed by that device's re-Add; marks the re-Add as recovery (S2-D32). Never pruned today; pruning is owed before the `formats_v2` flip (6.3 "`rejoin_readd` lifetime"). `protocol` is S4's (2.5 "S4", ruling R-REJOIN) |
| `MlsGroup.member_refreshed` | [S2b] | S2-D34 |
| `MlsCommit.removed_reasons` | exists (B48, #169) | gains `pending_device` and [S2b] `idle` (6.1) |
| `MlsCommit.welcome` | `Option<String>` | the commit's Welcome (b64), stored on Text commits with `added`, pruned with the row, NEVER serialized into `MlsCommitInfo` or `GET .../commits` (only the Welcome route serves it, 7.2; S2-D29) |
| `MlsJoinIntent.generation`, `MlsJoinIntent.issued_at` | `Option<u32>`, `Option<i64>` | the signed fields of the Text join payload (3.13); required on Text intents of a channel whose list is v2 (#218) |

- **Generation cap (S2 replaces the `63` of 3.1; S2-D33).** `MAX_TEXT_GROUP_GENERATION`
  becomes `65535` on the server and natively (the native `generation` CHECK widens, 8.2).
- **Release primitives never queue the signer (S2-D15).** No release path (reconciler, kick,
  ban, leave, account deletion, device revocation) adds a `pending_removals` or
  `pending_device_removals` entry for the user or device that signed the current list: that
  would wedge every send and Add for good, because rule 1 (3.12.2) lets the signer device go
  only in the rejoin case. The primitive sets `signer_lost` instead, and logs and reports it
  to Sentry (ids only). The revocation pass reads that signer (the newest stored list's
  signer device) INSIDE its own claimed transaction, so a concurrent seat PUT cannot move
  the signer between the read and the write (#222); the revocation hook runs only while
  `formats_v2` is on (#219).
- **Clearing (redefined in the second fix round, #224).** One rule, both drivers: drop every
  `pending_device_removals` entry whose device is not a member of the open Text group. It
  runs in EVERY seat-list write transaction (protect, the seat PUT, a handover append, Text
  group create) and after EVERY won commit (Mongo: a second `$pull` on the pairs in step 4
  of the commit transaction; Reference: under the same locks), so an entry always names a
  device that holds a leaf and can be removed; a successor create empties both pending lists
  but COPIES `signer_lost` (#213).
- **Lock and claim order.** The new fields live on documents the paths already hold; the
  added-identity claim (6.1, S2-D17c) reads `e2ee_identities`, already in the Text commit
  path's Reference set. Pinning the identity documents' place in the Mongo claim order when
  S2-D17c lands is a recorded plan nit.

**S4 additions to `MlsCommit` and `MlsGroup` (S4-W0, S4-D1, S4-D2, S4-PA-4, S4-PA-5, #251).**
Additive, Text-only, `#[serde(default, skip_serializing_if = "Option::is_none")]`, no data
migration; a Call commit leaves them untouched (the field-level rule of (b)):

| Field | Type | Notes |
|---|---|---|
| `MlsCommit.history_visible` | `Option<bool>` | Written with the row inside the Text commit transaction, from the AD the route already parses (3.12.2): `Some(true)` when the embedded list is v2 with `history:visible`; `Some(false)` when it is v2 with `history:hidden`, or a v1 list (O-2); `None` on rows written before S4. It is the visibility of the transition INTO the row's epoch (the row at `{G}:{e'}` is the commit `e' - 1 -> e'`). The history-link PUT reads it (6.1 "S4"): an absent row, `None` or `false` refuses. **DECISION (S4-W0):** never serialized into `MlsCommitInfo` or the envelope (members read visibility from the AD they verify) |
| `MlsGroup.history_visible_at_create` | `Option<bool>` | The visibility of the group's epoch 0 (for a successor, of its BRIDGE transition): set by the Text create transaction from the seat list it binds (`prepare_text_group`), same rule as above, for EVERY Text create (fix F3, #287: a first group too, because the link held at epoch 1 also needs epoch 0 visible); `None` only on groups created before S4. Read by the link PUT for e' = 1 and by the bridge-link PUT. Field name **DECISION (S4-W0)** |
| `MlsJoinIntent.protocol` (As built, S4-W2) | `Option<u32>` | The client-claimed text protocol of `DataMlsJoinIntent.protocol` (8.3 "Text protocol"), stored by the join-intent route on EVERY Text intent, v1 and v2 lists alike; always `None` on a Call intent. Unsigned (not in the 3.13 payload) and not part of any wire info built from an intent. Read by the commit route's protocol floor (6.1 "S4") |
| `MlsRejoinReadd.protocol`, the `rejoin_readd` entry (As built, S4-W2; ruling R-REJOIN, #313) | `Option<u32>` | Copied by the commit planner from the rejoin intent a rule-6 eviction consumes (the Mongo builder carries it), because that consumption leaves the device's later re-Add no intent to read. The re-Add's protocol floor reads it instead (6.1 "S4"). `None` when that intent carried none and on entries written before S4 |
| `MlsCommit.added_protocols` (As built, S4-W2; ruling R-WELCOME, #313) | `Vec<MlsAddedProtocol { user_id, device_id, protocol: Option<u32> }>`, `#[serde(default, skip_serializing_if = "Vec::is_empty")]` | Written with the row for EVERY Text commit with `added` (v1 and v2 lists alike), in `added` order: each added device's claimed protocol from its stored join intent, else from the group's `rejoin_readd` entry for it, else `None`; an intent without `protocol` is never topped up from the entry. The Welcome route's floor reads it (6.1 "S4"), because the Add consumes the intent (2.5 step 5). Never serialized into `MlsCommitInfo`, the envelope or `GET .../commits`; empty on rows written before S4 |

- B43's commit pruning deletes `history_visible` with its row, which is why a link for a
  pruned transition can no longer be written (R9 "S4"); links already written stay (2.8).
- **Mongo-only link sums (As built, S4-W2; fix F2 of the W1 wave audit, #311).** On Mongo the
  `mls_groups` document of a holder group also carries `history_link_bytes` and
  `history_link_user_bytes.<writer_user_id>`, the running sums of its links' `size` (2.8).
  They are NOT `MlsGroup` fields: a typed read ignores them, and no path replaces a group
  document whole. The link insert's transaction `$inc`s both after its insert; a missing
  field reads as 0 and a field of another type fails the insert closed;
  `delete_mls_history_links_for_group` unsets both before it deletes the rows. The Reference
  driver keeps no sums: it adds the stored `size`s under its locks.
- `delete_protected_channel_data` also deletes the channel's history links (2.8, 7.5 "S4").

### 2.6 `Message.encrypted`

`encrypted: Option<EncryptedPayload>` on the database `Message` and the v0 `Message`
(`#[serde(skip_serializing_if = "Option::is_none")]`), mirrored in the bridge.

`EncryptedPayload` (type name pinned; v0 and database shapes identical):

| Field | JSON | Rust | Encoding and limit |
|---|---|---|---|
| `v` | number | u8 | exactly `1` |
| `group_id` | string | String | 64 lowercase hex |
| `epoch` | number | i64 | `0..=2^53-1` |
| `sender_device_id` | string | String | 32 lowercase hex |
| `nonce` | string | String | b64 of exactly 24 bytes (32 chars). The **AEAD nonce**, not the message `nonce` |
| `ciphertext` | string | String | b64; decoded length `17..=16384` bytes (plaintext + 16-byte tag); encoded length `<= 21846` chars |
| `sig` | string | String | b64 of exactly 64 bytes (86 chars) |
| `franking` | absent or `null` | `Option<String>` | reserved for S9. **DECISION (W0):** the S1 server refuses a non-null value (`ProtectedFieldRefused { field: "encrypted.franking" }`) |

- **DECISION (W0):** unknown fields inside `encrypted` are refused (`deny_unknown_fields`), so a
  future field can never be silently dropped by an old server.
- Ciphertext cap 16 KiB is enforced on the decoded length; the encoded length is checked first
  so oversized input is rejected before decoding (house pattern, `encoded_len`).
- **The message-level `nonce` is the client message id.** `Message.nonce` (already present,
  `Option<String>`) carries the `cid` (3.6). **DECISION (W0):** for protected messages it is
  REQUIRED, MUST be a ULID, and MUST be persisted and returned unchanged by every read path
  (single fetch, history fetch, the `Message` websocket event). W2 tests assert the round trip.
- Fix the empty check (`messages/model.rs` "Check the message is not empty"): a message with
  `encrypted: Some(_)` is not empty.
- **Stored-shape invariant for a protected channel** (enforced in `create_from_api_with_id`
  and `insert_message` as defense in depth): `encrypted` is `Some`; `content`, `embeds`,
  `attachments`, `masquerade`, `replies`, `mentions`, `role_mentions`, `sticker_ids`,
  `system`, `components`, `poll`, `command_context`, `webhook`, `thread_id` are all
  `None`/empty and `interactions` is default. Anything else is refused.
- **A thread is judged by its parent at the floor (W2 audit B1 (a), #182).**
  `validate_protected_insert(channel, parent)`: for a `Thread`, both drivers also read the
  parent and judge the insert on the PARENT's flag (Reference: under the same `channels`
  lock as the thread read; Mongo: a parent fetch). Rules: a Thread with no parent read
  refuses the insert (`InternalError`); a parent (or channel) that does not exist
  (`NotFound`) is unprotected; any other read error refuses (fails closed). No hold is
  needed on the parent: protect refuses a channel that has threads (#143). Before this the
  floor read only `message.channel`, and a thread is never protected itself.

**S3 (S3-B0, #327; plan 2.2 "Binding to the message", S3-PA M-1 and M-3). S3 extends the
stored-shape invariant.** A new server-visible top-level field, on the database `Message`,
the v0 `Message` and the bridge (`util/bridge/v0.rs`):

| Field | JSON | Rust | Rule |
|---|---|---|---|
| `blob_ids` | absent or array of string | `Option<Vec<String>>`, serde `blob_ids`, `skip_serializing_if = "Option::is_none"` | protected rows only; 1 to 5 entries (D-7, `MAX_FILES_PER_PROTECTED_MESSAGE`), each a ULID (0.1) naming a `protected_channel_blobs` row, no duplicates |

- **On a protected row** `blob_ids` is the one field the invariant above gains: `encrypted`
  is `Some`, `blob_ids` is `None` or 1 to 5 ULIDs, and every other listed field, `attachments`
  first among them, stays `None`/empty. `attachments` is still refused: a protected file is
  never a plaintext `File`. **DECISION (S3-B0):** `Some([])` is refused (a message without
  files omits the field), so "has files" has one encoding; a malformed list (empty, more than
  five, a non-ULID, a duplicate) is `ProtectedBlobInvalid` (400, 7.6) at the 7.3 step 1
  structural check and at the floor. **As built (B3, #352):** every one of those faults has
  this one answer, the same as a claim miss (7.7.4); a list of more than five has no error of
  its own. The fields the allowlist refuses answer before it.
- **On every other row** `blob_ids` is refused, as `encrypted` is: the non-protected branch of
  `validate_protected_send` answers `ProtectedFieldRefused { field: "blob_ids" }`, for a
  malformed list too (B3, #352: the shape is never judged there), and the
  floor in `create_from_api_with_id` / `insert_message` refuses a non-protected row carrying
  it, on both drivers (a stored-shape floor test per driver). Edits stay refused (S1), so
  `blob_ids` never changes after the insert; one blob belongs to one message, and a forward
  re-uploads.
- **Who can carry it (B4, #369; replaces B0's "also refused on scheduled messages, webhooks,
  interaction responses, imports, forwards and crossposts").** The scheduled-message, webhook
  and forum-post routes take the send's body type, so a request can name `blob_ids`: they
  refuse it with `ProtectedFieldRefused { field: "blob_ids" }`, whatever the flag, and a
  scheduled row that carries it anyway is not delivered. The other four refuse nothing,
  because they cannot carry it: the forward, crosspost, interaction and import bodies have no
  such field (a key of that name is ignored), a forward or a crosspost never copies it from
  its source (both tested, with a stray stored row), and the importers write no messages.
- **The outer payload is unchanged.** `EncryptedPayload` keeps `v: 1` and
  `deny_unknown_fields`; `blob_ids` is NOT inside `encrypted` (3.6 "S3").
- **Read paths.** `blob_ids` is served on v0 `Message` (single fetch, history, the `Message`
  event) and carried by the bridge; it is excluded from the push body (a pushd test) and from
  search. Bonfire's `MessageDelete` needs no change. The server can drop or withhold an id
  but never substitute a file: the receiver checks the envelope's refs against this list and
  each file against its `digest` (3.6 "S3").

### 2.7 Migration (revision 75, `LATEST_REVISION` 76)

Renumbered from 73 when the branch was rebased onto acutest `ab530457`, where revision 73
(the ViewAuditLog backfill) and revision 74 (payments) had already shipped. Revision 75 is
a top-level block after 74, never nested in it. Confirm with the merge steward that no
unmerged branch has claimed revision 75 before W1 lands. Revision 75 runs, in this order,
so there is never a window without a uniqueness guarantee:

1. **Backfill:** `mls_groups.updateMany({ kind: { $exists: false } }, { $set: { kind: "Call" } })`.
2. **Create** the new index on `mls_groups`:
   `{ key: { channel_id: 1, kind: 1 }, name: "open_channel_kind_group", unique: true, partialFilterExpression: { open: true } }`.
3. **Drop** the old index `open_channel_group`.
4. **Create** (W2, **DECISION (W2)**, #145) the partial unique index on `messages` that makes
   `cid` replay refusal durable (3.10):
   `{ key: { channel: 1, nonce: 1 }, name: "channel_nonce_encrypted_unique", unique: true, partialFilterExpression: { encrypted: { $exists: true } } }`.
   `nonce` is the message-level `cid` (2.6), not `encrypted.nonce`. `init.rs`, revision 75
   and the tests all build it from ONE spec (`protected_nonce_index()` and
   `PROTECTED_NONCE_INDEX_NAME`, `admin_migrations/ops/mongodb/init.rs`), because the test
   database is not migrated.

**Deploy notes (W2).** Step 4 is an index build over the whole `messages` collection. Only
rows carrying `encrypted` enter the index (production has none yet), but the build still
scans the collection. Revision 75 has not shipped, so W2 folds the index into it rather than
adding a revision. A DEV database that ran this branch before the renumber (its block was
then revision 73) is stored at revision 74: it now runs upstream's revision 74 (payments)
and revision 75, but SKIPS upstream's revision 73 (the `server_audit_log` collection, its
indexes and the ViewAuditLog grant). Reset such a database's migration document to
revision 72, or drop the database. **(W2 audit C5, #181)** That trap now fails LOUD: right
before the revision-75 block, a database stored at revision 74 WITHOUT a
`server_audit_log` collection panics (as the payments block does), naming the dev-database
trap and the fix (`db.migrations.updateOne({}, { $set: { revision: 72 } })` and restart,
or drop the database), and leaves the stored revision at 74. Upstream's own revision 74
always has the collection (its revision 73 creates it) and runs on. The partial filter
relies on `encrypted` being OMITTED (never `null`) when absent; W1's test
`message_without_encrypted_omits_the_key` pins that.
Re-check that no other branch has claimed revision 75 before W2 lands.

Then `LATEST_REVISION = 76`. `init.rs` (fresh databases) creates `open_channel_kind_group`
only, plus: `channel_entitlements` unique index on `channel_id`; `channel_seats` index on
`channel_id` and on `user_id`; `channel_seat_lists` needs only `_id`; and (W2) the step-4
`messages` index from the same spec. The Reference driver
registers the three new collections and keys its open-group check by `(channel_id, kind)`.
Update the revision asserts in `scripts.rs` (the `LATEST_REVISION` assert and the
"last migration" asserts) in the same lane.

**S2 migration block (S2-W0, #206; plan section 5).** Indexes only (every S2 field is an
additive serde default). Index names are **DECISION (S2-W0)**:

1. `channel_seats`:
   `{ key: { released_at: 1, channel_id: 1 }, name: "active_seats_by_channel" }` (the
   reconciler sweep pages channels with active seats, 6.3).
2. `mls_commits`:
   `{ key: { group_id: 1, "added.device_id": 1 }, name: "text_welcome_lookup" }` (the
   Welcome route's "newest commit that added this device", 7.2).

Numbering (the merge steward's chain of 2026-11-02): S1 `<= 75` / `LATEST_REVISION` 76
(above, as landed at `be915a8d`), S5a `<= 76` / 77, add-device `<= 77` / 78, then **S2
`<= 78` / 79**, S5b `<= 79` / 80, S4 `<= 80` / 81, S6 `<= 81` / 82. This branch carries the
S2 block as `if revision <= 78` with `LATEST_REVISION = 79`; add-device's `<= 77` block is
not on it yet, so the gap at 77 is expected, and a `scripts.rs` test pins that no block is
guarded by 77 until that block merges in. Any later renumber is the steward's call at land
time. `init.rs` creates both indexes from the same specs as the block (the test database is
not migrated). A dev database that ran an earlier numbering of this block must be reset
(the revision-74 trap above).

**S4 migration block (S4-W0, plan section 5, #252).** Assigned by the merge steward on
2026-11-11: `if revision <= 80`, then `LATEST_REVISION = 81` (land order S2 `<= 78` / 79, S5b
`<= 79` / 80, S4 `<= 80` / 81, S6 `<= 81` / 82). It creates the `mls_history_links`
collection (2.8) and its one index:

`{ key: { group_id: 1, epoch: -1 }, name: "history_links_by_holder" }` (the index name is
**DECISION (S4-W0)**).

The same block creates the `server_legal_holds` collection (2.9; fix F8, #292), which needs
no index beyond `_id`.
**As built (S4-W2).** The `history_wipe_leases` collection (2.10) is NOT in the block and has
no index beyond `_id`: Mongo creates it on the first upsert, and the Reference driver
registers its map. W2 leaves the block, its `<= 80` guard and `LATEST_REVISION` unchanged.

Every other S4 field is an additive serde default (`Channel.protected_history`,
`MlsCommit.history_visible`, `MlsGroup.history_visible_at_create`) and needs no migration.
`init.rs` creates the index from the same spec as the block (the test database is not
migrated; the `protected_nonce_index()` pattern of step 4). The Reference driver registers the
collection. Pins: `scripts.rs` gains `latest_revision_is_81` (replacing the LATEST assert of
the block before it at land time), and a MONGO test shows a database stored at revision 80
gains `history_links_by_holder` from the block. Any renumber is the steward's call at land
time. (The plan's section 5 expected `<= 78` / 79; the steward's chain supersedes it.)

**S3 migration block (S3-B0, #337; plan 2.2 "Migration", S3-PA MINOR-4).** Assigned by the
merge steward on 2026-11-27: `if revision <= 83`, then `LATEST_REVISION = 84`, a top-level
block placed AFTER passkeys' `<= 82` / 83 block. Indexes only, no data change. It creates
the collections `protected_channel_blobs` and `protected_channel_storage` (7.7.1) and the
four indexes on `protected_channel_blobs`: `{ channel_id: 1, state: 1 }`, `{ message_id: 1 }`
(sparse), `{ state: 1, updated_at: 1, _id: 1 }` (B4, #366; B0 had no `_id`) and
`{ channel_id: 1, uploader_user_id: 1, state: 1 }` (the share cap).
`protected_channel_storage` needs only `_id`. Index names are lane B1c's. `init.rs` creates
the same indexes from the same specs (the test database is not migrated), the Reference driver
registers both maps (lane B1b), and the revision asserts in `scripts.rs` move to 84. A
re-merge onto the mainline tips before READY re-checks the number; any renumber is the
steward's call.
**BE-FR1 (#341, lane FC).** The same block also creates `protected_channel_egress` (7.7.12)
with one TTL index, `protected_channel_egress_expires` on `{ expires_at: 1 }` with
`expireAfterSeconds: 0`, from a helper `init.rs` shares; the tests pin the spec literally.
Still indexes only, no data change.
**B4 (#366, lane B4-1).** The third index is `protected_channel_blobs_state_updated_id` on
`{ state: 1, updated_at: 1, _id: 1 }`; it was `protected_channel_blobs_state_updated` on
`{ state: 1, updated_at: 1 }` (why: 7.7.1). The name moved with the key because MongoDB refuses
one name for two keys. No deployed database has run the block. A development database that ran
it earlier keeps the old index and does not run the block again, so it lacks the new one until
it is created by hand; the listings still answer, with a sort.

### 2.8 `mls_history_links` (S4-D6; new collection, both drivers)

**DECISION (S4-W0), #252** for the field details; the `_id`, the driver signatures and the
retention are the plan's. Type name `MlsHistoryLink`; one row per (holder group, holder epoch,
writer USER), 3.14.4:

| Field | Type | Notes |
|---|---|---|
| `_id` | String | `{group_id}:{epoch}:{writer_user_id}` |
| `group_id` | String | the holder group G' (64 hex) |
| `epoch` | i64 | the holder epoch e', `0 ..= current_epoch(G')` |
| `prev_group_id` | String | G; equal to `group_id` when `epoch >= 1` |
| `prev_epoch` | i64 | e; equal to `epoch - 1` when `epoch >= 1` |
| `nonce` | String | b64 of 24 bytes |
| `ciphertext` | String | b64; decoded `17 ..= 40960` bytes (40 KiB; planner ruling, #300) |
| `writer_user_id` | String | |
| `writer_device_id` | String | |
| `signature` | String | b64 of 64 bytes (3.14.5) |
| `size` | i64 | the decoded ciphertext length, for the byte caps (7.1 "S4") |
| `created_at` | Timestamp | the candidate order (3.14.7) |

Driver methods, both drivers (the plan's pinned contract):

- `insert_mls_history_link(link) -> Result<InsertOutcome>`: first write wins PER WRITER USER
  (S4-RR-1). A byte-identical re-insert (every field but `created_at` and `size` equal) is a
  success with no write; different bytes from the same writer user, and a sixth distinct writer
  user for one holder epoch, are `HistoryLinkExists` (409). The five-candidate count and the
  byte caps (7.1 "S4") are checked in the same atomic unit as the insert: Mongo, a transaction
  that claims the holder group document with `$inc txn_serial` (the #143 pattern), so two
  racing inserts cannot both pass a cap or the count; Reference, under the locks below. Over a
  byte cap is `FailedValidation`.
  **Rewritten by planner ruling F2 (W1 wave audit M1 and M2; R2 and R3 of its re-review;
  #311). As built (S4-W2):** the refusals are decided BEFORE any transaction, and only an
  insert that fits claims the group:
  - The holder must be a Text group, open or closed (else `NotFound`); the row id is derived
    from the slot (`link.id` is not trusted).
  - **Mongo precheck, no claim.** In this order: the holder group (with its Mongo-only byte
    sums, 2.5 "S4"), the holder epoch's row count (`count_documents` on
    `history_links_by_holder`), then the writer user's slot (read last, so a row that lands
    in the slot meanwhile is still seen). It answers `NotFound`, `Identical`,
    `HistoryLinkExists` (a taken slot or a sixth writer) or a cap's `FailedValidation`. Rows
    are never updated and leave only with their group, and the count and the sums only grow,
    so each of these answers is final, and a refusal never write-conflicts with a Text
    commit or another link in flight. A precheck read that FAILS is no early answer: the
    insert falls through to the transaction (R3).
  - **Mongo transaction, only for a row that fits** (or a failed precheck read). Its FIRST
    write claims the holder group (`find_one_and_update` with `$inc txn_serial`, returning the
    sums as of its snapshot); it re-checks the slot, the count and both caps under the
    claim, inserts, then `$inc`s both sums. Retried as a whole within a 10 s budget (at most
    100 attempts; the commit step as 2.5 (c)). A duplicate key on the insert retries.
  - **Caps:** refused only when the stored sum plus `size` exceeds the cap, the group's and
    then the writer user's in that group; there is no zero rule (7.1 "S4").
  - **Reference:** every rule under its locks (below), summing the stored `size`s.
- `fetch_mls_history_links(group_id, before: Option<i64>, limit: i64) ->
  Result<Vec<MlsHistoryLink>>`: the rows of holder group `group_id` with `epoch < before`
  (every epoch when `None`), sorted by `epoch` descending, then `created_at` ascending, then
  `writer_user_id`. `limit` (`5 ..= 200`) caps ROWS, and the driver never splits a holder
  epoch: it drops a trailing epoch that does not fit whole (every candidate of one epoch
  arrives together). **As built (S4-W2; fix F2, #311):** Mongo sorts on `epoch` only, which
  `history_links_by_holder` serves without an in-memory sort, and orders each epoch's rows in
  Rust; `created_at` compares at millisecond precision on both drivers; an undecodable row
  fails the fetch closed. So a page can hold fewer than `limit` rows without being the last
  one (7.2 "History links").
- `delete_mls_history_links_for_group(group_id)`: idempotent; on Mongo it unsets the group's
  link sums (2.5 "S4") first, then deletes the rows, so a racing link can only leave the
  sums above its rows. ~~`delete_protected_channel_data` calls it for every Text group of the
  channel it deletes, open or closed, on both drivers.~~ **Rewritten (R2 of the W1
  re-review; As built, S4-W2):** `delete_protected_channel_data` does NOT call it. It deletes
  the links of every Text group of the channel, open or closed, INLINE: on Mongo inside its
  own transaction, after the claim of those groups, with `group_id: { $in: <their ids> }`
  beside the commits and join intents; on Reference under its locks (below). No other
  production path calls the method today; only tests do. The same cascade also removes the
  channel's `history_wipe_leases` row (2.10): on Mongo in the same transaction, on Reference
  under that lock alone, after these removals.
- **Retention:** the group's lifetime (O-6). B43's commit pruning never touches this
  collection. A link that changes no leaf stores about 0.85 KB (the 5.9 `link_wire_json`,
  which adds one leaf, is 1073 bytes), so a busy channel (about 5000 epochs a year) stores
  about 4.3 MB a year at one candidate per epoch (the plan's S4-PA-17 estimate was 700 B per
  link and 3.5 MB a year). One candidate is at most about 55 KB stored (a 40 KiB ciphertext as
  b64 plus its ids and signature); only a mass seat change comes near that.
- **Reference lock order (2.5 (d)):** `mls_history_links` comes right after `mls_commits`
  (`... mls_groups -> mls_commits -> mls_history_links -> mls_join_intents -> ...`). The PUT
  path holds `channels`, `mls_groups`, `mls_commits` and `mls_history_links`; the delete
  cascade adds it after `mls_commits`. No other path holds it.
  **As built (S4-W2):** the PUT ROUTE holds no lock (its channel, group and commit-row reads
  each take and drop their own); the insert takes `mls_groups -> mls_history_links` and holds
  both for the check and the insert; the fetch takes `mls_history_links` alone; the delete
  cascade holds it after `mls_commits`. The order above is unchanged.

### 2.9 `server_legal_holds` (S4-PA-9, O-15; the legal-hold stub until S9)

**DECISION (S4-W0 fix F8), #292** (ruling (g) revised: the hold lives in the database, not in
configuration). A tiny collection, both drivers, `_id` only:

| Field | Type | Notes |
|---|---|---|
| `_id` | String | the server id |
| `set_at` | Timestamp | |
| `set_by` | String | the privileged user id that set it |
| `note` | `Option<String>` | free text for the operator, never shown to users |

- A hold is SET while a row exists. Writes are admin-only: `set_server_legal_hold` and
  `clear_server_legal_hold` (both drivers) have no client route in S4 and are called by a
  privileged admin path (S9's) or by an operator; `fetch_server_legal_hold(server_id)` reads it.
- Read by the wipe route and by protect with a wiped genesis (refused `InvalidOperation` while
  set, 4.3 "S4", 7.2 "S4"), and by the `history_wipes` job before EACH batch (7.5 "S4"). A hold
  set between the route's read and its write is caught by the job's per-batch read, which never
  marks a wipe `Done` while a hold exists.
  **Exact rule (S4-W2 fix round, audit nit):** the sentence above overstates it. The job
  deletes nothing in a batch that began under a hold (a hold set during a batch lets that one
  batch finish, 7.5 "S4"), and it writes `Done` only after an EMPTY batch whose hold read
  found none. A hold set between that read and
  `complete_history_wipe` still lets `Done` land. That is harmless: nothing is deleted in
  that window, and `Done` only records that no plaintext row at or below B remains.
  **As built (S4-W2).** Protect reads it only on a first protect, after the owner check, the
  staff refusal and the growth gate, so only the owner learns that a hold is set; an N3
  retry of a wiped genesis is not refused (its wipe is already written, and the job stops on
  the hold). The wipe route reads it last of its gates, after the boundary check (7.2 "S4").
  The job reads it before every batch and, while one is set, releases its lease (2.10).
- Server deletion deletes the row (both drivers). Reference: its own lock, never held together
  with another (every reader reads it before taking the 2.5 (d) locks).

### 2.10 `history_wipe_leases` (S4-W2, ruling R-WIPEJOB; new collection, both drivers)

**As built (S4-W2), #314.** The `history_wipes` job's per-channel lease (7.5 "S4"; the
`scheduled_messages` claim precedent), so two crond replicas never wipe one channel at once.
Type name `HistoryWipeLease`, module `models/history_wipe_leases/`:

| Field | Type | Notes |
|---|---|---|
| `_id` | String | the channel id |
| `holder` | String | the job run holding the lease (`crond-<ULID>`, one per task run) |
| `expires_at` | i64 | unix ms from the caller's clock; `0` once released |
| `count` | i64 | rows deleted over every run; kept across a release |

Driver methods, both drivers (no client route reaches them):

- `claim_history_wipe_lease(channel, holder, now_ms, ttl_ms) -> Result<Option<u64>>`: upserts
  when the row is absent, expired (`expires_at <= now_ms`) or already held by `holder`, and
  returns the running count (`Some(0)` for a new row); `None` while another holder's lease is
  unexpired (a duplicate key on a racing upsert is `None` too).
- `advance_history_wipe_lease(channel, holder, add, now_ms, ttl_ms) -> Result<bool>`: adds to
  `count` and renews the expiry only while `holder` holds it; `false` means the lease was lost.
- `release_history_wipe_lease(channel, holder)`: sets `expires_at = 0` while `holder` holds
  it and KEEPS `count`, so a wipe stopped by a legal hold resumes its count.
- `delete_history_wipe_lease(channel)`: after `Done`; no row is not an error.

- **Lifecycle in the job (7.5 "S4").** Claimed at the start of a channel's run and advanced
  after every batch. RELEASED (count kept) on a legal hold and on a failing channel. DELETED
  after `Done`, when `complete_history_wipe` finds the wipe no longer `requested`, and when
  the channel is gone or no longer `Requested` at the claim. Left alone when an advance
  finds it lost (it belongs to the new holder).
- **`count` is a lower bound.** The job deletes a batch, then advances the lease, so a crash
  between the two undercounts by at most one batch; `Done { count }` and the audit entry
  carry that lower bound.
- **No migration, no index** beyond `_id` (2.7 "S4 migration block").
- **Cascade.** The channel-delete cascade removes the lease row: `delete_protected_channel_data`
  deletes the channel's `history_wipe_leases` row on both drivers. Mongo: a `delete_one({ _id:
  channel })` inside the cascade's transaction, on the same session as the history-links
  delete; a missing row or a missing collection is not an error. Reference: after the other
  removals it takes the `history_wipe_leases` lock ALONE (never held with another), so there
  the lease delete is NOT atomic with the rest of the cascade; harmless, because an orphan
  lease is inert (nothing reads it: the job claims only leases of channels it finds with a
  `requested` wipe, 7.5 "S4"; such a row stays until removed by hand).
- **Reference lock:** its own, never held together with another.

---

## 3. Crypto formats (W3 implements; server mirrors 3.1 and 2.6 validation)

### 3.1 Text group id derivation

**DECISION (W0).** A text group id is deterministic in the channel id:

```
group_id(channel_id, g) = lowercase_hex( SHA-256( UTF-8( "sloga-text-group-v1" LF channel_id LF decimal(g) ) ) )
```

where `g` is the **generation** (a `u32`), `0` for the first group of a channel and
`previous + 1` for each poisoned-epoch successor (`supersedes`). `g` is capped at `63`.

Why: it binds the group to the channel cryptographically. **DECISION (W0-fix):** the server
stores `generation` on the group record (2.5) and returns it with the group state; a joiner
checks `group_id == group_id(intended_channel_id, generation)` for **exactly that stated
generation** (no scan), and `generation <= 63`, **before deriving any key**. The server checks
the same equation at create. A hostile server relaying a different channel's group or Welcome
fails loudly (`ChannelMismatch`): it cannot find a generation that makes another channel's id
derive from this channel. No MLS GroupContext extension is used (an extension would require
every existing KeyPackage to advertise a new capability). A reused id is refused by the `_id`
uniqueness of `mls_groups`. Reaching `g = 64` is a loud failure; more successors are S2.

**Call squats at a derived id are evicted (W2 lane B47, W3 M9; #168).** Text group ids are
public (anyone can compute `group_id(channel_id, g)`), and a CALL create accepts any
client-chosen 64-hex id. So a member of any media-E2EE call could pre-register a Call group
at a protected channel's Text id, or at its next successor generation, and the later Text
create would fail on `_id` uniqueness: a permanent denial of protect or of the successor.
The fix is on the TEXT side, not a Call-side refusal: `create_text_mls_group` (both
drivers) EVICTS the row at its target id when, and only when, that row is a Call group (on
Mongo also a row with no `kind`) AND the target id equals the derived Text id for the
create's `(channel, generation)`. The eviction deletes the Call group with its `mls_commits`
and `mls_join_intents` rows atomically with the Text insert (Mongo: inside the create
transaction, the squat row claimed as the transaction's first write so a squatter cannot
starve it; Reference: under the existing lock order). After the transaction commits the
server logs `AUDIT mls_text_squat_evicted group=<id> channel=<id> call_channel=<id>
call_creator=<id>` (ids only). A Text row at the id still answers as before
(`InvalidOperation` / `Conflict`), and a Call row at a NON-derived id is never evicted (the
create is refused and nothing is deleted). Residuals: orphan Call commits landing after the
eviction (R22); one join-intent payload for both planes (R21).
**W2 audit fix round.** (a) A6 (#178): the eviction also deletes the E2EE envelopes queued
for the evicted id (queued envelope rows whose `group_id` is that id), in the same unit; left
queued, they would reach the Text group's members as that group's commits and Welcomes.
KeyPackages are keyed by device, never by group, so none are deleted. (b) R22 is fixed by
the Text commit marker (2.5, #177): a Call row landing at the evicted id after the eviction
can no longer win a Text epoch or be served. (c) A3 (#177): the Reference driver's Call
`create_mls_group` no longer overwrites an id that already exists, whatever its kind,
channel or state; it answers `InvalidOperation`, as Mongo's `_id` insert does. On the
`supersedes` path Reference refuses before closing the predecessor, while Mongo closes it
and then fails on `_id` (the Mongo Call path is unchanged by this round). (d) The
id being public also makes a Call create an ORACLE on a hidden channel's protected status
(R24, S2, with the HOLD of 1.1).

Only the device that signed the channel's CURRENT seat list (the owner's pinned device) may
create a text group or a successor (**DECISION (W0-fix)**, 6.1).

**S2 replaces (S2-W0, #190, #204; S2-D33, S2-D17d):** the cap `63` above becomes `65535`
(`g = 64` is no longer a failure; S1 clients refuse it loudly with `ChannelMismatch`), and
the creator rule gains the S2-D17d recovery exception (6.1 "S2 additions").

#### 3.1.1 Text group id v2 (S2-D1b, viewer-bound; closes R24)

**DECISION (S2-W0), #190.** When the channel's seat list is a v2 list (4.1.1; a channel
enters v2 only while `formats_v2` is on, 7.1, #218), a Text group id is:

```
text_group_id_v2(channel_id, g, salt) = lowercase_hex( SHA-256(
      field( ASCII "sloga-text-group-v2" )     19 bytes
   || field( ASCII channel_id )                26 bytes
   || u64_be( g )                               8 bytes
   || field( salt )                            32 bytes ) )
```

- `field(x) = u16_be(len(x)) || x` (the 3.5 encoding), so the hash input is always 91 bytes.
  `salt` is the 32 raw bytes that the `group_salt:` line of the channel's signed v2 list
  encodes (64 lowercase hex). `g` is `0 ..= 65535`.
- **Where the salt comes from.** The owner's native draws 32 random bytes from the OS CSPRNG
  at genesis (`_seat_list_sign` of version 1, or of the first v2 list over a v1 list) and
  copies the held value into every later list; it is signed and immutable (4.3 step 4c,
  4.4.1). Only callers of `GET .../seats` (ViewChannel) and members (commit AD) ever see it,
  so a non-viewer cannot compute any generation's id. Why not "the genesis seat-list hash"
  (the R24 example): the server keeps the NEWEST list only (2.4), so a late joiner never
  sees the genesis; a line carried by every list survives.
- **Server.** `groups_create` (Text) checks
  `group_id == text_group_id_v2(channel, g, stored salt)`, and the B47 eviction (above)
  tests "the target id is the derived Text id for the create's `(channel, generation)`" with
  the same derivation. **Salt source (fix round, #217):** today's
  `is_derived_text_group_id(group)` (`protected_channels/ops/reference.rs`, also used by the
  Mongo create for its first claim and its eviction check) derives from the group's fields
  only, and a v2 id cannot be derived from them. For a v2 channel the create reads the
  `group_salt` of the channel's stored seat-list row INSIDE its transaction (it already
  reads that row to bind the AD hash) and derives with it; the salt is never taken from the
  request. Every check names ONE `(channel, generation)` pair and no path loops over
  generations, so the plan's bound "g <= current_generation + 2" has nothing to bound in the
  landed B47 shape (#210 OPEN item (g)). The Text commit marker (#177) stays as defense in
  depth: a viewer in a voice call can still compute ids.
- **Native.** `formats.rs` gains the v2 derivation. A joiner checks exactly the stated
  generation (`as_of_generation`, 7.2, and the text-group state) by RECOMPUTING its id from
  the held list's salt (the W3 D14 lookup; never a scan), with `g <= 65535`, BEFORE deriving
  any key; a mismatch is `ChannelMismatch`, as in S1.
- **Which derivation a group uses (DECISION (S2-W0)).** The format of the list the channel
  holds when the group is CREATED decides: a v2 list gives a v2 id, a v1 list (a channel
  protected before the flag flip; dev data) a v1 id (3.1). A joiner holding a v2 list
  accepts only v2 ids. So on a channel whose first v2 list replaces a v1 list while a v1-id
  group is open, the owner device creates a successor (generation `g + 1`, v2 id) right
  after that list lands. **Ruling (fix round, #223):** members that adopt that first v2 list
  treat their v1-id group as SUPERSEDED (as when a successor exists: kept for history, no
  sends, join the successor), never poisoned, and a joiner holding the v2 list does not join
  it. Production holds no Text group (the HOLD, 1.1), so this costs one successor per DEV
  channel; accepting both derivations for one generation was rejected because it would keep
  a public id in use with no end date.
- **As built (S2-W3, #237).** (a) **Predicate.** Native has ONE superseded test, shared by
  `_encrypt` and `_state`: a group is superseded when its row records a successor
  (`superseded_by`) OR its id is not `group_id_for(channel, generation, held salt)` (the
  held list's derivation). So a v1-id group under a held v2 list counts even with nothing
  recorded. `_encrypt` refuses it (`MlsGroupNotFound`), `_state` reports its stored state
  with verdict `no_group` (8.3), and `_decrypt` follows 3.9 "S2". (b) **AD path.** Adopting
  the first v2 list from a commit AD records `superseded_by` = the generation + 1 id under
  the adopted salt, in the same transaction as the adoption. (c) **GET path (#223 upgrade,
  planner ruling 2026-11-11).** A v1 holder with an active v1-id group, shown a v2 list
  whose snapshot names a group that is not the v1 derivation, defers the 4.4 step 0
  recompute to the CANDIDATE list's salt, run only after anti-rollback, the signature, 4.4.1
  rules 1 to 6 and signer acceptance passed and before anything is written: the candidate
  salt must derive `as_of_group_id` at `as_of_generation` (else `ChannelMismatch`), and that
  generation must be newer than the held group's (older: `SeatListBehind`). It then adopts
  as a joiner would: the v1 group is NOT caught up, no signer-leaf check runs against it
  (the signer's leaf is checked at the successor's Welcome), and no `superseded_by` is
  written (the predicate in (a) already covers it). A v2 holder always uses its held salt.
  (d) Commits later drained in the v1-id group are judged with the v1 rules (3.12.3 "As
  built"). (e) **Known exceptions to "never poisoned"** (3.12.3 "As built"): the v1-id group
  can still be poisoned on an upgraded member in two cases.
- `sloga-text-group-v1` and the v1 derivation are untouched. Vectors: 5.8 (`g` = 0, 1, 64
  and 65535, and the 91-byte hash input for `g = 0`). A control that reuses the v1
  derivation for a v2 channel must fail on both sides.

### 3.2 MLS configuration

Text groups reuse the call stack unchanged unless stated: ciphersuite
`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (single accepted value), the same leaf
credential (`acutest:e2ee:mls-credential:v1`) and the same leaf acceptance rule (media plan
1.3: MLS signature verifies, binding signature verifies under the locally pinned slice-5
identity, pin is `binding_verified && !identity_changed`), the same Welcome-based join with a
signed join intent (`acutest:e2ee:mls-join:v1`) and the same allowed Update shape
(HPKE-only self-update, credential and MLS signature key unchanged). MLS application messages
are NOT used for text: messages are encrypted under the exported epoch key (3.3, 3.4).

### 3.3 Epoch key

For every epoch a device holds (on Welcome join and after every merged commit):

```
epoch_key = MlsGroup::export_secret(crypto,
                                    label   = "sloga/text/v1",
                                    context = raw_group_id (32 bytes) || u64_be(epoch) (8 bytes),
                                    length  = 32)
```

- `raw_group_id` is the 32 bytes the hex group id encodes (the media exporter's convention).
  The context is exactly 40 bytes. Including the epoch is belt and braces: the exporter is
  already per-epoch.
- Stored sealed (the store's existing secret sealing) in `mls_text_epoch_keys`
  `(group_id, epoch, key_sealed, roster, first_seen_at)`, where `roster` is the verified leaf
  list at that epoch: `(user_id, device_id, identity_ed25519_b64)` per leaf, from the leaf
  credentials. Never returned over IPC, never in an error.
- **Retention (R3):** epoch keys are kept for the lifetime of the local channel state.

**S4 (S4-W0, S4-D1, #253).** Wherever native derives an epoch key (Welcome join, every
merged commit, the creator's epoch 0) it also derives that epoch's HISTORY key, with the label
`sloga/text/history/v1` and the same 40-byte context, and stores it with the epoch's
visibility record in `mls_text_history_keys`, in the same SQLite transaction as the epoch key
(3.14.1 to 3.14.3). Neither key is ever deleted (S4-D4).

### 3.4 AEAD

- Algorithm: **XChaCha20-Poly1305** (`chacha20poly1305::XChaCha20Poly1305`, already a
  dependency at 0.11). Key = `epoch_key` (32 bytes). Tag 16 bytes, appended to the ciphertext.
- Nonce: **24 bytes from the OS CSPRNG, fresh per message**, never derived, never reused.
- Plaintext: the UTF-8 bytes of the envelope JSON (3.6).
- AAD: 3.5.

### 3.5 AAD (byte layout)

The AAD is the concatenation of seven fields, each encoded as `u16_be(len) || bytes`.
**DECISION (W0):** the length prefix is a 2-byte unsigned big-endian integer.
**DECISION (W0-fix), the one length rule:** each field MUST be at most 255 bytes; builders and
parsers refuse anything longer. (The fields defined below are 8 to 64 bytes.)

| # | Field | Bytes | Length |
|---|---|---|---|
| 1 | context | ASCII `sloga-text-v1` | 13 |
| 2 | channel id | ASCII of the message's channel id | 26 |
| 3 | group id | ASCII of the **64-char hex** group id (not the raw 32 bytes, **DECISION (W0)**) | 64 |
| 4 | epoch | `u64_be(epoch)` | 8 |
| 5 | author user id | ASCII of the message author (server-stamped `Message.author`) | 26 |
| 6 | sender device id | ASCII of `encrypted.sender_device_id` | 32 |
| 7 | client message id | ASCII of the `cid` (= `Message.nonce`) | 26 |

Every AAD field is reconstructible by a receiver from server-visible data before decryption,
which is why the `cid` travels in the clear in `Message.nonce`. The fixed field lengths give a
209-byte AAD; implementations MUST still build it from the length-prefixed rule, not a fixed
offset table. Section 5.6 has the field-by-field vector.

### 3.6 Plaintext envelope (inside the ciphertext)

Compact JSON object, UTF-8:

| Key | Type | Rule |
|---|---|---|
| `v` | number | exactly `1` |
| `cid` | string | the client message id, a ULID; MUST equal `Message.nonce` |
| `ts` | number | sender clock, ms since epoch |
| `text` | string | non-empty; at most `limits.message_length` characters (the existing per-account limit) |
| `replies` | array of string | message ids (ULID), at most `limits.message_replies` (5 today), no duplicates; `[]` when not a reply |

- Senders serialize keys in the order `v, cid, ts, text, replies` with no insignificant
  whitespace (serde_json compact of a struct in that declaration order). The envelope is not
  itself signed (the ciphertext is), so receivers parse it strictly but not canonically:
  unknown keys, duplicate keys, missing keys or wrong types are `MalformedTextPayload`.
- The envelope MUST fit the 16 KiB ciphertext cap: `len(envelope) <= 16368` bytes.
- Reply targets live ONLY here; the server never sees `replies` for a protected message.
  Mentions are not parsed server-side, so in S1 a mention inside protected text never pings
  (documented UX limitation).

#### 3.6.1 Envelope v2 (S3-N0; decode only in S2)

**DECISION (S2-W3), #234.** S2 native decodes the inner envelope v2 that S3 defines (S3 plan
`protected-s3-attachments-plan.md` section 2.3 and its N0 row), so a file message from an S3
sender is never red on an S2 client. S2 has NO v2 send path: `_encrypt` builds v1 only, so a
text-only message stays a v1 envelope byte for byte (S3 rule M-7; S9 overrules M-7 for
franked messages, below). Compact JSON, keys in this order, unknown, duplicate or missing
keys refused:

| Key | Type | Rule |
|---|---|---|
| `v` | number | exactly `2` |
| `cid`, `ts`, `replies` | | as v1 (3.6) |
| `text` | string | may be empty only when `files` is non-empty |
| `files` | array of file ref | required; at most 5; `[]` only with a non-empty `text` |
| `fk` | string | S9's franking key. MUST be ABSENT under an outer v1 payload: any present value, `null` included, refuses the envelope |

A file ref is `{ blob_id, key, digest, sha256, size, name, mime }` in that order, unknown
keys refused: `blob_id` 1 to 32 ASCII alphanumerics (the DM ref rule); `key` canonical b64
of exactly 32 bytes; `digest` the ciphertext SHA-256 and `sha256` the plaintext SHA-256
(reserved for S9 franking), each 64 lowercase hex; `size` the plaintext size,
`1 ..= 2^53 - 1` (no per-scope cap here: caps belong to S3's download path); `name` at most
120 UTF-8 bytes (a channel cap, tighter than the DM cap of 200 characters); `name` and
`mime` are sanitized for display only.

- **Decode order** (native `decode_envelope`, after the AEAD open of 3.9 step 6): (1) more
  than 16368 bytes is `too_large`, so the cap counts the refs; (2) the first non-whitespace
  byte must be `{`, then `v` alone is PEEKED (not an object, or no `v`: `envelope`); (3) by
  `v`: `1` the 3.6 rules, `2` the rules above (every failure `envelope`), an integer `3` to
  `255` `UnsupportedEnvelopeVersion { v }` (8.4, the grey "update" marker, never red),
  anything else `envelope`. Peeking first is what lets a newer version reach the grey
  marker; its strict decode would fail as `envelope`.
- **Outer payload.** Before the 2.6 structure check, `_decrypt` peeks `encrypted.v`: an
  integer `2` to `255` is `UnsupportedEnvelopeVersion { v }` and nothing is decrypted (S9's
  ask 1); any other value goes on to 2.6 (`structure`). The server still accepts only
  `v: 1` and refuses `franking` (2.6) until S9 changes it.
- **Signature and AAD unchanged.** The 3.7 payload is the same for both versions: the refs
  sit inside the signed ciphertext (S3 plan 2.3). An explicit `files` line is left to S9's
  signature v2.
- **Result.** `TextDecrypted.files` (8.3) carries one `FileMeta { idx, name, mime, size,
  state, fail_reason }` per ref (`[]` for v1). S2 has no download path, so every file is
  `state: "failed"`, `fail_reason: "unsupported"` (snake_case; the frontend maps it), with
  `name` and `mime` through the DM sanitizers. The key, the blob id and both digests never
  leave native. The `files[*].blob_id` subset check against `Message.blob_ids`, and the
  `blob_ids` decrypt argument it needs, are S3's (not in S2).
- **Version table.** S9 pins outer `encrypted.v` against envelope `v` in its finding F1
  (`protected-s9a-safety-plan.md` section 2; S9 handoff `protected-s9-HANDOFF.md`). What S2
  native does with each row:

| outer `v` | envelope `v` | S9 meaning | S2 native |
|---|---|---|---|
| 1 | 1 | not franked | decoded (3.6) |
| 1 | 2 | S3 files, not franked; `fk` absent | decoded (above); a present `fk` is `envelope` |
| 2 | 2 | franked; `fk` required | `UnsupportedEnvelopeVersion { v: 2 }`, nothing decrypted |
| 2 | 1 | refused | the same: the outer peek runs first |

- **Residual (accepted).** The outer `v` is not authenticated, so a hostile server can turn a
  message into the grey "update" marker by editing it (a red `structure` included). That is
  equivalent to withholding the message; no plaintext is shown.
- **Vectors are native-only** (`vectors_test.rs`, the `n0_*` tests: a one-file v2 envelope
  reusing the 5.1 `cid`, `ts`, `text` and `replies`, its corruption table, v3 and later
  grey, the ref budget against 16368 bytes, text-only encrypt still v1, outer v2 grey, `fk`
  under outer v1 refused). This document carries no `tv2:` block for envelope v2.

#### 3.6.2 Envelope v2 with files (S3; S3-B0, #328)

**S3 extends 3.6 and 3.6.1** (plan 2.3, the Refresh of 2026-11-24 item 3). S3 adds the SEND
path of the v2 envelope that S2 decodes; the v2 shape, its key order and its decode order are
3.6.1's, unchanged (one inner v2 shape for S3 and S9; S9 needs no v3 envelope for files).

- **Outer `encrypted.v` stays `1`.** S3 changes nothing outside the ciphertext: no
  `EncryptedPayload` field, no AAD (3.5) or signature (3.7) change. The refs are bound under the
  sender's signature because the signature covers the whole ciphertext. Only S9 moves the
  outer `v`, the AAD and the signature to v2 (the 3.6.1 version table); S3 files under
  franking are that table's "2 / 2" row.
- **When v2 is sent.** Envelope `v: 2` when `files` is non-empty, or when S9's franking is on
  (S9 overrules the plan's "text-only stays v1 forever", 2026-11-11: a franked text-only
  message is v2 with `files: []`). With no files AND franking off, the sender emits a v1
  envelope byte for byte, so a pre-N0 client never shows red on ordinary text. Vectors:
  text-only with franking off encrypts to v1; one file encrypts to v2; v2 with empty `files`
  decodes.
- **The server-visible list.** The sender POSTs `blob_ids` (2.6 "S3") holding the blob ids of
  its refs in `files` order; every id is one the sender's device uploaded into this channel
  and has not bound to another message (the claim, 7.7.4).
- **Receiver checks (native, S3 additions to 3.6.1).** The text decrypt command gains a
  required `blob_ids` argument (the message's outer list, `[]` when absent; S3-PA M-2).
  (1) Every `files[*].blob_id` must be in `blob_ids`; a ref outside it shows as "unavailable",
  never as another file. (2) At ingest, before any row is written: the stored row's `idx` is
  the ref's position in `files` (a ref carries no index of its own), and `size` is within
  `AttachmentScope::max_plaintext()` of the channel scope (3.6.1 deliberately carries no
  per-scope cap, and the landed v2 ref check does neither; both are lane N1b's). (3) The
  file's ciphertext SHA-256 equals `digest` before any plaintext is exposed. (4) S9-D14a asks
  S3, which owns file display, to check `sha256` (the plaintext SHA-256) of the decrypted
  file before showing it; until that lands S9 refuses file disclosures and the
  `attachments` plus franking start-up guard holds (1.1 "S3"). Ingest runs inside the 3.9
  step 10 transaction, after the signature (step 8) and removed-sender (step 9) checks.
- **What never leaves native.** `key`, `digest` and `sha256` stay in native, and
  `TextDecrypted.files` carries `FileMeta` only (3.6.1 "Result": no key, no ref, no blob id,
  no digest). The key never appears in a request, URL, header or server record, and never
  crosses IPC. Blob ids are server-visible by design (`blob_ids`); the sender's bridge learns
  the id of its own upload from the upload route (plan "Pinned signatures").
- **Budget.** The whole envelope stays `<= 16368` bytes (3.6) and is checked natively BEFORE
  any upload, so a refusal never orphans uploads; channel file names are at most 120 UTF-8
  bytes (`MAX_CHANNEL_FILE_NAME_BYTES`).

### 3.7 Signature

Ed25519 by the sender device's **vodozemac identity key** (`account.sign`, the same key that
signs the leaf credential), over the UTF-8 bytes of this newline-canonical string:

```
sloga-text-sig-v1
nonce:{b64(aead_nonce)}
aad:{b64(aad)}
ciphertext:{b64(ciphertext_with_tag)}
cid:{cid}
ts:{decimal(ts)}
replies:{reply ids joined by ","; empty when none}
```

- The plan's "nonce || AAD || ciphertext || client message id || timestamp || reply targets"
  is realized as these labeled lines. **DECISION (W0):** binary fields are b64 inside a text
  payload, because the vodozemac signing API and every existing signed payload in this
  codebase sign UTF-8 text.
- `ts` and `replies` are taken from the decrypted envelope; the reply order is the envelope
  order (not sorted).
- `sig` in the payload is `b64(signature)`.
- Verification key: the `identity_ed25519` carried in the sender leaf's credential **at the
  message's epoch** (from the `mls_text_epoch_keys` roster), never the server directory.

### 3.8 Sender procedure (`e2ee_text_encrypt`)

1. Resolve the channel's local text group by native table lookup (never from a server kind).
   None, or not active: `MlsGroupNotFound` (the existing variant).
2. Refuse `OwnerChanged` if the owner pin is in the changed state; refuse `NotSeated` if this
   user is not on the newest verified seat list.
3. **Roster check:** refuse `RosterMismatch` if any leaf's user is absent from the newest
   verified seat list or is locally known to be removed (4.4, 6.2).
4. Refuse `UpdateRequired` if the hard Update ceiling (3.11) is reached.
5. Mint `cid` (ULID) and `ts` (local clock); build the envelope; refuse oversize.
6. Build the AAD with `author = user_id` (the caller's own id), random 24-byte nonce, encrypt,
   build and sign the signature payload.
7. Record `cid` as pending-own in `mls_text_seen` (3.10).
8. Return `{ nonce: cid, encrypted: EncryptedPayload }` (the REST body minus the optional
   silent flag).

### 3.9 Receiver procedure (`e2ee_text_decrypt`), in order

Each failure is a typed, loud result (section 8.4); nothing is silently dropped.

1. `Message.encrypted` absent on a protected or locally pinned channel: not a native call; the
   bridge renders the **plaintext-in-protected** loud marker (9.3).
2. Structural validation of the payload (2.6) and of `Message.nonce` (ULID):
   `MalformedTextPayload`.
3. Group lookup by `encrypted.group_id` in the native text table; it MUST map to
   `Message.channel` (`ChannelMismatch`). The table row was admitted only after the exact
   generation check of 3.1, so a group id never maps to a channel it does not derive from.
   No local row at all: `MlsGroupNotFound` (gray marker, 9.2).
4. Epoch key for `encrypted.epoch`: absent means `UnknownEpoch { epoch, oldest_held, current }`.
   The bridge distinguishes "before this device joined" (`epoch < oldest_held`, gray history
   marker) from "ahead of us" (`epoch > current`: catch up commits, then retry once).
5. Sender leaf `(Message.author, sender_device_id)` in the stored roster of that epoch:
   absent means `UnknownSender`.
6. Rebuild the AAD (3.5) and AEAD-open: failure is `BadSig` (**DECISION (W0)**: an AEAD failure
   and a signature failure are reported identically, so the UI has one "could not verify"
   marker).
7. Parse the envelope strictly; `envelope.cid != Message.nonce` is `MalformedTextPayload`.
8. Build the signature payload (3.7) and verify against the leaf-bound identity key:
   `BadSig`.
9. **Removed-sender rule** (plan, audit finding 3): if the message arrived **live** (websocket
   push, `live = true`) at `epoch < local current epoch` and the sender has no leaf at the
   current epoch: `RemovedSender`. Also `RemovedSender` (live or history) when this device
   observed the sender's removal locally and the signed `ts` is later than that observation
   plus 5 minutes.
10. **Replay** (3.10): `Replay` if this `cid` is already bound to a different message id.
11. Success returns the plaintext plus `ts_skew = |ts - ulid_time(Message.id)| > 10 minutes`
    (**DECISION (W0)**; rendered as an informational marker, not red).

**S2 (As built, S2-W3; #234, #237).** Step 2 first peeks the outer `encrypted.v` (an integer
`2` to `255` is `UnsupportedEnvelopeVersion`, nothing decrypted) and step 7 decodes either
envelope version, peeking `v` first (3.6.1); step 11 adds `files`. **Superseded groups
(#223).** Decrypt names no refusal for a superseded group, so it is unchanged there: while
the superseded group is still the channel's newest, its messages decrypt, live ones
included (members that have not adopted the v2 list still send in it; refusing them early
would show them as removed). Once the successor is held, the superseded group is no longer
the channel's current group, so a live message in it is `RemovedSender` (step 9; the L6
rule for any older generation), and history still decrypts from held keys. Only `_encrypt`
refuses a superseded group (3.1.1 "As built").

**S4 (S4-W0, S4-D4, S4-D5, #254).** Imported keys (3.14) touch three steps (as built in
S4-W3, also steps 5 and 8):

- **Step 3.** A predecessor group reached through a bridge link gets a `mls_text_groups` row
  (`state = 'left'`) only after the 3.14.4 derivation check (3.14.8), so the lookup maps it to
  its channel like any other group.
- **Step 4 (fix F6, F7; #290, #291).** `oldest_held` is the first epoch of this device's
  CURRENT membership run of the group: the `joined_epoch` of `mls_text_membership` (the epoch of
  its latest Welcome join or of its create; 8.2 "S4"), or, for a group with no such row (joined
  before S4), the lowest epoch of the trailing run of derived epochs that ends at `current`.
  Imported epochs (`history_link`, `backup`) decrypt like derived ones. `UnknownEpoch` gains
  `removed_self: bool`: true only while the group is `left`, holds a `removed_self_epoch` r (the epoch
  that the commit removing this device establishes; fix round 2, LOW 8) and the message's
  `epoch >= r`; a Welcome
  that re-admits this device into the group clears the record. The bridge routes an
  `UnknownEpoch`: `removed_self` to the gray "Sent after you were removed" marker (9.3 "S4");
  `epoch < current` (below `oldest_held` or not), or any epoch of a closed (superseded) or
  `left` group above the last epoch held there, to the history walk (3.14.8); `epoch > current`
  in an active group to catch-up and one retry (S1). A bare `left` state never sets
  `removed_self`.
  **As built (S4-W3, #319).** `current` is the group's `last_epoch`, else the newest epoch key
  held from any source, else `-1`. `oldest_held` is `null` when the group has no membership row
  and `current` is not a held derived epoch. An epoch imported WITHOUT a text key (a
  history-key row with no epoch-key row, 3.14.7 "Text key") is `UnknownEpoch` like any other
  epoch without a key. All five fields are always serialized (8.4 "S4").
- **Steps 5 and 8 (As built (S4-W3), fix lane F5; #319).** For an epoch stored
  `history_link_disputed`, the sender's leaf is looked up in the epoch's recorded roster and
  then in each of its stored candidate rosters (3.14.2, 3.14.7 "Merged roster"), and step 8
  accepts the signature under the identity key of any leaf found (a disputed epoch can name
  one device under two keys). `UnknownSender` only when no stored roster of the epoch holds
  the leaf. The candidates are never verified rosters: a message of such an epoch always
  returns `sender_verified: false`, whichever roster held the leaf and this device's own
  messages included. Every other epoch has exactly its one roster, as before. A disputed epoch
  restored from a backup has no candidate rosters (8.5), so only its recorded roster is read
  (R31 (a)).
- **Step 9 (fix F4, #288; rewritten in S4-W3 as built, wave-audit m1, #319).** The local
  observation time of the sender's removal stays the `first_seen_at` of the first held epoch
  after the message's whose roster lacks the sender's leaf. For a `derived` or `backup` row
  (the original device's stored value, 8.5) the verdict is `RemovedSender` as before. When
  that row is LINK-SOURCED, `history_link` or `history_link_disputed` (its value is the
  MINIMUM signed `observed_at`, 3.14.7: a writer's claim), it decides nothing red, and it must
  not hide what this device saw itself. Native therefore scans on to the first epoch without
  the leaf whose row is `derived` or `backup` and applies the hard clause to THAT row's
  `first_seen_at`: `RemovedSender` when the signed `ts` is more than 5 minutes later. Only
  when that clause does not fire (or no such row is held) and the link-sourced row's own time
  clause would have fired does `_decrypt` succeed with `timing_unverified: true` (8.3 "S4"),
  and the bridge shows the grey "Timing of this message can't be verified" marker (9.3 "S4").
  The S4-W0 text read "the time clause is informational" for a `history_link` row without the
  further scan, which let an imported epoch mask a later derived one. A restore keeps link
  provenance (8.5), so the rule is the same after a restore. The live-arrival half of step 9
  and the forced-removal clause are unchanged.

### 3.10 Replay dedupe

Native table `mls_text_seen (channel_id, cid, message_id NULL)`, unique on
`(channel_id, cid)`. Own sends insert `(cid, NULL)` at encrypt time; the first decrypt of a
message binds `message_id`. Decrypting the same `(cid, message_id)` again (history refetch)
is idempotent. The same `cid` under a different message id is `Replay`; the first-seen
binding wins.

**Server replay refusal (DECISION (W2), #145 and #153; replaces the W0 text, which said a
duplicate was `InvalidOperation`).** The server refuses a repeated message `nonce` (the
`cid`) on a protected send on two paths, and BOTH answer `DuplicateNonce` (409):

- **the in-memory idempotency cache:** `consume_nonce` (`messages/model.rs`). On the
  PROTECTED path a duplicate maps to `DuplicateNonce`; the plaintext path keeps its
  `InvalidOperation`;
- **the durable index** (2.7 step 4): a partial unique index on `messages { channel, nonce }`
  over rows carrying `encrypted`. It catches a duplicate the cache no longer holds (a
  restart, another delta instance, an evicted entry). Both drivers' `insert_message` map a
  hit on THAT index to `DuplicateNonce`: Mongo matches error 11000 on the index NAME
  (`channel_nonce_encrypted_unique`), and any other 11000 (a duplicate `_id`, for example)
  stays `DatabaseError`; Reference emulates the constraint under its `messages` lock.

A 409 `DuplicateNonce` from EITHER path on a protected send means **possibly delivered**: a
bridge that retried a send after a lost response MUST refetch the channel to confirm, and
never re-encrypt under a new `cid` blindly. A conforming client sends no `Idempotency-Key`
on a protected send (below), so the request guard's own `DuplicateNonce` (a repeated header
value, 7.3) cannot be the source.

**S3 (B4, #370; #360; narrowed by BE-FR4, #376): one exception.** A `cid` whose FIRST attempt
was answered `ProtectedBlobInvalid` (7.6), and that answer received, stored nothing. The claim
runs after `consume_nonce`, so after a claim miss any later send under that `cid` is answered
`DuplicateNonce`, and that answer does NOT mean "possibly delivered". The client never sends
that `cid` again; it sends a new envelope under a new one (7.7.14).
**After a LOST answer (BE-FR4, #376; audit L5)** the rule above holds, and for ANY refusal of a
later attempt under that `cid`, not only `DuplicateNonce`. The refusal speaks of the attempt it
answers, not of the lost one. Examples: the stored first attempt started the sender's slowmode,
so the retry is `InSlowmode`; the sender lost a permission or the seat in between; the first
message was deleted and its nonce with it, so a retry the nonce cache no longer catches reaches
the claim and misses (`ProtectedBlobInvalid`). Each is "possibly delivered": the bridge
refetches, and whatever it finds it never posts that message again on its own, under any `cid`
(9.2).

**Protected sends MUST NOT send an `Idempotency-Key` header (DECISION (W0-fix)).** stoat.js
always sends one today (W0 audit: `Channel.ts` send path). The request guard
(`util/idempotency.rs`) caches the header key, and `consume_nonce(data.nonce)` refuses any
`nonce` already in that same cache (`InvalidOperation` on a plaintext send, `DuplicateNonce`
on a protected one since W2); a header and body carrying the
same token would refuse every send, and differing tokens would double-book the cache. The
`nonce` body field is the only idempotency token on a protected send.

### 3.11 Update-commit cadence (post-compromise security)

**DECISION (W0):** each device issues an HPKE-only **self-Update** commit (3.2) when its own
leaf was last refreshed by itself (join or own Update) **7 days** ago or it has **sent 500
messages** since then, whichever comes first. The check runs when the channel is opened and
before each send (`e2ee_text_state.update_due`). Hard ceiling: at **14 days or 2000 sent
messages** `_encrypt` refuses `UpdateRequired`; the bridge then commits the Update and
retries. The sender can always clear this itself, so it cannot wedge a channel.

Why these values: PCS for a compromised device is restored only when that device updates
its own leaf (another member's Update does not re-key a path the attacker still holds), so
the trigger is per device, not per group. Text is low-rate, so the call heartbeat (10
minutes) would be pure commit churn; 7 days matches the existing 7-day call backstop and the
last-resort KeyPackage lifetime, and keeps the commit backlog a returning device must replay
small relative to the 30-day commit retention (R9). 500 messages bounds the volume exposed by
one compromise in busy channels. With 100 devices the time trigger alone yields about 14
Update commits per day per channel, each a few KiB; busy channels add message-triggered ones.

### 3.12 Seat-list binding in commit `authenticated_data` (R11 mitigation)

Redesigned in W0 fix round 2 (**DECISION (W0-fix2)**, main-session decision). The round-1
form (a version and a hash, with a fetch-and-defer receiver) is withdrawn for two reasons.
First, OpenMLS 0.8.1 persists the advanced secret tree when it decrypts a PrivateMessage, so
a decrypted-then-deferred commit can never be decrypted again (`SecretReuseError`); deferral
desynced every member on the older list. Second, an insider could name a fake version and
wedge every receiver. The AD is now **self-proving**: it carries the whole signed list, so a
receiver verifies it before decrypting and never needs to fetch.

#### 3.12.1 Format

EVERY text-group commit (Add, Remove, Update) carries, as its MLS `authenticated_data`, the
committer's current seat list exactly as the server stores it. Every field is
`u16_be(len) || bytes` (the 3.5 encoding, but the 255-byte AAD limit does NOT apply here):

```
commit_ad = field( ASCII "sloga-text-commit-ad-v1" )                  23 bytes
         || field( seat-list body, exact signed bytes, 4.1 )           <= 4096 bytes
         || field( seat-list signature, RAW 64 bytes )                 64 bytes
         || u16_be( handover_count )                                    0..=16
         || handover_count x ( field( handover body, exact bytes, 4.6 )  <= 1024 bytes
                            || field( handover signature, RAW 64 bytes ) )
```

- The signer ids are not separate fields: they are lines 7 and 8 of the signed body (4.1),
  so they are covered by the signature and cannot disagree with it.
- The handovers are the channel's full stored chain in stored (append) order (2.4), so a
  member pinned to any earlier owner key can walk to the signer (4.6) without fetching.
- Parsers refuse trailing bytes, a count above 16 and any field over its limit; the whole AD
  MUST be at most **16383 bytes** (**DECISION (W0-fix3)**, was 16384), the largest length a
  2-byte MLS varint can carry. Its framing length is therefore always a 1- or 2-byte varint,
  and the 3.12.2 parser refuses a 4-byte one.
- **Worst case: 10291 bytes** (100 seats; `version`, `issued_at` at `2^53 - 1`; `device_cap`
  at `2^32 - 1`; 16 handovers of 386-byte bodies). The body is at most 2932 bytes, each
  handover entry 454 bytes. That is 15.7% of `MAX_MLS_COMMIT_RAW_SIZE` (65536, backend
  `routes/mls/mod.rs`), which still leaves at least 55245 bytes for the rest of the serialized
  commit (framing and ciphertext). It fits a 2-byte MLS varint. A typical channel (10 seats,
  no handover) is 570 bytes.
- Committer (native): call `MlsGroup::set_aad(commit_ad)` IMMEDIATELY before each
  `add_members` / `remove_members` / `self_update` (OpenMLS resets the AAD after every
  message, `reset_aad`), including every re-stage after a lost race. The embedded list is the
  device's newest verified list together with the chain it received with it, so native
  stores the chain with the list (8.2).
- Vector: 5.7.

**AD v2 (S2-D3; DECISION (S2-W0), #193).** When the newest list is a v2 list (4.1.1), the AD
is:

```
commit_ad_v2 = field( ASCII "sloga-text-commit-ad-v2" )               23 bytes
            || field( seat-list v2 body, exact signed bytes, 4.1.1 )   <= 4096 bytes
            || field( seat-list signature, RAW 64 bytes )               64 bytes
            || u16_be( chain_count )                                     0..=16
            || chain_count x ( field( chain entry body, exact bytes )    <= 1024 bytes
                             || field( its signature, RAW 64 bytes ) )
            || field( authority body, exact signed bytes, 4.10 )       0 or <= 3072 bytes
            || field( authority signature, RAW 64 bytes )              0 or 64 bytes
```

- The first five elements are the v1 layout with the v2 context. A chain entry is a handover
  (4.6) or [S2b] a succession statement (4.11), told apart by its first line; an S2a server
  never appends a succession statement, and an S2a native chain walk stops at one (4.6).
- The two authority fields are both EMPTY (length 0) when the list's `authority:` line is
  empty, and otherwise carry the stored authority whose SHA-256 that line names. A parser
  refuses one empty and one non-empty field, an authority whose hash differs from the line,
  a signature that is not 64 bytes, and any byte after the last field.
- A v1 list is always embedded in the v1 AD and a v2 list in the v2 AD; the context field
  says which. The server builds the AD from its stored row (3.12.2 compares byte for byte,
  unchanged), so `seat_list_ad_sha256` hashes the v2 bytes for a v2 row.
- **Worst case (exact, recomputed in S2-W0 and again in the fix round for the authority's
  `signer_device_id` line, #215): 14112 bytes.** It is built from the largest valid inputs:
  a v2 body of 3161 bytes (100 seats; `version` and `issued_at` at `2^53 - 1`; `device_cap`
  at `2^32 - 1`; an `authority` hash; `history:visible`; a boundary; `pre_history:wiped`; a
  salt); 16 chain entries at the largest valid entry, a 429-byte succession statement (a
  handover is 386), so 497 bytes each with framing; and a 2836-byte authority (5 owner
  devices with distinct keys, 10 delegates, 10 successors, maximal integers, a `prev` hash).
  So 25 + 3163 + 66 + 2 + 16 x 497 + 2838 + 66 = 14112, which is 21.5% of
  `MAX_MLS_COMMIT_RAW_SIZE` (65536) and fits a 2-byte varint. The plan's "<= ~14350" put the
  authority at its 3072-byte parse limit (14348); no valid authority reaches that limit
  (4.10). 5.8 pins the worst case by its length and SHA-256 together with the construction
  that produces it (`worst_commit_ad_v2_*`).
- **Every write that changes an AD input refuses a result over 16383 bytes** with
  `FailedValidation`, writing nothing: protect, a seat PUT, an authority change, a handover
  append, and [S2b] a succession append or a transfer. With today's limits no valid input
  reaches it (14112 above); the check is a backstop that keeps the 2-byte varint rule of
  3.12.2 true if a limit grows. Test: an AD of exactly 16383 bytes passes the length check
  and one of 16384 is refused.
- The 5.8 vector (3 seats, one handover, a two-device authority) is 1744 bytes.

#### 3.12.2 Server enforcement (W2, `routes/mls/commits_submit.rs`)

For a Text group the delivery service accepts a commit only if its AD is **byte-identical**
to `commit_ad` built from the newest seat-list row it holds for the channel (body, decoded
signature, stored handovers in order). Mismatch: **`ProtectedChannelResecuring { reason:
"stale_seat_list" }`** (409; existing variant, new reason value, **DECISION (W0-fix2)**). The
committer then calls `_commit_lost`, catches up, fetches and verifies `GET .../seats`
(4.4, catch-up first), and re-stages. Call groups are unchanged.

**Inside the commit transaction (DECISION (W0-fix3), mechanics rewritten in W0-fix4).** The
comparison is part of the Text commit transaction (2.5 "Commit transaction"). In it, the
group read gives `seat_list_ad_sha256`, and the effects `update_one` is filtered on
`{ _id, open: true, current_epoch: e - 1, seat_list_ad_sha256: SHA-256(received AD) }`. The
Reference driver does the same under its lock order. The route also byte-compares the AD
against the row it read, as a pre-check. Equality of SHA-256 over the full AD bytes is the
in-transaction form of "byte-identical". Every seat-list row change updates
`seat_list_ad_sha256` in its own transaction on the same group document, so the two
serialize: no seat PUT can land between check and insert. Consequence: along the epoch
sequence, embedded list versions never decrease, and a commit accepted after a seat PUT
always embeds that PUT's list or a newer one.

**AD binding in the route (DECISION (W2), #132).** The route parses the AD out of the
received commit's framing prefix (the table below; `parse_commit_ad`) and byte-compares it
with `stored.commit_ad()`, built from the stored seat-list row it read. A mismatch is 409
`ProtectedChannelResecuring { reason: "stale_seat_list" }`. Only then does it pass
`stored.commit_ad_sha256()`, the hash of the very bytes it just compared, to the driver as
the transaction's filter value `h`. It never passes the group's own `seat_list_ad_sha256`:
that value may already describe a NEWER list than the row the AD was compared with (a seat
PUT landing between the two reads), and the filter would then accept a commit embedding the
older list. It never hand-rolls the hex either. (W2 known-bad control: pass the group's
hash; the racing seat-PUT test must fail.)

**Remove rule (DECISION (W0-fix3), main-session decision; amended W0-fix4).** The DS checks a
Text commit's declared `removed` list inside the commit transaction:

1. **The CURRENT list signer's device** (the owner's signing device) may be removed ONLY in
   the rejoin case (item 6 below), regardless of the other cases (W0-fix4). That includes
   by another device of the owner user, when it is pending removal, and when it is revoked.
2. devices of the **committer's own user**, other than the committing device itself (OpenMLS
   refuses self-removal, `CannotRemoveSelf`), are allowed; or
3. devices of users in the group's **`pending_removals`** are allowed, by ANY committer, whether
   or not the user is still on the signed list. A server-forced removal (kick, ban, leave)
   leaves the user ON the list, so this case must not require "off-list" or "owner"
   (W0-fix6 clarification); or
4. devices whose E2EE identity was **revoked** (no longer exists, `E2EEIdentity::revoke_device`;
   looked up inside the transaction, 2.5) are allowed; or
5. devices of users **absent from the newest signed seat list** are allowed, ONLY when the
   committer is the current list signer's device; or
6. **rejoin case (DECISION (W0-fix4)):** a device that has an **outstanding rejoin intent
   signed by that device** is allowed. That is a stored `MlsJoinIntent` for this group whose
   `(user_id, device_id)` is the removed device, whose device is currently a member, whose
   signature verified at the join-intent route, which is no older than
   `REJOIN_OUTSTANDING_WINDOW_SECONDS` (30 s), and (**W0-fix5**) whose `created_at` is AFTER
   that device's `member_added.at` (2.5). The intent is copied into the commit row's
   `rejoin_intents` and then CONSUMED (deleted) in the same transaction (2.5 step 5). One
   signed rejoin intent therefore justifies exactly one eviction, and an intent older than
   the device's latest (re-)Add can never evict it again. This is the only way a stale leaf of a device that wiped its
   state (including the owner's signing device) can be removed, because a device can never
   remove itself.

Anything else is `FailedValidation` (removal not permitted).

**S2 (S2-W0, #196):** rule 3a (any committer may remove a device in
`pending_device_removals`) and [S2b] rule 7 (idle devices) join this list (6.1 "S2
additions"). Rule 1 is unchanged, and the release primitives never queue the signer's device
(S2-D15, 2.5).

**This rule is enforceable only together with the receiver binding (DECISION (W0-fix4)).**
The DS sees only the committer-DECLARED `added` / `removed` lists (availability-trust,
media plan T-19), never the encrypted proposals. A committer could under-declare (really
remove someone without listing them) or over-declare (list a kicked user's device so the DS
clears `pending_removals` while the leaf stays). The server-side rule binds only what is
declared. 3.12.3 step 6 makes every receiver compare the commit's ACTUAL adds and removes
with the server-recorded declarations and refuse any mismatch, which is what turns the
declarations into the truth. Without that receiver check the server-side Remove rule would be
decorative.

The server reads the AD in cleartext: a PrivateMessage's framing fields are plaintext (RFC
9420 section 6.3). Today the route only length-checks the base64 `commit`. W2 decodes it and parses
this prefix of the serialized `MLSMessage`, stopping after the AD (the rest is opaque):

| Field | Encoding | Required value |
|---|---|---|
| `version` | u16 big-endian | `0x0001` (mls10) |
| `wire_format` | u16 big-endian | `0x0002` (mls_private_message) |
| `group_id` | `<V>` varint length, then bytes | length 32; bytes = the raw 32-byte route group id |
| `epoch` | u64 big-endian | `DataSubmitMlsCommit.epoch - 1` (a commit is framed in the epoch it was created in) |
| `content_type` | u8 | `0x03` (commit) |
| `authenticated_data` | `<V>` varint length (1 or 2 bytes ONLY; a 4-byte varint is refused, W0-fix3), then bytes | length `<= 16383`; then the byte-identical check above |

`<V>` is the RFC 9420 section 2.1.2 variable-length integer: the top two bits of the first byte
give the size (`00` 1 byte, 6-bit value; `01` 2 bytes, 14-bit; `10` 4 bytes, 30-bit; `11`
invalid), and the encoding MUST be minimal. Any prefix failure (truncation, wrong constant,
non-minimal varint, length past the end) is `FailedValidation`. The 5.7 vector pins the prefix
bytes.

(W0-fix3: the round-2 note that a seat PUT could land between check and insert is withdrawn.
The compare is now inside the Text commit transaction, see above and 2.5.)

#### 3.12.3 Receiver (native `_process`), checks BEFORE decrypting

1. Deserialize the envelope as `MlsMessageIn`, `extract()` it, and require
   `MlsMessageBodyIn::PrivateMessage`. Read `PrivateMessageIn::aad()`
   (openmls 0.8.1 `framing/private_message_in.rs:52`). It is unverified at this point, which
   is why step 2 verifies it independently.
   **Non-commit content refused (DECISION (W0-fix6)).** The Text commit path accepts only
   `content_type == commit` (the framing field is readable before decryption). A standalone
   proposal or an application message arriving on it is refused with `UnexpectedMlsContent`
   BEFORE anything is decrypted or stored. Nothing ever enters OpenMLS's proposal store from
   outside. This device's own `add_members` / `remove_members` / `self_update` consume the
   proposal store by default, so a commit can never pick up a queued foreign proposal.
   A commit sent by THIS device is not decrypted (OpenMLS cannot decrypt its own message): it
   is matched against the persisted pending stage (2.5 "Commit outcome recovery").
2. Parse `commit_ad` strictly (3.12.1). On failure, do NOT decrypt: return
   `SeatListInvalid { reason: malformed }`, and the group takes the poisoned-epoch path
   (successor flow). This is loud, because an honest server refuses such a commit (6.1).
3. Check the embedded list with the 4.4 rules, **anti-rollback FIRST** (**DECISION
   (W0-fix3)**), using the embedded handovers as the chain:
   - `version < held`: NOT adopted. Signer acceptance, signature and signer-leaf checks are
     all skipped (an old list can move nothing), and processing continues. With an honest
     server this cannot happen, because embedded versions never decrease along epochs and a
     `GET` list is adopted only after catching up (4.4); it can only come from a hostile
     server. Step 6 keeps it harmless: Adds are checked against the newest held list, so an
     old list re-admits no one. It never raises `OwnerChanged`.
   - `version == held`: the body and signature must be byte-identical to the held ones,
     then continue (no other check; never `OwnerChanged`). A different body or signature at
     the same version is `SeatListEquivocation`: do NOT decrypt; poisoned path.
   - `version > held` (or nothing held): run the full newer-list checks of 4.4. That is the
     signature under the signer device's slice-5 pin, signer acceptance under the OWNER PIN
     (pin, or forward along the handover chain), and **the signer-leaf check (ONLY here,
     W0-fix3)**: the signer holds a verified leaf at the current epoch. If all pass,
     **adopt** it (persist list and chain, advance the stored version and the pin if the
     chain moved it, mark off-list leaves) and continue. A signature, structure or leaf
     failure (`BadSig`, `SeatListInvalid`) means do NOT decrypt; poisoned path.
   - `OwnerChanged` (only possible on a NEWER list) with `same_user`: do NOT decrypt; leave
     the envelope unacknowledged and show the 4.7 confirmation. On confirm, re-run `_process`.
     That is safe because nothing was decrypted and no secret-tree state advanced. Later
     envelopes wait behind it while the channel shows `unverified`.
   - `OwnerChanged` with a different user: refused outright in S1 (4.7). Do NOT decrypt;
     poisoned path; `unverified`.
4. Decrypt and stage (`process_message`).
5. Assert `ProcessedMessage::aad()` equals the bytes checked in steps 2 and 3. A mismatch can
   only be a library defect; it is the poisoned path.
6. **Membership checks, in this order** (the order is the point). The list was already
   adopted in step 3, and only then are the commit's changes checked.
   - **Adds.** Each added leaf passes the 3.2 leaf acceptance rule; its user is on the
     **newest held list** (after step 3, with an honest server, that IS the embedded list);
     it is not in forced-removal memory (6.2); per-user `device_cap` of the newest held list;
     total leaves at most 100.
   - **Proposal allowlist (DECISION (W0-fix5)).** A Text commit's
     `StagedCommit::queued_proposals()` may contain ONLY `Add` and `Remove` proposals. A
     commit with no proposals and an update path (`update_path_leaf_node()` present) is the
     3.11 self-Update, and is allowed. Any other proposal type is refused with
     `CommitDeclarationMismatch`: `Update` (by reference), `PreSharedKey`, `ReInit`,
     `ExternalInit`, `GroupContextExtensions`, OpenMLS 0.8.1's `SelfRemove` (which
     `remove_proposals()` does NOT report), `Custom`, or any extension proposal.
   - **No same-commit replacement (DECISION (W0-fix8), the round-8 HIGH).** A Text commit in
     which ANY Add proposal's KeyPackage credential `(user_id, device_id)` equals ANY Remove
     proposal target's leaf credential `(user_id, device_id)` is refused
     (`CommitDeclarationMismatch`, poisoned path).
     *The attack this closes:* a member claims victim X's KeyPackage and commits
     Remove(X's leaf) + Add(X's KeyPackage) with EMPTY declarations. The credential diff is
     then empty, the DS sees an Update-shaped commit, and the owner-device check never fires.
     Yet X's real device is evicted (`removed_self`, so `left`). Applied to the owner's
     signing device, that would silently block all signing (4.3 step 5b, 8.3).
     **This rule is REQUIRED, not redundant (DECISION (W0-fix9)). Implementers must not drop
     it.** The leaf-identity diff below does NOT catch every variant: see the
     original-KeyPackage case under "Declared vs actual".
   - **No Add of a known signature key (DECISION (W0-fix9)).** A Text commit is refused
     (`CommitDeclarationMismatch`, poisoned path) if ANY Add proposal's leaf has an MLS
     signature key equal to the signature key of ANY leaf in the PRE-commit tree. MLS
     signature keys are constant per device in v1 (3.2), so a legitimate Add always brings a
     device whose key is not yet in the tree; a match can only be a re-Add of an existing (or
     just-removed) device. This rule is independent of the credential rule above: it holds
     even if a credential were somehow mis-mapped, because it compares raw keys.
   - **Declared vs actual (DECISION (W0-fix4); "actual" redefined in W0-fix5, and over LEAF
     IDENTITY in W0-fix8).** The receiver compares the commit's ACTUAL membership change with
     the server-recorded declarations for this epoch. "Actual" is the difference between the
     group's leaves BEFORE the commit (current epoch) and AFTER it (the staged epoch's
     leaves). It is not the proposal iterators, which can miss changes (for example
     `SelfRemove`). Leaves are compared by **leaf identity**, not by credential alone:
     - for every leaf except the committer's: `(leaf_index, MLS signature key, HPKE
       encryption key)`;
     - for the committer's own leaf: `(leaf_index, MLS signature key)`, because its
       encryption key legitimately changes with the commit's update path.

     Why the encryption key is included: RFC 9420 applies Removes before Adds, and an Add
     fills the leftmost blank leaf (`free_leaf_index`). That may be the just-removed device's
     own index, or a LOWER index that was already blank (corrected in W0-fix9). A device's
     MLS signature key is constant across its KeyPackages (v1), so `(leaf_index, signature
     key)` alone does not see a re-Add that lands on the removed leaf's index. A non-committer
     leaf's encryption key never changes in a legitimate Text commit (`Update` proposals are
     refused by the allowlist), so a re-Add with a FRESH KeyPackage changes the identity and
     counts as one remove plus one add.

     **Limit of the identity diff (DECISION (W0-fix9)).** It does NOT catch re-use of the
     ORIGINAL KeyPackage. If victim X never updated since joining, X's leaf is still byte for
     byte the LeafNode from its admitting KeyPackage, which every member saw.
     Remove(X) + Add(that same KeyPackage) passes OpenMLS validation (removed indices are
     skipped by the duplicate-key checks) and refills X's own index, the leftmost blank, with
     byte-identical keys. The leaf-identity diff then sees NO change. That variant is caught
     ONLY by the proposal-level rules above: the credential rule (Add credential equals
     Remove target) and the signature-key rule (the Add's signature key is already in the
     pre-commit tree). Each catches it independently. Hence both are required.

     Each removed and added leaf is then mapped to its credential `(user_id, device_id)`:
     - actual added (after-identities absent before) must equal the declared `added`;
     - actual removed (before-identities absent after) must equal the declared `removed`;
     - the committer (the sender leaf's credential) must equal the server-stamped
       `committer`.

     **Multiset, and roster uniqueness (DECISION (W0-fix6)).** The credential comparisons
     above are MULTISET comparisons over `(user_id, device_id)`, so a duplicate leaf is
     never hidden by set semantics. Independently, a Text group refuses any epoch whose
     leaves contain two entries with the same `(user_id, device_id)`: checked at Welcome
     verification and on the staged epoch of every commit, before merge (`DuplicateLeaf`,
     poisoned path). (W0-fix8: the round-6 sentence describing a same-commit Remove + re-Add
     as a valid shape is deleted. That shape is refused, by the DS on the declarations, 6.1,
     and by every receiver on the actual proposals and leaf identities, above.)
     The Call `verify_roster` rule "at most one leaf per USER" does NOT apply to Text groups
     (multi-device is allowed up to `device_cap`). The per-`(user, device)` uniqueness rule
     replaces it for Text.
   - **Replayed rejoin intents (DECISION (W0-fix6)).** Native records the signature of every
     rejoin intent it has seen consumed by a processed commit, per group, in
     `mls_text_consumed_rejoin_intents (group_id, signature)`. A later commit citing an
     already-recorded intent is refused (`ReplayedRejoinIntent`, poisoned path). This catches
     a HOSTILE DS replaying an old intent to evict a device again (R14), which the
     server-side consumption (2.5 step 5) can only prevent on an honest DS. **Limit
     (W0-fix7):** the record is per-device history, so a device that joined after the
     original eviction cannot recognize the replay and merges it. A replay can therefore split
     verdicts (older devices poisoned and loud, later joiners merged). That is hostile-DS-only
     and loud on the older devices (R14). Unlike every other step-6 check, this one is not
     guaranteed to be deterministic across members.
     **Making "loud on the older devices" true (DECISION (W0-fix8)):**
     - the consumed set is filled on EVERY path that merges a commit carrying
       `rejoin_intents`: `_process` of others' commits AND `_commit_won` of this device's own
       commits (an own commit is never decrypted, so without this the committer would never
       record the intents it consumed);
     - `e2ee_text_remove` refuses (`ReplayedRejoinIntent`) a `rejoin_intent` whose signature
       is already in the consumed set, so an honest device never builds a replay;
     - **clock-free own-intent rule (DECISION (W0-fix9), replacing the W0-fix8 wall-clock
       check):** a device REFUSES (poisoned, loud, `ReplayedRejoinIntent`) any commit whose
       `rejoin_intents` contains an intent for ITS OWN `(user, device)` while its group is
       `active`.
       An honest `active` device never issues a join or rejoin intent: the eviction-loop
       guard refuses `_join` in `active` (6.3, 8.3). A device sends a rejoin intent only from
       `left`, and while `left` it holds no group state and processes no commits. So any
       commit citing its own intent that reaches it while `active` is necessarily a replay of
       an old intent. No timestamps, `key_package_ref` matching or `own_leaf_since_at` are
       involved. (The W0-fix8 `own_leaf_since_at` field is dropped.)

       So the victim device itself always sees a replayed eviction of ITSELF as loud, even
       when it is the newest member. It is the one device guaranteed to notice.

     The declarations travel with the commit (pinned, W2 and W3). The delivered `mls_commit`
     envelope gains `committer`, `added`, `removed` and `rejoin_intents`, copied from the
     stored commit row. They are `#[serde(default)]` in native `wire::MlsEnvelope` and absent
     on `mls_welcome` / `mls_ctl`. The commit fetch (`MlsCommitInfo`) already carries
     `committer`, `added` and `removed`, and gains `rejoin_intents`. A Text commit envelope
     missing these fields is treated as a mismatch. **(W2c, #163; W3 M1)** The server omits
     each EMPTY list (`added`, `removed`, `rejoin_intents`) from the envelope, so an absent
     list means empty and is not a mismatch; only an absent `committer` on a Text commit
     envelope is (8.1).

     Today native takes removals from the `StagedCommit` without comparing them (e2ee-core
     `mls/mod.rs`); the text path MUST compare. Any mismatch takes the poisoned path:
     `CommitDeclarationMismatch { group_id, epoch }`, loud. This is the half of the 6.1 Remove
     rule that makes it enforceable.
   - **Removes of the owner's pinned signing device (W0-fix3, amended W0-fix4).** A commit
     whose actual removes include the owner's pinned signing device is accepted ONLY if
     `rejoin_intents` contains a join intent from exactly that `(user_id, device_id)`, for
     this group, whose signature (`acutest:e2ee:mls-join:v1`) verifies under this device's
     pinned slice-5 identity for that device. Otherwise it is refused (`NotOwner`, poisoned
     path). Receivers cannot see `pending_removals` or revocations; the declaration binding
     above covers those.
   - A failure here comes after decryption, so the commit cannot be merged by anyone honest.
     **DECISION (W0-fix3):** it takes the **poisoned-epoch / successor path** (loud, typed:
     `CommitDeclarationMismatch`, `RosterMismatch`, `MlsLeafRejected`, `TextGroupFull`,
     `NotOwner` for the forbidden Remove), NOT a per-device rejoin.
   - Every honest member holds exactly the embedded list at this point, receives the same
     declarations, and runs the same deterministic checks, so all honest members reach the
     same verdict. A failure means the committer (or a hostile server) misbehaved (R14), not
     a routine race. The catch-up-first rule (4.4) and the in-transaction AD check (3.12.2)
     removed the round-2 race in which a device holding `v+1` refused an Add sequenced under
     `v`.
7. Merge.

**S2 (S2-W0, #193, #198).** Step 2 parses the v1 or the v2 AD by its context field. Step 3
also runs the S2 rules of 4.4.1 (format downgrade, immutable lines, the authority); a
failure there is the poisoned path like any other step-3 failure, and a format downgrade or
an authority rollback is `SeatListRollback` (S2 adds it to the AD path and to 9.1 step 3).
**S2 replaces** "the owner's pinned signing device" in step 6 (rule g) with "the signer
device of the newest list held AFTER step 3" (S2-D22, RR#S2-2a): when step 3 adopts a list
signed by another owner device, the pin moves to that device (4.5) and step 6 protects the
new signer. The server's rule 1 uses the same definition (the newest STORED list's signer
device), so server and native never protect different devices. The Adds check counts EVERY
leaf of the user in the post-commit roster against the cap, with no exclusion: receivers
cannot see `signer_lost` or the server's pending lists, and W3 `checks.rs` step 6 (h) at
`da03abc` counts every post-commit leaf (#212). A `rejoin_intents` entry is verified over
the Text join payload (3.13) when it carries `generation` and `issued_at`, else over the S1
payload, which native accepts only while it holds a v1 list for the channel. **No
`issued_at` check runs here (fix round, #214):** the plan's rule that a rejoin intent older
than this device's record of that device's latest Add is refused is STAGING-only (6.2
`_remove` and `_admit`), because a receiver refusal would be the poisoned path and clock
skew could then poison a group under an honest server.

**As built (S2-W3, #237): a commit in a v1-id group under a held v2 list (W3 audit finding
2).** A commit in a group whose id is the v1 derivation of its generation, processed while
the held list is v2 (a group the first v2 list superseded, on either path, 3.1.1), is judged
with the v1 rules, as the members that had not upgraded judged it when they merged it:
rejoin intents are verified with no held salt (an S1 payload verifies), and rule g names the
signer device of the list the commit's AD carries, not the held v2 list's signer. That AD
list is the held one (adopted, or byte-identical) or an OLDER one that step 3 settled
without any check. An older one names a device only when it is signed by the held list's
signer USER, verifies under that device's usable slice-5 key, and that device (device and
key) is still an owner device here: the owner pin, or an `owner_devices` entry of the held
authority of that user. Otherwise rule g names nobody and the commit is `NotOwner`
(poisoned). `_commit_won` applies the same predicate to the committer's own commit, so the
committer and the receivers decide alike. The predicate is the id derivation alone: a group
with a v2 id superseded by a recovery successor keeps the v2 rules.
**Known exceptions to "#223 never poisons" (W3 re-review, accepted).** Both stay inside the
superseded group, which takes no sends. (1) Under the v1 rules, rule h, the caps and
forced-removal memory still read the HELD v2 list's seats, so a pending v1 Add of a user the
v2 list unseated poisons the superseded group on a member that already upgraded (follow-up
owed). (2) An older AD list whose signer device was since revoked or re-keyed (or is not
pinned on this device), or is no longer an owner device, names nobody for rule g, so a
commit that members who never upgraded merged poisons the superseded group on upgraded
members. A hostile server can produce the same split on purpose by replaying a genuine old
list signed by a FORMER owner device as a commit's AD: a member that never upgraded merges,
an upgraded one poisons.

There is no fetch, no post-decrypt deferral and no "named but not held" state. A Welcome
carries no commit AD; a joiner verifies the list via `GET .../seats` before it signs its join
intent (6.3), as before.

**Welcome during a pending unseat (DECISION (W0-fix3)).** The DS refuses every Add commit
while the group's `pending_removals` is non-empty
(`ProtectedChannelResecuring { reason: "pending_removal" }`, 6.1), so an honest server never
delivers a Welcome whose roster still contains a user the newest list dropped. As defense in
depth the joiner still checks every leaf user against its newest held list. An off-list
leaf in a Welcome does NOT refuse the Welcome. The joiner keeps the group state, its verdict
is `roster_mismatch` (`_encrypt` refuses), and the shield shows `resecuring` for the first
60 s, then `unverified` (9.1 step 6). That is not a hostile red at first sight. Meanwhile the
pending Remove (by the owner, or by any member for a pending-removal user) clears it.
**S2 replaces** "refuses every Add commit while `pending_removals` is non-empty" here: an
Add that also removes every pending device and user in the same commit is allowed
(Add-clears-pending, 6.1, #223), so a Welcome's roster never keeps a pending user either
way.

### 3.13 Text join payload (S2-D6, `sloga-text-join-v1`; closes R21)

**DECISION (S2-W0), #194.** On a channel whose list is v2 (4.1.1; #218), a TEXT join or
rejoin intent signs this payload instead of `acutest:e2ee:mls-join:v1` (Call intents are
unchanged):

```
sloga-text-join-v1
v:1
user_id:{user id}
device_id:{device id}
channel_id:{channel id}
generation:{decimal, 0 ..= 65535}
group_id:{64 lowercase hex}
key_package_ref:{1 to 64 chars of [A-Za-z0-9+/]}
issued_at:{decimal ms, 0 ..= 2^53 - 1}
```

- Exactly 9 labeled lines (0.3), no trailing LF; Ed25519 by the joining device's identity
  key, signature b64. `key_package_ref` keeps the existing charset
  (`is_valid_key_package_ref`). Vector: 5.8 (`text_join_*`).
- `group_id` must equal the Text group id of `(channel_id, generation)` (3.1.1) and the
  route's group, and `generation` the stored group's generation. The plane is in the context
  string, so a Call intent can never be replayed as a Text intent or the reverse (R21).
- **Carriers.** Every carrier of the signed fields gains `generation` and `issued_at`
  (`#[serde(default)]`) so a receiver can rebuild the payload: the request body
  `DataMlsJoinIntent` (the plan's "v0 `MlsJoinRequest`"; no v0 type has that name), the
  stored `MlsJoinIntent` (2.5), the join-request event `EventV1::MlsJoinRequested`, the
  commit fetch's `MlsRejoinIntentInfo`, the envelope's `MlsEnvelopeRejoinIntent`, the
  `join_requests` rows of `GET .../text_group` (7.2), and the native wire structs
  (`wire::MlsJoinRequest`, `MlsJoinIntentPayload`). For a Text intent `channel_id` is now
  inside the signature (before, it was filled in by the server and only cross-checked, 8.1).
- **Server (join-intent route).** On a channel whose stored list is v2, a Text intent
  without `generation` or `issued_at`, or whose signature does not verify over this payload,
  is `FailedValidation`, whatever `formats_v2` says (#218); on a v1 channel the S1 payload
  is used and the two fields are ignored. `issued_at` is only bounds-checked; the
  outstanding window runs on the server's `created_at` (24 h for Text, 6.3).
- **Native.** `_join` builds this payload when it holds a v2 list for the channel (a v2 list
  implies the flag is on). Rule g's rejoin-intent check and `_admit` choose the payload by
  the carrier: with `generation` and `issued_at` present, this payload; without them, the S1
  payload, accepted only while the held list is v1. `_join` mints a fresh KeyPackage per
  intent (S1-5), so two intents never carry the same deterministic signature.
- **Rollout (corrected in the fix round, #219).** The v2 formats appear only on channels
  that entered v2 while `formats_v2` was on, so an S1 desktop never meets them before the
  flag flips. That is not true of everything S2 changes on the server, and two rules make it
  so: (a) the revocation hook writes `pending_device_removals` and `signer_lost` ONLY while
  `formats_v2` is on, because S1 natives never stage a pending-device Remove (W3 D26) and an
  entry would freeze every send; R23 therefore stays open until the flip (1.3). (b)
  `removed_reasons` gains values an S1 native does not know, so `MlsRemovalReason` gets a
  `#[serde(other)] Unknown` catch-all on the server (database model and v0) and in the
  native wire type, and native treats an unknown value as `pending_removal` for memory (fail
  closed, 6.2). **Landing constraint:** the native catch-all ships on every protected
  desktop before `formats_v2` is flipped (the planner stamps `pending_device` only for rule
  3a, whose entries exist only while the flag is on), and the server catch-all lands with
  S2-W1.

### 3.14 History keys and history links (S4-D1, S4-D2, S4-D2b, S4-D5)

**DECISION (S4-W0), #253 and #255 to #261; amended by the S4-W0 fix round (#285 to
#299).** Before S4 a joiner held keys only from its join epoch on (R4). S4 lets a device that
joins at epoch j read earlier epochs of the channel, back to the most recent point at which
history became visible, through a BACKWARD chain of links stored by the server: the link
`W(G, e)` carries the text key and the history key of epoch e of group G, encrypted under the
history key of the next epoch. A joiner derives `hist_key(j)` from its own leaf and walks
`W(j - 1)`, `W(j - 2)`, and so on. (O-1: chosen over member-to-joiner forwarding over MLS
application messages, Olm or per-joiner blobs, over a long-lived channel history key, and over
a Welcome extension; plan S4-D1.) This is an application-layer use of the MLS exporter of the
same class as 3.3; S4-W0 carried a dedicated crypto-lens audit of it and it is on the
independent-audit list (O-1).

#### 3.14.1 History key

```
hist_key(G, e) = MlsGroup::export_secret(crypto,
                                         label   = "sloga/text/history/v1",
                                         context = raw_group_id (32 bytes) || u64_be(e) (8 bytes),
                                         length  = 32)
```

- The context is the 3.3 epoch-key context; the label differs, so the two outputs are
  independent. Derived on the merged group at the same points as the epoch key (Welcome join,
  the `_process` and `_commit_won` merges, the creator's epoch 0 in `_group_create`); OpenMLS
  0.8.1 `export_secret` on the merged group is what native already calls for 3.3. Vector: 5.9
  (`history_exporter_label_hex`, `history_exporter_context_hex`).
- Never returned over IPC, never in an error or a log (as 3.3). It leaves the device only
  inside a history link (3.14.5) or a key backup (8.5).
- **Removal is MLS's.** A device removed by the commit r -> r + 1 holds `hist_key(r)` but
  never `hist_key(r + 1)`, so it can open neither `W(r)` (held at r + 1) nor any later link.
  The server holds link ciphertext only (1.2).
- Only epochs derived by an S4 build have a history key. Transitions before the S4 rollout
  have no link and never will: a walk that reaches one stops there (`missing`).

#### 3.14.2 Storage: `mls_text_history_keys` (S4-PA-20)

A NEW native table, created by an `ensure` step outside the schema ladder like the other text
tables (8.2), NOT a column pair on `mls_text_epoch_keys` (`ALTER TABLE` has no `IF NOT EXISTS`
and races a second opener; `put_epoch_key`'s fork check compares only the key and the roster):

`mls_text_history_keys (group_id, epoch, key_nonce, key_sealed, history_visible, source, PRIMARY KEY(group_id, epoch))`

**As built (S4-W3, #317)** the table has three more nullable columns, all in its `CREATE`
(the feature never shipped, so no `ALTER` exists; a development store made by an earlier W3
build lacks them and is not migrated):

`mls_text_history_keys (group_id, epoch, key_nonce, key_sealed, history_visible, source, list_version, roster, candidates, PRIMARY KEY(group_id, epoch))`

- `list_version` (ruling R-W3-3): the version of the list the visibility record was written
  under (the list embedded in the commit; the held list at a Welcome or a create). A writer
  copies it into its link's `seat_list_version` (3.14.5), else the held list's version, else
  `0`. Informational: not in the seal and not part of the identity a re-put is compared on
  (R-W3-23).
- `roster` (R-W3-24): the canonical roster JSON of a link import WITHOUT a text key (3.14.7
  "Text key"), which has no epoch-key row to hold its roster. CHECK: only on a row with a
  sealed key whose source is `history_link` or `history_link_disputed`.
- `candidates` (fix lane F5): the candidate rosters of a disputed epoch (3.14.7 "Merged
  roster"), a JSON array of 2 to 5 `{ roster, lineage, against }` in the walk's preference
  order, no roster twice, `lineage` and `against` ascending lists of writer user ids. CHECK:
  only on a row with a sealed key whose source is `history_link_disputed`. Such a row can also
  have none (a restore, 8.5).
- The key pair is all or nothing (CHECK: `key_nonce` and `key_sealed` both NULL or both set).

- `history_visible`: `1`, `0` or NULL; the per-epoch visibility record of 3.14.3 for this
  epoch (the transition INTO it). NULL on every imported row and on every provenance-only row.
  As built, only a `derived` row with a sealed key may carry one; on any other row it is
  `StoreCorrupt` on open.
- `source`: `derived`, `history_link`, `history_link_disputed` (fix round 2: imported from a
  merged roster, 3.14.7) or `backup` (S4-D5; a CHECK on the four values). It is
  the provenance of the epoch's TEXT key as well: an import writes the epoch-key row and the
  history-key row of an epoch in ONE SQLite transaction, and so does a derivation.
  `held_epoch_range` and the membership run (3.9 "S4") read provenance from this table.
  (Ruled in the S4-W0 fix round, #283 (a): `source` lives here, not on
  `mls_text_epoch_keys`, as the plan's S4-PA-20 fold moved the history key here to avoid an
  `ALTER` there.)
  **As built (S4-W3, #317).** Each kind of write has ONE writer that puts both rows:
  `record_derived_epoch` (every derivation point of 3.14.1), `record_imported_epoch` (a link
  import, a restore) and `record_disputed_epoch` (a link import with candidate rosters). Each
  refuses to run outside the caller's SQLite transaction and writes under a savepoint, so a
  refusal half way leaves neither row. No production path writes an epoch key without its
  provenance row. `held_epoch_range` still reads `mls_text_epoch_keys` alone (the lowest and
  highest epoch key held, any source); the readers of `source` are the membership-run fallback
  and step 9 of 3.9 "S4", the link builder (3.14.6) and `sender_verified` (3.9 step 11).
- **Provenance-only rows (S4-W0 fix F10, #294).** `key_nonce` and `key_sealed` are NULL on a
  provenance-only row. S4's `ensure` step BACKFILLS one (`source = 'derived'`, key NULL,
  `history_visible` NULL) for every existing `mls_text_epoch_keys` row that has none, inside its
  `BEGIN IMMEDIATE` (`INSERT ... SELECT ... WHERE NOT EXISTS`, so a second opener inserts
  nothing); a restore writes a `backup` provenance row for an epoch the backup carries without
  a history key (8.5). After the backfill an epoch-key row with NO history-key row is
  `StoreCorrupt` (fail closed), never "derived by default".
  **As built (S4-W3, wave-audit M1; #323).** A restore writes the provenance-only row under the
  source the epoch RESTORES as (8.5 "Restore"): `backup`, or the link source it was held under.
  So a provenance-only row can be `history_link` or `history_link_disputed` too, when a backup
  entry names a link source and carries no history key (an S4 writer stores every link import
  with its history key, so an honest backup has none).
- **Seal (DECISION (S4-W0)).** The store's existing secret sealing, under its own AAD:

  ```
  "sloga-text-history-key" 0x00 group_id 0x00 u64_be(epoch) 0x00 source 0x00 v
  ```

  where `group_id` is the 64-char hex as ASCII, `source` its ASCII value, and `v` one byte:
  `0x01` visible, `0x00` hidden, `0x02` absent (NULL). The AAD binds a SEALED key to its row
  AND to its visibility and provenance, so a store edit that flips `history_visible` (to make
  the device build links for a hidden transition) or relabels an imported row that holds a
  sealed key `derived` makes the row fail to open (`StoreCorrupt`, fail closed), as 3.3's seal
  binds the roster. A provenance-only row seals nothing and is never used to build or open a
  link. Vector: 5.9 (`history_key_seal_aad_hex`, 106 bytes for a 64-char id).
  **As built (S4-W3, #317).** Two suffixes follow the vector's bytes, each only when its
  column is set: `0x00 || sha256(roster JSON)` for a row that carries `roster`, then
  `0x01 || sha256(candidates JSON)` for a row that carries `candidates`. The vector's row has
  neither and is unchanged; the four shapes cannot collide. An edited, swapped or dropped
  roster or candidate list makes the row fail to open.
  **Corrected in S4-W3 (wave-audit m2).** The S4-W0 sentence read "relabels an imported row
  `derived` makes the row fail to open" without the limit to sealed rows. That was false for
  PROVENANCE-ONLY rows: they have no seal, so their `source` is bound to nothing, and someone
  who can write the store file can relabel one (`backup` or a link source to `derived`, or
  back) with no open failing. Such a row still holds no history key, so whatever its label it
  builds and opens no link. What the label changes: step 9 of 3.9 "S4" then treats that row's
  time as this device's own observation (a hard `RemovedSender` instead of the grey marker),
  a `history_link_disputed` label taken off lets step 11 verify senders again, and the
  membership-run fallback of step 4 counts the row as derived. The epoch-key row's own seal
  still binds its key and roster (3.3). Follow-up, before the `history_setting` flag: a sealed
  marker for provenance-only rows.
- **Writes.** A plain INSERT, as `put_epoch_key`: on a primary-key conflict the stored row is
  opened and compared; the identical key, visibility and source are a no-op, anything else is
  a fork, refused with `StoreCorrupt`, nothing written. An import never overwrites a held row
  (3.14.7 "Anchor").
  **As built (S4-W3, #317).** The compared identity also covers `roster` and `candidates`; a
  `list_version` that alone differs is a no-op (R-W3-23). So re-recording a derived epoch with
  another visibility is a fork. An import is refused when EITHER row of the epoch exists and
  writes nothing. **One exception (wave-audit m4):** when `record_derived_epoch` meets an
  epoch held as a link import (`history_link` or `history_link_disputed`) whose stored history
  key, and text key when one is held, are IDENTICAL to the derived ones, it deletes the
  import's rows and writes the derived record in their place (the derived roster, visibility
  and `list_version`, `first_seen_at` = now; stored candidates go with the row): the device's
  own derivation is the stronger evidence, and without this a device that derived an epoch it
  had imported would be refused as forked. A different key, or a link row with no sealed key,
  stays `StoreCorrupt`. A `backup` row is never replaced.

#### 3.14.3 Per-epoch visibility record (S4-D1, S4-D2; S4-PA-4, S4-RR-6)

The `history_visible` of epoch e + 1 is written ONCE, when the device derives epoch e + 1:

- `_process` and `_commit_won` of the commit e -> e + 1: visible (`1`) iff the list embedded
  in that commit's AD (3.12.1) says `history:visible` AND the newest list this device holds
  after 3.12.3 step 3 says `history:visible`; else hidden (`0`). A v1 list, embedded or held,
  counts as hidden (O-2);
- a Welcome join at epoch j: from the newest list the joiner verified before it signed its
  join intent (6.3), the same rule (it is its only list);
- the creator's epoch 0 (`_group_create`, a first group or a successor): from the list the
  create binds, which is the device's newest verified list (the server's
  `history_visible_at_create`, 2.5 "S4", comes from the same list; S4-RR-6).

**As built (S4-W3, #318).** The record is written with the epoch's keys by
`record_derived_epoch` (3.14.2), together with `list_version`: the embedded list's version
for a commit, the held list's for a Welcome or a create. It fails closed to HIDDEN:

- `_process`: an embedded list that does not parse at this point, or no held list, records
  hidden (and no `list_version` in the first case);
- `_commit_won`: the embedded list is read from this device's own PERSISTED pending commit
  (2.5 "Commit outcome recovery"), not from a server value; one that cannot be read records
  hidden, with a loud log;
- written once: recording the same epoch again with the other value is a fork
  (`StoreCorrupt`, 3.14.2 "Writes").

**Both ends visible (S4-W0 fix F3, #287).** A link `W(G, e)` (held at e + 1) is built ONLY
when the records of BOTH e AND e + 1 are `1`; a bridge (held at (G', 0)) only when the
creator's record of (G, e) AND of (G', 0) are `1`. Messages of an epoch are sent under the list
in force during that epoch, which is the list embedded in the commit INTO it; so the epoch that
was current when the owner switched hidden -> visible (its commit into it said hidden) is never
linked, and "messages sent from now on" (9.5) is exact. `e2ee_text_history_link_build` and the
`_commit_won` link (8.3 "S4") check both records; native NEVER consults the currently held list
for this: after a hidden -> visible flip, a fallback builder could otherwise build links for old
hidden transitions and hand them to a hostile server (S4-PA-4). The records are the native
half of the enforcement whose server half is the PUT's check on BOTH commits (6.1 "S4"); a link
for a hidden epoch needs an honest member AND the server to fail, and any member can leak what
it reads anyway (S4-D2; the owner copy says so, 9.5).

**The switch commits at once (S4-W0 fix round 2, NIT; #309).** A list that changes `history`
is followed at once by a self-Update commit from the switching device (as an unseat is followed
by its Remove, 6.3), so the first epoch under the new setting begins when that commit lands.
"Messages sent from now on" (9.5) counts from that commit; a message sent between the list
landing and that commit belongs to the old setting.

#### 3.14.4 Addressing: the holder (G', e') (S4-PA-5)

A link is addressed by its HOLDER, the group and epoch whose history key encrypts it:

- **e' >= 1 (an ordinary link):** G = G' and e = e' - 1; its visibility is that of commits e'
  and e' - 1 (for e' = 1, of commit 1 and of G's epoch 0, `history_visible_at_create`).
- **e' = 0 (a bridge link):** written by the creator device of successor G' at creation. G is
  the group G' supersedes (the channel's Text group at generation g - 1), and e is the NEWEST
  epoch of G for which the creator holds a DERIVED key (a poisoned commit is never merged, so
  it never yields one; S4-RR-6). The server takes the bridge's visibility from the list bound
  at the successor create (`history_visible_at_create`) AND from G's visibility of e (commit e,
  or G's `history_visible_at_create` when e = 0); the creator's native records come from the
  same lists (3.14.3).
- **Derivation check.** Before importing anything from a bridge, a joiner checks
  `G' == text_group_id_v2(channel, g, salt)` and `G == text_group_id_v2(channel, g - 1, salt)`
  with the salt of its held list (3.1.1, S2-D1b); a mismatch is
  `HistoryLinkInvalid { reason: malformed }`. A bridge never reaches a v1-id group: the first
  v2 list over v1 is `history:hidden` (4.1.1), so the bridge of the v1-to-v2 successor (#223)
  is hidden and has no link.
- The server id is `{G'}:{e'}:{writer_user_id}` (2.8). The PUT checks `e' <=
  current_epoch(G')`; a closed (superseded) G' still accepts late links (6.1 "S4").
- **Dormant channel (S4-W0 fix round 2, NIT; #309).** The bridge PUT needs G's visibility at
  `prev_epoch`, read from G's commit at that epoch (6.1 "S4"). A recovery successor of a
  channel dormant longer than commit retention finds that commit pruned and gets NO bridge
  link: history before the successor then stays only on the devices that hold it (and in their
  key backups, 8.5).

#### 3.14.5 Link format

**Plaintext.** Compact JSON, UTF-8, these keys in this order, no insignificant whitespace;
parsed strictly (the 3.6 rule: an unknown, duplicate or missing key or a wrong type is
`malformed`):

| Key | Type | Rule |
|---|---|---|
| `v` | number | exactly `1` |
| `group_id` | string | G, 64 lowercase hex; MUST equal the expected G (3.14.7 step 1; S4-PA-21) |
| `epoch` | number | e; MUST equal the expected e |
| `text_key` | string | b64 of the 32-byte epoch key of (G, e) (3.3) |
| `history_key` | string | b64 of the 32-byte `hist_key(G, e)` |
| `added` | array | **(fix F12, #296)** the leaves of the HOLDER roster `roster(G', e')` that are not in `roster(G, e)`, as full entries `{ leaf_index, user_id, device_id, identity_ed25519 }` (that key order), sorted ascending by `leaf_index` |
| `removed` | array | the leaves of `roster(G, e)` that are not in `roster(G', e')`, full entries, the same shape and order |
| `seat_list_version` | number | **DECISION (S4-W0):** the version of the list embedded in the commit that created (G, e) (for e = 0, the list bound at that group's create); informational (3.14.7; ruled in the fix round, #283 (f)) |
| `observed_at` | number | the writer's own `first_seen_at` of (G, e), ms (3.14.7; used only for the informational timing check of 3.9 "S4") |

- **Roster by difference (F12).** "Not in" compares FULL entries (all four fields). The joiner
  derives `roster(G, e) = (roster(G', e') - added) + removed` exactly (3.14.7 step 4), so no
  full roster travels and a writer cannot slip a changed identity key into an unchanged
  member's entry. For an ordinary link `added` and `removed` are the leaves the commit
  e -> e + 1 added and removed (an Update changes neither); for a bridge they are the
  difference between G's roster at e and the successor's single-leaf epoch 0.
- **Size (planner ruling, #300).** The plaintext of a link that changes nothing is under
  300 bytes. The largest change one commit can make (99 leaves removed and 99 added under the
  100-leaf cap) at the widest values gives 35379 bytes with the tag, within the 40 KiB cap
  (40960 bytes, 2.8), and 229 changed entries at the widest values would still fit (vectors 5.9
  `worst_link_raw_len`, `worst_link_within_cap`, `link_entries_within_cap`): every link an
  honest commit or bridge can produce is storable, so a legitimate mass seat change never cuts
  history. **A link over the cap is still not built** (`refused: "too_large"`, 8.3 "S4"), which
  honest traffic cannot reach: the bridge logs it loud and the OWNER's devices, which hold the
  same epochs and reach the same refusal on their own duty run, show "History from before
  {time} can't be shared with new members: too many people joined or left at once." (9.5). The
  walk then stops there (`missing`).

**AEAD.** XChaCha20-Poly1305 (3.4) with the key `hist_key(G', e')`, a fresh 24-byte nonce from
the OS CSPRNG per link (never derived, never reused), and the AD:

```
link_ad = field( ASCII "sloga-text-history-link-v1" )   26 bytes
       || field( ASCII G' (64 hex) )                    64 bytes
       || u64_be( e' )                                    8 bytes
       || field( ASCII G (64 hex) )                     64 bytes
       || u64_be( e )                                     8 bytes
```

`field(x) = u16_be(len(x)) || x` (3.5); the two epochs are raw `u64_be`, as in 3.1.1. The AD is
always 176 bytes. A link replayed at another holder, or relabeled with another (G, e), fails
its AD, because a receiver rebuilds it from the EXPECTED values, never from wire fields (3.14.7
step 1).

**Signature.** Ed25519 by the WRITER device's vodozemac identity key (the key bound in its
leaf credential), over the UTF-8 bytes of:

```
sloga-text-history-link-sig-v1
group:{G'}
epoch:{decimal e'}
prev_group:{G}
prev_epoch:{decimal e}
writer_user:{writer user id}
writer_device:{writer device id}
nonce:{b64(nonce)}
ciphertext:{b64(ciphertext with tag)}
```

Exactly 9 lines (0.3), no trailing LF; the signature is b64. The writer ids are inside the
signature (S4-PA-21).

**Wire.** `HistoryLinkWire { group_id (G'), epoch (e'), prev_group_id (G), prev_epoch (e),
nonce, ciphertext, writer_user_id, writer_device_id, signature }`, snake_case JSON, in that
order (the plan's pinned contract): the PUT body, each GET row, and the native argument and
result (8.3 "S4"). `contest` is NOT a field (fix F9: it is a query parameter of the PUT).
Vectors: 5.9 (`link_*`: `W(G0, 7)` held at (G0, 8), whose commit added the member's device;
`bridge_*`: a bridge into generation 1 that leaves the member's device behind).

#### 3.14.6 Writer duty and contest (S4-PA-2; S4-RR-1)

Only a device holding `text_key(G, e)`, `hist_key(G, e)` and `hist_key(G', e')`, each from a
DERIVED row with a sealed key, with both visibility records of 3.14.3 visible, builds a link.
(**DECISION (S4-W0):** derived rows only, so a device never re-signs keys it merely imported
and cannot launder a forged candidate under its own signature.)

1. **The committer** of e -> e + 1 gets `history_link: Some(...)` from `_commit_won` when both
   records are visible (8.3 "S4"), and the bridge PUTs it. The creator of a successor calls
   `_history_link_build(G', 0, [])` right after the create succeeds and PUTs the bridge link.
2. **Every other member** holding e and e + 1 (derived), after a stagger of
   `leaf_index x 2 s` (the 6.3 removal-duty stagger; **DECISION (S4-W0)**), fetches the
   stored candidates of (G', e') and calls `_history_link_build(G', e', candidates)`. Native
   opens each candidate with its own `hist_key(G', e')` and compares the carried keys and the
   carried `added`/`removed` with its own: if any candidate carries all of them, with an `observed_at` no more
   than 5 minutes after its own `first_seen_at` of (G, e) (fix round 2, LOW 5), it returns no
   link; otherwise it returns its own link, flagged `contest: true` when candidates existed,
   and the bridge PUTs it with `?contest=true`.
3. **Contest (fix F9, #293; ruling (b) revised).** `contest` is a QUERY PARAMETER of the PUT,
   client-claimed and never security-bearing. The server writes
   `AUDIT mls_history_link_contest group=<id> epoch=<n> writer=<user id>` (ids only) and emits
   `ProtectedChannelChanged { scope: ["history"] }` (7.5 "S4") at most once per group per 5
   minutes. The contesting bridge logs it loud (a console error and a Sentry breadcrumb, ids
   only). The OWNER notice fires ONLY after the owner's own native, on that event, opens the
   stored candidates of the holder under its own keys and confirms a SIGNED mismatch (a
   candidate whose signature verifies under its writer's leaf, 3.14.7 step 2, and whose keys
   or entries differ from the owner's): it names the writer of the mismatching candidate, not
   the contester ("{writer} shared history keys for #channel that don't match. New members may
   not be able to read some earlier messages.", 9.5). An owner device that does not hold the
   epochs cannot confirm and shows nothing.
4. **Slots.** Up to N = 5 candidates per holder epoch, at most ONE per writer USER, counted
   per distinct user (S4-RR-1: per-device slots would let one user with five devices fill
   every slot and block the honest contest), each user's first write winning (2.8). A forged
   candidate cannot be accepted without evidence (3.14.7 "Evidence"), so one malicious member
   only adds noise; five colluding seated users can fill every slot, and two colluders can
   forge evidence (residuals R32, R34).

**As built (S4-W3, #318).**

- **Own leaf (wave-audit m3).** Besides the three derived keys, the builder needs THIS
  device's leaf (its user and device id) in `roster(G', e')`. A joiner vouches a link under
  its writer's leaf in the holder roster (3.14.7 step 2), so a device with no leaf there has
  no link to give; it is refused `not_derived`.
- **Refusals, in this order.** `not_derived`: any of `text_key(G, e)`, `hist_key(G, e)` and
  `hist_key(G', e')` is not held from a derived row with a sealed key, or the own leaf is
  missing. That includes a holder epoch this device has not entered yet, or does not hold at
  all (8.3 "S4" read `hidden` for an absent record: the answer is `not_derived`), a bridge
  whose predecessor holds no derived epoch, and a bridge asked of a generation-0 group. Then
  `hidden`: both rows are derived and either record is not visible. Then `too_large`. An
  unknown group is `MlsGroupNotFound`, not a refusal.
- **The committer's link (step 1; rulings R-W3-17, R-W3-31).** `_commit_won` builds it inside
  the transaction of the won commit. It is ALSO built when `_commit_won` answers `duplicate`
  (a retry after a lost response, or after the pipeline already merged the own commit's
  echo), so a link lost with a dropped response is recovered; each build draws a fresh nonce,
  and the server's first write wins (2.8), so a repeat is harmless. A build ERROR never fails
  the won commit: `history_link` is `None`, logged loud, and the other members' duty run
  (step 2) covers the holder.
- **The contest comparison (step 2) is stricter than "it opens".** A stored candidate
  discharges the duty only if a joiner would accept it too: the wire shape and position of
  3.14.7 step 1, a signature that verifies under its writer's leaf in `roster(G', e')`, the
  same keys and entries, and an `observed_at` within the 5 minutes. A candidate that is not
  for this position or not signed by a member is ignored: it neither discharges the duty nor
  is named. A member-signed candidate that does not open under this device's key, or carries
  other keys or entries, is a mismatch: its writer is listed in `mismatched_writers`, once.
  An identical candidate that is too late is ignored, and the own link is returned. A call
  takes at most 200 candidates (`InvalidArgument { field: "candidates" }`).

#### 3.14.7 Joiner verification: a level-by-level search over states (S4-PA-2, S4-RR-2; fix rounds 1 and 2)

**Rewritten in S4-W0 fix round 2 (#301, #302)**, replacing both the first-in-stored-order
acceptance of round 1 and the depth-first backtracking of fix round 1 (#285): no candidate
wins by being stored first, the search never revisits an earlier level, and nothing
relies on AEAD key commitment (XChaCha20-Poly1305 is NOT key-committing: one crafted ciphertext
can open under two keys to two plaintexts, so "it opened under this key" proves nothing about
any other key).

**States.** The walk goes down one holder at a time (3.14.8). A STATE is a pair (holder, carried
history key): the history key that opens that holder's links, plus what the candidates carrying
it said about the epoch it describes. The first state is the device's own: its lowest held
epoch of the run being extended, with its own history key, text key and roster. A state at
holder (G', e') is EXPANDED by fetching every stored candidate of (G', e') and checking each
against that state (steps 1 to 4); every candidate that passes carries a pair of keys for
(G, e) and derives a roster for it. The passing candidates, over all states of (G', e'), are
grouped by the HISTORY KEY they carry: each group is one state at the next holder down, (G, e).

- **Merged roster (fix round 2, HIGH 2; rewritten in S4-W3 as built, fix lanes F2 and F5,
  #320).** The S4-W0 rule made the state's roster the UNION of the rosters its candidates
  derived and derived the level below from that union. As built, native keeps EVERY distinct
  roster the candidates derive (step 4) as a VARIANT of the state and never replaces them by
  their union:
  - **Disputed.** A state with one variant is undisputed and its epoch is imported
    `history_link`. A state with more than one is DISPUTED: its epoch is imported
    `history_link_disputed` with its variants stored as the row's `candidates` (3.14.2),
    `_decrypt` takes a sender's leaf from any of them and reports every sender of that epoch
    `sender_verified: false` (3.9 "S4" steps 5 and 8), the bridge shows "Sender couldn't be
    verified (history)", never green, and the disagreement is logged loud.
  - **Vouch with the union, derive from each variant.** Step 2 vouches the next level with
    the union of the variants (every leaf any of them holds; a writer whose device appears
    under two keys is tried under each). Step 4 derives the next level from EACH variant on
    its own, never from the union: a candidate passes when its difference applies exactly to
    at least one variant, and every (variant, difference) pair gives one roster of the state
    below. A forged entry in one candidate's roster (a pre-placed `removed` entry, an occupied
    leaf index) therefore cannot make the honest link below fail its derivation.
  - **Recorded roster.** The roster stored for the epoch is the one variant; for a dispute,
    the union when it is itself a roster (unique `leaf_index` and unique `(user_id,
    device_id)`), else the first variant in the ranking below.
  - **Memory.** Each variant carries `lineage`, the writer users of every link on the way to
    it since the dispute opened, and `against`, the writer users whose links passed for the
    same state and derived something else from the same base. Devices of one user count as
    one writer. Both are stored with the candidates.
  - **Prune by probe.** At the holder's own step, before the state is decided or expanded, a
    qualifying probe (below) that opens under the state's decided text key and carries a
    strictly parsed envelope bound to its nonce names a sender leaf and the key that signed
    it, which is what `_decrypt` checks (3.9 steps 5 and 8). It SUPPORTS a variant that holds
    that leaf under that key, unless the probe's author is in that variant's `lineage`
    (whoever shaped a roster could also have planted the message that fits it). A variant is
    CONTRADICTED when a probe that supports some variant does not find its sender in it.
    Contradicted variants are dropped, loud, unless that would drop them all. This picks among
    the rosters of a state; it is never evidence for the state.
  - **Collapse.** A state left with one variant is undisputed again and forgets its memory
    (unless it is sticky, below).
  - **Ranking.** Which variants are kept past a cap, and which is recorded when the union is
    no roster: (1) the fewest users `against` it; (2) the most writer users at this level;
    (3) a SHA-256 over a random per-session salt and the roster, a content order nobody
    outside the process can predict (never the order of arrival, which a writer could aim).
    The ranking is not evidence and accepts nothing.
  - **Both caps.** A state keeps at most FIVE variants once its own step has settled it
    (what a row stores); the rest are dropped in ranking order, loud. A new state builds at
    most 25 (variant, difference) pairs before that step, cut in ranking order before any
    roster is built (a page can carry 200 candidates).
  - **Sticky after a restore.** A walk session that starts at a held disputed epoch loads its
    stored candidates as its variants, with their memory. A disputed epoch stored WITHOUT
    candidates (a restore: 8.5 does not carry them) starts from its recorded roster alone and
    is STICKY: no probe prunes it and nothing imported below it is ever undisputed.

  **What holds, and what does not (residual R31, amended).** With ONE forger among honest
  writers of a holder, on a device that was not restored: disagreeing rosters never stop the
  walk; an honest sender of the disputed epoch stays readable, unverified; and the true
  roster has at most that one user against it while every other roster has an honest writer
  against it, so the true roster survives both caps. The S4-W0 sentence "one writer's forged
  `added`/`removed` cannot cut history" is true only inside those limits. Outside them:
  (a) a disputed epoch that was RESTORED has no candidates, so an honest sender outside its
  recorded roster is `UnknownSender`, the dispute is sticky, and a forged entry in the
  recorded roster can again stop the walk below (`roster_diff_mismatch` on every candidate);
  (b) a forged roster with an EXTRA leaf still fits the honest links and holds every honest
  sender, so no probe contradicts it: the epochs below stay disputed until a link stops
  deriving from it or the walk ends; (c) TWO colluders (a writer and a probe author, or the
  server and a member) can have the true roster pruned or outranked; (d) a SOLE forged writer is
  imported undisputed. **(a) is a precondition for turning the `history_setting` flag on:**
  the backup text section must carry the candidate rosters first (8.5).
- **Text key.** Candidates of one state normally carry one text key. When they carry more than
  one, the state's text key is the one that opens a qualifying probe (below); if none or more
  than one does, the epoch is imported WITHOUT a text key (its messages show "Sent before this
  device joined"), the history key still continues the walk, and the disagreement is logged
  loud. (**DECISION (S4-W0)**: a history-key row with no epoch-key row means exactly this.)
- **Hard cap (fix round 2).** At most FIVE states per holder. A holder that yields a sixth
  distinct history key stops the walk there with `stopped: "conflict"` (loud, 9.2 "S4"):
  honest traffic yields one, and a crafted ciphertext opening under several parent keys must
  not multiply the work.
- **Work bound.** Each holder costs at most 5 states x 5 candidates = 25 AEAD opens and 25
  signature checks, plus at most 3 probe opens per state; the search is LINEAR in the depth of
  the walk (no backtracking over earlier levels).
  **As built (S4-W3, #320).** A step that carries more than 3 probes is refused outright
  (8.3 "S4"), so the probe work of a state is bounded by 3 probes for each text key it
  carries, plus the pruning pass above. Step 4 runs once per variant of the state (at most
  5), and a new state builds at most 25 rosters. The stored commit a bridge step supplies is
  parsed once per distinct `prev_epoch`, not once per candidate and state.

**Checks.** Every check below refuses ONE CANDIDATE for that state, never the holder (#286):
each refusal is logged loud (console error and Sentry breadcrumb, ids and the reason only).
A candidate PASSES for a state S = (holder (G', e'), k) with roster R when:

1. **AEAD and shape (fix F15).** The expected values are fixed BEFORE any wire field is read:
   G' and e' from the walk; G = G' and e = e' - 1 for e' >= 1, or, for e' = 0, G = the derived
   predecessor id (3.14.4) and e = the wire `prev_epoch` (the one value not known in advance,
   bound by the AD and by the plaintext). The wire `group_id`, `epoch` and `prev_group_id` must
   equal the expected ones (`malformed`). The AD is rebuilt from the EXPECTED values and must
   open the ciphertext under `k` (`aead`); the plaintext parses strictly and its `group_id` and
   `epoch` equal the expected G and e (`malformed`).
2. **Vouching.** `(writer_user_id, writer_device_id)` holds a leaf in R (`writer_not_member`),
   and the signature (3.14.5) verifies under that leaf's identity key (`bad_writer_sig`).
3. **Identity pins.** Every identity key in `added` and `removed` is cross-checked against this
   device's slice-5 pins: an unpinned device is pinned from the signed device listing and the
   check retried once (`IdentityPinRequired`, the W3 D5 flow); a key that differs from its pin
   is `roster_identity_mismatch`. A device missing from the directory does NOT refuse the
   candidate: its messages at (G, e) get the "Sender couldn't be verified (history)" marker,
   never green (9.3 "S4").
   **As built (S4-W3; rulings R-W3-8, R-W3-28).** A usable pin must carry the same key, else
   `roster_identity_mismatch`; a pin marked identity-changed refuses the candidate the same
   way. A REVOKED device is accepted, unverifiable. The FIRST unpinned device of a session
   fails the whole call with `IdentityPinRequired`: nothing of that call is written and the
   session is as it was, so the bridge pins from the signed listing and re-sends the SAME
   page. A device still unpinned on that retry is accepted as unverifiable, never refused and
   never green (its messages read the live pins).
4. **Exact roster derivation (S4-RR-2; fix F11, F12).** Every `added` entry is a full entry of
   R; no `removed` entry equals a full entry of R; no entry repeats; `(R - added) + removed`
   has unique `leaf_index` and unique `(user_id, device_id)`; survivors are identical FULL
   entries in both rosters (`roster_diff_mismatch`). Within commit retention, for e' >= 1 the
   bridge supplies the stored commit e' (the commit e -> e + 1): as multisets over
   `(user_id, device_id)`, `added` equals its declared `added` and `removed` its declared
   `removed` (`roster_diff_mismatch`); and the users ADDED by the commit e - 1 -> e (supplied
   too) must be seated on the list embedded in THAT commit's AD (`roster_diff_mismatch`).
   Checking `roster(e)` against the list embedded in e -> e + 1 instead would refuse every
   honest link at an unseat. The declarations are unsigned server data (residual R31).
   **As built (S4-W3).** For a disputed state, R is each of its variants in turn ("Merged
   roster"): the candidate passes when the derivation is exact from at least one. At an epoch
   this device already holds, the anchor rule ("Anchor" below) is applied to each derivation,
   and a candidate with none left is `anchor_mismatch`.

**Evidence (fix round 2, HIGH 1; LOW 6).** A state X at holder (G, e) has EVIDENCE when:

- **Probe.** A QUALIFYING probe of (G, e) AEAD-opens under X's text key. A probe is a stored
  message of group G at epoch e; it QUALIFIES only when its author user is not the writer user
  of ANY candidate carrying X's keys. The bridge supplies up to N = 3 probes of (G, e) from
  DISTINCT authors whenever its paged history holds them (3.14.8). A probe that fails to open is
  "no evidence", NEVER a refusal of anything (an honest probe can fail to open for reasons
  unrelated to the link, and a planted one must not be able to veto the truth).
  **As built (S4-W3, wave-audit m5; a W4 bridge duty).** A step's `probes` are stored messages
  of THAT step's holder (their `encrypted.group_id` and `encrypted.epoch` must name it; any
  other is no evidence) and are judged against the states staged at that holder, whose keys
  the candidates of the step ABOVE carried. More than 3 probes in one step is an argument
  error that refuses the whole call (`InvalidArgument { field: "probes" }`, 8.3 "S4"):
  refused, not truncated, so which probes count never depends on the order of a list. Within
  the 3, native skips without error a probe whose author is a writer user of a candidate
  carrying the state's keys and a second probe by an author already counted. A skipped probe
  is a lost slot, so the bridge MUST choose the probes of an epoch from DISTINCT authors, none
  of whom wrote a candidate that carried that epoch's keys (the candidates it sent in the
  step above). A probe whose envelope this build cannot read still counts as evidence when it
  opens; it only says nothing about a roster.
- **Anchor.** (G, e) is an epoch this device already holds and both carried keys equal the
  held ones; for a held provenance-only row (its history key is NULL, 3.14.2), the held text key
  equals X's and the held roster equals X's.
  **As built (S4-W3).** For an epoch held WITHOUT a text key (a keyless import), the carried
  history key equals the held one and, when the row stores a roster, the derived roster
  equals it or one of the row's stored candidate rosters.
- **Descent.** Some state at the next holder down, reached by opening (G, e)'s candidates with
  X's history key, has evidence.

The walk's clean ends (`hidden`, `genesis`) and every other stop are STOP conditions only,
NEVER evidence (fix round 2, LOW 6): a state with no probe, no anchor and no evidenced
descendant is never imported, however the walk below it ends.

**Decision per holder, top down.** At each holder the states with evidence are counted by their
history key:

- exactly one: that state is ACCEPTED (its text key as decided above), the walk continues below
  it, and its whole path from the top is committed (3.14.8 "Staged import");
- two or more with DIFFERENT history keys: no first-wins. The walk stops there with
  `stopped: "conflict"`, loud (9.2 "S4"); nothing at or below that holder is imported. Two
  stored candidates carrying different keys are a stored mismatch, which every honest member of
  that epoch contests (3.14.6), so the owner's notice follows from the contest path;
- none: the states stay STAGED and the walk keeps fetching pages below (3.14.8) until a level
  yields evidence, a stop is reached (the walk then ends with that stop, and the states above
  it that never found evidence are discarded, not imported), or the session caps are hit
  (`unanchored`).

**Hidden transition (fix F3).** When the commit e -> e + 1 OR the commit e - 1 -> e that the
bridge supplies embeds a list saying `history:hidden` (for e = 0, the group's bound list), the
walk stops there (`stopped: hidden`) and imports nothing for that holder, whatever the server
stored. It is a stop, not evidence.

**As built (S4-W3; rulings R-W3-28, R-W3-30).** The importer checks the two supplied COMMITS.
It does NOT check the bound list of a group's epoch 0 ("for e = 0, the group's bound list"
above): that list is not part of an import step. The writer's builder still needs both
records visible (3.14.3) and the server's PUT checks `history_visible_at_create` (6.1 "S4"),
so an honest writer never links a hidden epoch 0; the importer's check there was defense in
depth and is not built. A commit whose embedded list does not parse, or is a v1 list, counts
as hidden; a supplied commit that names another group or epoch than the one expected is
ignored, loud, as if it had not been supplied. At a bridge holder, a held list without a
salt (a v1 list) stops `hidden`; a holder id that does not derive from the held salt
(3.14.4) refuses every candidate of the step `malformed` and stops `invalid`; bridge
candidates that pass and name two different `prev_epoch` values stop `conflict`. Within one
step the order is: the session caps, a hidden
commit into the holder, the probes and the decision for the states at the holder, a hidden
commit into the linked epoch, `genesis`, the bridge derivation, `missing`, then the expansion,
with an anchor deciding at once.

- **`seat_list_version`.** When the bridge supplied the commit that created (G, e), native
  requires the field to equal the version of the list in that commit's AD (`malformed`);
  otherwise it is ignored. It never takes part in the contest (3.14.6).
  **As built (S4-W3; ruling R-W3-3).** The comparison is LOG-ONLY: a link whose
  `seat_list_version` differs from the commit's list is logged and still passes. The field is
  informational (#283 (f)), and a writer whose record holds no version fills it from its held
  list or with `0` (3.14.2 `list_version`), so a refusal would cut honest history.
- **`observed_at` (S4-PA-16; fix F4, #288; fix round 2, LOW 5).** Each candidate's
  `observed_at` is first CAPPED at the `created_at` of the stored commit e' (the commit
  e -> e + 1) when the bridge supplied it (an epoch cannot be first seen after it ended; the cap
  is safe because the value only ever feeds the grey check). The imported epoch-key row's
  `first_seen_at` is the MINIMUM capped `observed_at` over the accepted state's candidates. It
  feeds ONLY the informational timing check of 3.9 "S4", never a red verdict.
  **As built (S4-W3; ruling R-W3-4).** The cap applies only when the supplied commit carries
  `created_at` (6.1 "S4"; a body from an older server has none, and then the value is not
  capped); the result is never below `0`.
- **Anchor mismatch.** At an epoch this device already holds, a candidate whose carried keys
  differ from the held ones is refused (`anchor_mismatch`, loud, per candidate as every reason).
  A held row is never overwritten.
- **Stop notices.** When the walk stops on `conflict`, `unanchored`, or a holder at which every
  candidate was refused (`invalid`) or mismatched an anchor (`anchor_mismatch`), the bridge
  shows the loud notice of 9.2 "S4"; the other stops show the plain markers.

#### 3.14.8 The walk and the import (`e2ee_text_history_import`)

**Trigger (fix F6, #290; fix round 2, MEDIUM 3).** The bridge's node-testable
`protectedHistoryWalk.ts` (S4-D8) runs the walk whenever backward paging meets a message whose
key this device lacks and that is not covered by `removed_self` (3.9 "S4"): `UnknownEpoch` with
`epoch < current` (not only `epoch < oldest_held`), `MlsGroupNotFound` for a predecessor
group, and, in a closed (superseded) or `left` group, any epoch above the last epoch held there
(such a message is reached through the successor's bridge, never "ahead of us, catch up").
**Where it starts and stops:** for a missing epoch m, the walk starts from the BOTTOM of the
held run just ABOVE m (the lowest held epoch above m whose history key this device holds with a
sealed key) and goes down; it stops at the first held epoch BELOW m, which acts as the anchor
(3.14.7 "Anchor"). Example: an epoch range held as 0 to 50 and 100 upward, a message at epoch
70: the walk starts at holder 100, imports 99 down to 51, and epoch 50 anchors it. A
provenance-only row cannot be a starting point.

**Paging and probes (fix F1; fix round 2, HIGH 1).** The bridge pages links with
`GET .../history_links?before&limit` (7.2 "S4"), fetches the commits the checks need
(`GET .../commits`), and pages the channel's message history far enough to know, for every
epoch it walks, which stored messages of that group and epoch exist (`encrypted.group_id` and
`encrypted.epoch` are visible without decrypting); it passes up to 3 of them from DISTINCT
authors as that step's probes (3.14.7 "Evidence").

**Walk session (fix round 2, MEDIUM 4).** One walk is one SESSION of `_history_import` calls
(8.3 "S4"). Native keeps the session's staged states in memory and answers `need_more: true`
while no level below the last committed one has evidence and no stop was reached; the bridge
then sends the next page (at most 200 link rows per page). The session ends on evidence (the
evidenced path is committed), on a stop, or on its caps: at most 2000 holders or 64 MiB of
candidate bytes per session. A session that hits a cap without evidence ends with the loud
`stopped: "unanchored"`: its staged states are discarded and the walk is retried later (on the
next backward paging that needs it), never imported on trust. The stop values are `hidden`,
`missing` (no stored link: never written, its commit pruned before anyone wrote it, a
transition before S4, or a link over the cap), `invalid`, `anchor_mismatch`, `conflict`,
`unanchored` and `genesis` (epoch 0 of the channel's first group). After a bridge the walk
continues in G from the bridge's `prev_epoch` downward.

**As built (S4-W3, #320; rulings R-W3-11, R-W3-28).**

- A session is memory only, at most 4 at once (the oldest created is evicted), with a random
  128-bit hex id. `group_id` names the walk's STARTING group for the whole session; a bridge
  moves the holders into the predecessor, not the session. An unknown id, or one opened for
  another group, starts a fresh session, whose first step must name a held epoch with a
  sealed history key (`InvalidArgument { field: "holder_epoch" }` otherwise).
- The steps of a call are consecutive holders, highest first; a step for any other holder
  than the expected one is `InvalidArgument { field: "steps" }`. The 200-row cap counts the
  candidates of ALL steps of one call.
- A call is all or nothing: its accepted paths are written only after every step of it was
  processed, and an error (`IdentityPinRequired` included) leaves the store and the session
  as they were before the call.
- **The session continues below a commit.** Evidence commits the evidenced path, the accepted
  state becomes the session's new base, and the walk goes on from it: `need_more` is `true`
  until a stop or an anchor ends the session, not only "while no level has evidence". An
  anchored end answers `stopped: null`.

- **Staged import (fix F1; DECISION (S4-W0)).** States are STAGED in memory while the levels
  below are searched. Only a path from the top down to an evidenced state is COMMITTED, in ONE
  SQLite transaction per committed level range: for each (G, e) on it, the epoch-key row
  (`put_epoch_key` with the state's text key when it has one, its roster, and `first_seen_at` =
  the MINIMUM capped `observed_at`) and the history-key row (`source = 'history_link'`, or
  `history_link_disputed` for a merged roster; `history_visible` NULL). A group G with no
  `mls_text_groups` row (a predecessor reached by a bridge) gets one with `state = 'left'`,
  `generation = g - 1`, `superseded_by = G'` and `last_epoch` NULL, after the 3.14.4
  derivation check. An import never touches OpenMLS state.
  **As built (S4-W3, #320).** Each epoch is written by one of the two import writers of
  3.14.2, which refuse an epoch that already has either row. A disputed epoch is written
  with its CANDIDATE ROSTERS (the row's `candidates`, sealed with it; 3.14.7 "Merged
  roster"), which is what lets `_decrypt` read a sender from any of them and a later session
  start from all of them. An epoch imported without a text key gets no epoch-key row; its
  roster is stored on the history-key row instead (`roster`, R-W3-24). A predecessor id that
  is already held for another channel or generation, or a generation of the channel already
  taken by another group, is `StoreCorrupt`.
- **Floor.** `TextChannelState.history_floor` (8.3 "S4") reports the lowest epoch held for
  the channel from any source and why the walk stopped there.
- [S4b] O-17: an honest client on a NEW device of an already-seated user walks only after a
  native confirmation on one of that user's existing devices, when one exists (S4-D2b).

#### 3.14.9 What history covers (S4-D3, S4-D9)

- A change of the `history` line acts on LATER epochs only (3.14.3 "Both ends visible"):
  nothing already held or linked can be un-shared, and the epoch current at a hidden -> visible
  switch is never shared. Joiners see back to the most recent point history became visible.
- No encrypted history exists before protect (the plaintext up to B is served as plaintext,
  9.5), nothing exists below epoch 0 of the channel's first group (`genesis`), and nothing
  before the S4 rollout (3.14.1).
- Attachments (S3) ride in the message envelope, so epoch keys suffice. S3's envelope `v`
  bump lands with the S3-N0 decoder in S2 native, before S4 native decrypts history that
  contains it (S4-D9; S3 plan 2.3 and 2.8); a v2 envelope reached through history gets the
  same grey S3-N0 marker on a client without the decoder.

---

## 4. Seat list, owner pin and handover

### 4.1 Seat list body (newline-canonical)

```
sloga-seat-list-v1
v:1
channel_id:{channel_id}
version:{decimal, 1 ..= 2^53 - 1}
device_cap:{decimal u32; 0 = unlimited}
issued_at:{decimal ms, 0 ..= 2^53 - 1}
signer_user_id:{user id}
signer_device_id:{device id}
seats:{user ids, sorted ascending by byte value, unique, joined by ","}
```

- Exactly 9 lines, in this order, no trailing LF.
- **`v:1` is the only S1 body version (W2c, #172).** Both parsers accept exactly `v:1`. A
  `v:2` body (and whatever it adds) is OWNED BY S2: S1 never emits, accepts or reserves its
  contents, and S2 defines it together with its compatibility rules (0.4: a protocol
  change, never a find-and-replace).
  **S2 (S2-W0, #189):** S2 defines the v2 body in 4.1.1, with its own context line.
- **Bounds (DECISION (W0-fix3)):** `version` is `1 ..= 2^53 - 1` (9007199254740991, JSON-safe,
  like epochs, 0.2) and `issued_at` is `0 ..= 2^53 - 1`. Builders refuse to produce anything
  outside that, and the server (4.3) and native (4.4) parsers refuse it as
  `FailedValidation` / `SeatListInvalid { reason: malformed }`. The 3.12.1 worst case
  already assumes these bounds.
- `seats` is never empty: it MUST contain `signer_user_id` (the signer is always seated).
  Count `<= slot_cap` (server) and `<= 100` (both sides).
- Builders sort and de-duplicate; verifiers REJECT an unsorted or duplicated line rather than
  normalizing it (`SeatListInvalid`), so one body has exactly one valid byte string.
- The plan's field set is `{v, channel_id, version, seats, device_cap, issued_at}`.
  **DECISION (W0):** `signer_user_id` and `signer_device_id` are added inside the signed body so
  the stored signer metadata cannot be re-attributed.
- `device_cap` MUST be **at most** the effective entitlement device cap at signing time
  (**DECISION (W0-fix4)**, replacing W0's "MUST equal"; the server refuses a larger value).
  `0` (unlimited) is allowed ONLY when the effective entitlement cap is itself `0`; when the
  entitlement cap is `0`, any value is allowed. `GET .../seats` returns
  `entitlement_device_cap` so the owner always knows the ceiling (7.2). Clients enforce the
  signed value; the server enforces `min(signed, entitlement)` (2.5). Why: with "MUST
  equal", raising the entitlement cap made every PUT fail until the owner somehow learned the
  new value.

#### 4.1.1 Seat list body v2 (S2-D1, `sloga-seat-list-v2`)

**DECISION (S2-W0), #189.** The v2 body is the nine v1 lines with a new context line and
`v:2`, then five more lines:

```
sloga-seat-list-v2
v:2
channel_id:{channel_id}
version:{decimal, 1 ..= 2^53 - 1}
device_cap:{decimal u32; 0 = unlimited}
issued_at:{decimal ms, 0 ..= 2^53 - 1}
signer_user_id:{user id}
signer_device_id:{device id}
seats:{user ids, sorted ascending by byte value, unique, joined by ","}
authority:{64 lowercase hex = SHA-256 of the channel authority body (4.10), or empty}
history:{visible | hidden}
history_boundary:{message id (ULID), or empty}
pre_history:{kept | wiped}
group_salt:{64 lowercase hex = 32 random bytes}
```

- Exactly 14 lines, in this order, no trailing LF. Lines 3 to 9 keep every 4.1 rule (bounds,
  sorting, signer seated, at most 100 seats, `device_cap` at most the entitlement cap).
  `sloga-seat-list-v2` with `v:1`, or `sloga-seat-list-v1` with `v:2`, is malformed. The
  signature (4.2) covers the whole body. The largest valid body is 3161 bytes (3.12.1 "AD
  v2"); the 4096-byte body limit is unchanged.
- **`group_salt`** (S2-D1b, 3.1.1): set by genesis, never changed afterwards.
- **`authority`**: the SHA-256 (lowercase hex) of the exact authority body carried with the
  list (`SeatList.authority`, 2.4, and the AD's authority field, 3.12.1); empty when the
  list carries none. In S2a the authority takes effect only through `owner_devices` (4.10).
- **`history`, `history_boundary`, `pre_history`**: S4's lines. S2 only parses and builds
  them and enforces their anti-rollback (4.3 step 4c, 4.4.1); they have no other effect
  until S4. Genesis defaults: `history:visible`, `history_boundary:` empty,
  `pre_history:kept`. Until S4 ships a non-empty `history_boundary` is refused on every
  path, protect included, and `pre_history:wiped` is refused until S4's `history_setting`
  flag is on (a signed "wiped" with no wipe behind it would be false); `wiped` is also
  refused whenever the boundary is empty (the parser treats that body as malformed,
  `FailedValidation`).
- **Entered only while `formats_v2` is on** (7.1, #218). An S1 build parses a v2 body as
  malformed (`v:1` only, #172), which is why the flag exists. The flag governs only a NEW v2
  genesis and a v1-to-v2 upgrade: a channel already on v2 keeps v2 (every later list, its
  commits and successors) whatever the flag says. The v1 builder and parser stay for
  channels still on v1.
- **v1 to v2 (S2-D1, plan audit PA-18).** A held (server: stored) v1 list counts as the v2
  predecessor
  `{ authority: empty, history: hidden, history_boundary: empty, pre_history: kept }`, so
  the first v2 list may set any `history` (hidden to visible is growth, 4.9) and picks the
  `group_salt`, but may NOT set a boundary. **Builders emit `history:hidden` on the first v2
  list over a v1 list** (never the genesis default), so an upgrade never turns sharing on
  without the dialog. A v1 list after a v2 list is refused (4.3 step 4c, 4.4.1).
- Vector: 5.8 (`seat_list_v2_*`).

**S4 semantics of the three lines (S4-W0, S4-D3, S4-D11, S4-D20, O-2, O-3, O-9, #262).** S4
gives the lines effect. S2's rules above (parsing, the immutable boundary, one-way
`pre_history`, the v1 predecessor, `history:hidden` on the first v2 list) are unchanged; S4
only extends them:

- **`history:`** The owner's per-channel setting. `visible` lets later joiners walk links
  (3.14); `hidden` stops new links for later transitions. Genesis is `visible` (the default
  above and the product default); an S1 `v:1` list counts as `hidden` (nothing was promised and
  no links exist for those epochs), and so does the first v2 list over v1 (S2's
  `history:hidden`). hidden -> visible is growth: `_seat_list_sign` shows the native growth
  dialog (4.9, O-3); visible -> hidden needs none. A change acts on later transitions only
  (3.14.9).
- **`history_boundary:`** The id B of the newest pre-protect message (inclusive), set ONLY on
  a genesis list (version 1, protect), immutable afterwards (S2's rule), empty on a channel
  protected while empty. **No future boundary (S4-PA-1, S4-RR-3; fix F5, #289):** a genesis
  builder refuses `ulid_time(B) > local_now + 2 min`, and EVERY builder of a list on a channel
  with a boundary (the genesis and every later list) sets
  `issued_at := max(local_now, ulid_time(B), held.issued_at)` (no held list at genesis), so
  `ulid_time(B) <= issued_at` holds on every honest list, even one signed on a slow clock;
  every parser (server 4.3, native 4.4.1) refuses `ulid_time(B) > issued_at` as malformed.
  **`ulid_time` (fix F15, #299)** is the 48-bit millisecond time in the first 10 characters
  of an UPPERCASE canonical Crockford ULID whose first character is `0` to `7`; server and
  native refuse any other spelling (lowercase, `I`, `L`, `O`, `U`, a first character above
  `7`) as malformed (vector 5.9 `boundary_ulid_time`).
- **`pre_history:`** `kept` or `wiped`, the opt-in deletion of every message at or below B
  (S4-D20, O-14). `kept -> wiped` only through the wipe route (7.2 "S4") or on a genesis that
  is `wiped` from the start; `wiped` needs a boundary and never goes back (S2's rules). The wipe
  list and a wiped genesis are signed only after the native wipe dialog (4.9 "S4").
- **Flag (7.1 "S4"; rewritten by planner ruling F1, #310).** While `history_setting` is off,
  only what would INTRODUCE history is refused (S2's "until S4" rules, now keyed on that
  flag): a genesis carrying a non-empty boundary or `wiped` (protect), the wipe write
  (`SeatListWriteKind::Wipe`), `kept -> wiped`, and a boundary the stored list never had (the
  last two on a seat PUT whatever the flag, 4.3 "S4" step 4c); and the server stores no link.
  A seat PUT that carries the stored lines unchanged (the stored boundary, a stored `wiped`)
  lands, so a channel protected with a boundary while the flag was on is not wedged once it
  is turned back off (finding H1 of the W1 wave audit). The S4-W0 wording "stay refused on
  every path" is replaced. `history:` is still parsed and enforced as S2 says. **DECISION
  (S4-W0):** those refusals are `FailedValidation`, the answer #218 gives a v2 genesis while
  `formats_v2` is off. **As built (S4-W2):** the wipe ROUTE answers `FeatureDisabled {
  feature: "protected_history" }` before its write (7.2 "S4"), so the driver's
  `FailedValidation` for the wipe kind is reached only past the route.

### 4.2 Seat list signature

Ed25519 by the signer device's vodozemac identity key over the UTF-8 bytes of the body
exactly (the first line is the domain separation). Stored and transported as b64.

### 4.3 Server validation on `PUT /channels/:id/seats` (and the genesis list on protect)

The server is not the trust anchor, but it validates so garbage never reaches clients:

1. Parse the body strictly (4.1, including the W0-fix3 bounds on `version` and `issued_at`);
   `channel_id` equals the route channel.
2. `signer_user_id == caller == server.owner` (authorization), and `signer_device_id` is a
   registered E2EE device of the caller whose `last_session_id` is this session
   (`assert_bound_session`, the existing device-bound-session rule).
3. The signature verifies under that device's directory identity key (`verify_payload`).
4. `version == stored_version + 1` (genesis: `1`). **DECISION (W0):** strictly +1, so the
   server's compare-and-set is the equivocation guard; clients accept any higher version.
   **DECISION (W0-fix):** a PUT with `version == stored_version` whose body and signature are
   byte-identical to the stored row is an idempotent success with no side effects (the
   retry of 4.9 after a lost response, a transport error or any 5xx, W1.5); any other
   version is `FailedValidation`.
   **(DECISION (W0-fix8))** That byte-identical re-PUT returns the stored success
   IMMEDIATELY at this step, before steps 5 to 8, including 5b. A retry of a PUT that
   already landed must not be refused because the state moved on afterwards (for example
   the signer device lost its leaf in the meantime, or a seat claim would now exceed the
   cap). Steps 1 to 3 (parse, authorization, signature) still run first.
   For the genesis list on protect, the same idempotency applies to a byte-identical
   re-protect while the stored list is still version 1 (7.2, **DECISION (W1.5)**, N3).
   (W2, #134: both retries also run before the growth gate, so a retry still succeeds with
   the flag off.)
4b. **No silent re-seat of a removed user (W2 audit C1, DECISION (W2 fix), #179; decision
   2, the user's 2026-10-04 rule that a removed or re-invited member is not re-seated until
   the owner re-seats them).** A server-forced release (kick, ban, leaving the server,
   account deletion; 6.3) releases the seat row but never edits the signed list, so the
   owner's client keeps naming the user. Without this step, the owner's next list (adding
   someone else, say) would reactivate that seat with no growth dialog once the user
   rejoined. Rule: a submitted list is refused when it names a user, other than the signer,
   whom the STORED list also names and whose seat row is RELEASED (not active, cooling or
   expired alike). Answer: 400 `SeatListNamesRemovedUsers { users }` (7.6), the sorted ids,
   and nothing is written or claimed.
   - Why the rows and not a stored release reason (the contract proposed a
     `release_reason` field; none was added): every list write reconciles the seat rows to
     the list, so a seat the list planner releases (the owner's own unseat) is OFF the list
     that released it. A released row whose user the stored list still names was therefore
     released by the server-forced primitive after that list landed, and by nothing else.
     That also holds when the removal commits between a PUT's read and its transaction,
     where comparing a release time with the list's time would not.
   - Consequences: a VOLUNTARY leave of the server followed by a rejoin is refused the same
     way (fail closed: a leave is a server-forced release like a kick); the owner's own
     unseat followed by a later re-add is NOT refused (the stored list no longer names the
     user, so the re-add is an ordinary claim through the growth dialog). The signer is
     never reported (the signer is always seated, 4.1; refusing it would wedge every later
     list). A stored body that no longer parses fails closed.
   - Where: the driver's planner (`plan_seat_list_write`, `seat_list_removed_users`)
     decides it inside the write transaction, after step 4 (so a byte-identical re-PUT, N3,
     still answers its stored success) and before 5b, the growth flag and the claims of
     step 7. The route's validator runs the same check first, after its retry return and
     before the step 5 eligibility rules, only so a removed user who has NOT rejoined gets
     the same typed answer (step 5 would answer a bare `FailedValidation`). Protect never
     answers it: the genesis list has no stored list.
5. Every seated user is a member of the server, not a bot, not staff; the signer is seated.
   **Seating eligibility (DECISION (W2), #136).** The ROUTE checks this step; the data layer
   does not.
   - Every listed user exists, is not a bot, is not `privileged`, and is a member of the
     server. "Exists" compares the id set `fetch_users` returns with the requested set:
     both drivers skip unknown ids (Reference now matches Mongo's `$in`), so relying on a
     `NotFound` error would accept a nonexistent user.
   - ViewChannel is required ONLY for newly claimed users. An existing seat whose user lost
     access stays, shown to the owner as `seated_without_access` (6.4, 7.2).
   - Membership is also enforced at commit: the write transaction claims each newly claimed
     or reactivated user's `server_members` document, so a member removed after the route's
     check is refused with `FailedValidation` (2.5 "Race closure", #143).
5b. **Signer holds a leaf (DECISION (W0-fix7)).** When the channel has an open Text group, the
   signer device `(signer_user_id, signer_device_id)` must be in that group's `members`,
   else `FailedValidation`. Exempt: genesis (no group yet). An owner device without a leaf
   could otherwise publish a newer list whose signer-leaf check (4.4 step 5) fails on every
   member, which would poison the whole group.
6. `device_cap <= entitlement cap`, with `0` only if the entitlement cap is `0` (4.1,
   W0-fix4); else `FailedValidation`.
7. Atomically: seats newly listed are claimed (2.3), seats dropped are released (cooldown
   starts) and each dropped user that has at least one device in the open text group is added
   to `pending_removals`. Count check `active + cooling <= slot_cap` or `SeatCapReached`.
8. If a `handover` statement is supplied (**rule rewritten, DECISION (W0-fix3)**, so the 6.3
   handover flow can run), it is published by the CURRENT owner device, the `from` side:
   - its `channel_id` is this channel;
   - (W2, #136) its `from_user_id` equals the list's `signer_user_id`, and no handover is
     accepted with the genesis list (protect), which has no earlier owner device;
   - its `from_device_id` / `from_identity_key` are this PUT's signer device and that
     device's directory key;
   - its signature verifies under `from_identity_key`;
   - `to_user_id == from_user_id` (S1);
   - `to_device_id` is a registered E2EE device of that user, and `to_identity_key` is its
     directory key.

   It is appended (chain length `<= 16`, else `FailedValidation`). The successor device then
   signs the NEXT list itself. The server does NOT decide trust; clients do (4.5, 4.6).

**S2 additions (S2-W0, #189, #191, #193, #196, #197, #201, #205).** In the step order above:

- **Step 1 (format; corrected in the fix round, #218).** Over a stored v2 list only a v2
  body is accepted, whatever `formats_v2` says (removal-only and every other PUT keep
  working on a v2 channel with the flag off). Over a stored v1 list, a v2 body (the upgrade)
  needs `formats_v2` on, else `FailedValidation`. Protect accepts a v2 genesis only while
  the flag is on (every new channel is salted, 3.1.1) and a v1 genesis only while it is off.
- **Step 3b (authority; v2 bodies).** If the PUT carries an authority
  (`DataSeatList.authority`, 7.2), its body parses (4.10), its SHA-256 equals the body's
  `authority:` line, its `channel_id` is the route channel, and its `owner_user_id` is the
  list's `signer_user_id`. An authority that DIFFERS from the stored one is a change: its
  `signer_device_id` is the PUT's signer device (#215; moved into this branch in the second
  fix round, #225), its `version` is the stored authority's plus 1 (1 when none is stored),
  its `prev` is the SHA-256 of the stored authority body (empty when none), the PUT's signer
  device is listed in its `owner_devices` with that device's directory key, and its
  signature verifies under that key. A byte-identical authority is no change and is not
  re-verified: a list from another listed owner device may carry the stored authority
  unchanged, signed by its original signer (4.4.1 rule 6, 6.3; #225). A non-empty
  `authority:` line without an authority, an authority without a matching line, and an empty
  line over a stored non-empty one are `FailedValidation`. Signer ELIGIBILITY (the pin or a
  held `owner_devices` entry) is the members' decision (4.4.1), as every trust decision is
  (step 8); see #210 OPEN item (e).
- **Step 4 (byte-identical re-PUT) is unchanged and still answers first:** before the reason
  check, the AD size check and every S2 rule below, so a retry of a list that landed always
  succeeds.
- **Step 4c (immutable and one-way lines, v2).** Against the stored list (a stored v1 list
  counts as the 4.1.1 predecessor): `group_salt` equal (any salt is accepted when the stored
  list is v1, which has none, #222); `history_boundary` equal (and empty until S4);
  `pre_history` never `wiped` to `kept`, and `kept` to `wiped` refused on this route (only
  S4's wipe route and a protect genesis may set it, and not before S4's flag); the authority
  `version` never lower and never empty after non-empty; a v1 body over a stored v2 list
  refused. Each is `FailedValidation`.
- **Step 4d (removal reason, S2-D20).** A PUT whose planner releases anyone needs a
  non-empty `X-Audit-Log-Reason` header (it is not part of the signed body; a reason of
  only whitespace is empty), else `RemovalReasonRequired` (400) and nothing is written. It
  is checked against the planner's released set inside the write transaction, after step
  4, so a retry without the header of a list that already landed still succeeds.
- **Step 4b** (no silent re-seat) is unchanged. S2-D16 adds the client half: the owner's
  list builder drops users with a non-owner `release_cause` by default, and native counts
  re-seating a forced-removed user as growth (4.9).
- **Step 5 (eligibility)** reads the shared predicate `seat_holder_lacks_access` (6.4) for
  newly claimed users.
- **Step 5b exception (S2-D17d).** In the recovery flow the signer-user device first creates
  the successor generation, where it holds the only leaf (6.1 "S2 additions"), so 5b is
  evaluated against that successor and passes.
- **Step 7 additions.** When the open Text group carries `signer_lost` and the list is
  signed by ANOTHER device AND carries an authority of a higher version whose
  `owner_devices` omits the lost device, the same transaction clears `signer_lost` and, ONLY
  IF the lost device is a current member (holds a leaf) of the open group, adds it to
  `pending_device_removals` (otherwise it only clears `signer_lost`: a recovery successor
  never contains the lost device, and an entry nobody can remove would freeze every send,
  #224) ([S2b] for a user-level cause, the user to `pending_removals`, which S2-D16 then
  treats as a forced removal). While `signer_lost` is set, a list signed by ANOTHER device
  that does NOT carry such an authority is refused with
  `ProtectedChannelResecuring { reason: "owner_device_lost" }` (409) and nothing is written
  (#222): landing it would leave `signer_lost` set under a live signer, and sends would stay
  frozen. A list signed by the lost device itself is refused the same way (the revoked
  device cannot sign through the route; refusing it here fails closed if one gets through).
  Seats this list releases get `release_cause = OwnerUnseat` (or `DeviceNeverJoined`, 2.3).
- **AD size.** The planner refuses a new row whose commit AD (3.12.1) would exceed 16383
  bytes, `FailedValidation`, before any write.
- **After the claim commits (S2-D12).** The route runs `reconcile_channel` with fresh reads
  (6.3 "Reconciler"), then, if the list changed, emits
  `ProtectedChannelChanged { scope: ["seats"] }` and writes the `ProtectedSeatsUpdate` audit
  entry (7.5). Protect does the same after its transaction.

**S4 additions (S4-W0, S4-D11 to S4-D13, S4-D20; S4-PA-6, S4-PA-7, S4-PA-9; #263).** In the
step order above:

- **Step 1.** The future-boundary rule of 4.1.1 (`ulid_time(B) > issued_at`), and a boundary
  that is not an uppercase canonical ULID with a first character `0` to `7` (fix F15), are
  `FailedValidation`, like any malformed body.
- **Step 4c on the seat PUT** is unchanged: `history_boundary` equal to the stored one,
  `kept -> wiped` refused (only `SeatListWriteKind::Wipe` and a protect genesis set it),
  `wiped -> kept` refused.
- **A protect genesis with a boundary** needs `history_setting` on (else `FailedValidation`,
  4.1.1 "S4"). Inside the protect transaction (7.2 "S4"): no message row of the channel with
  `_id > B`, else `ProtectHistoryMoved` (409, nothing written); and `ulid_time(B) <= now + 2
  min` by the server's clock, else `FailedValidation` (ruled in the S4-W0 fix round, #283
  (e): the plan says "not in the future"; B is server-minted, but delta instances' clocks
  differ, so this document allows the same 2 minutes as the signer). A genesis with an EMPTY
  boundary on a channel holding any message stays `InvalidOperation` (S1), and so does a v1
  genesis on a non-empty channel (a v1 list has no boundary line).
- **Owner-only genesis (S4-D13, S4-PA-10).** **DECISION (S4-W0)**, enforced by the server: a
  genesis with a non-empty boundary seats ONLY its signer (`seats` is exactly
  `signer_user_id`), else `FailedValidation`. Members are seated by ordinary seat PUTs
  afterwards, so protect shows no growth dialog and an automatic retry has nothing to
  re-confirm (4.9 "S4").
- **A wiped genesis** is refused while a legal hold is set (S4-PA-9; `InvalidOperation`;
  `server_legal_holds`, 2.9) and sets `protected_history.wipe = Requested` inside the protect transaction,
  derived from the SIGNED `pre_history` line alone (S4-PA-7). A request whose
  `wipe_history` flag (7.2 "S4") disagrees with the signed line is `FailedValidation`.
  **As built (S4-W2):** the route reads the hold only on a first protect, after the owner
  check, the staff refusal and the growth gate (only the owner learns that a hold is set);
  an N3 retry is not refused (2.9).
- **The wipe write (S4-PA-6).** `POST /channels/:id/history_wipe` (7.2 "S4") runs as
  `SeatListWriteKind::Wipe` inside `seat_list_write_attempt` (both drivers). Every step of
  this section applies to its list (parse, owner and bound session, signature, version + 1,
  the N3 byte-identical retry first, 5b: the signer holds a leaf), with step 4c turned around:
  `pre_history` MUST go `kept -> wiped`, and every line other than `version`, `issued_at` and
  the two signer lines MUST equal the stored list's (seats, `device_cap`, `authority`,
  `history`, the boundary, the salt), else `FailedValidation`. The transaction is the seat-list write's: the same group claim, the
  update of the open group's `seat_list_ad_sha256` (without it every later commit embedding
  the new list fails 3.12.2 and the channel wedges), the clearing rule (2.5), plus
  `protected_history.wipe = Requested { at: now, by: signer_user_id }`. No growth gate, no
  seat claims, allowed in every entitlement state. After it commits: S2's
  `ProtectedChannelChanged { scope: ["seats"] }`, the `ChannelUpdate { protected_history }`
  and the audit entry (7.5 "S4").
  **As built (S4-W2).** Not every step applies:
  - The route runs steps 1 to 3 (strict parse, the route channel and the declared signer
    device; the signer is the caller from a registered device this session is bound to;
    the signature under its directory key). It also refuses, `FailedValidation`, two things
    only it can judge: a `handover` (step 8; the wipe moves nothing but `pre_history`) and a
    CHANGED authority (step 3b; the stored one is carried unverified, 4.4.1 rule 6).
  - The driver runs the rest inside its transaction: the version rule with the N3 retry
    first, step 4c turned around (`check_seat_list_wipe_lines`), the removed-users refusal of
    4b, 5b, and the channel's stored boundary equal to the list's. No seat is claimed or
    released.
  - Steps 5 and 6 do not run: the list names exactly the stored list's seats and
    `device_cap`, which passed them when that list landed.
  - **DECISION (planner, S4-W2 fix round (a)):** `history_wipe.rs` keeps its OWN copy of the
    route checks above instead of calling the seat validator
    (`protected_seat_validation::validate()`): that validator's steps 5, 6 and 8 and its C1
    (4b) pre-read are wrong or pointless for a wipe. A `SeatListWriteKind::Wipe` arm in
    `validate()` that skips them is a follow-up.
  - After the commit: the seat event and the `ChannelHistoryWipe` entry only when the list
    landed, never on the N3 retry; `ChannelUpdate { protected_history }` on every success,
    the retry included (as protect, #134). No `X-Audit-Log-Reason` is read (a wipe releases
    nobody, step 4d), no `reconcile_channel` runs, and no `ProtectedSeatsUpdate` entry is
    written.
  - The route's gates (owner, staff, the available gate and `history_setting`, the boundary,
    the hold) run BEFORE the driver's N3 check, so a byte-identical re-POST is refused once
    the flag is off or a hold is set; the privileged refusal applies to a retry too.
- **Reads racing the request (N2 of the W1 wave audit).** History, search and the single
  fetch read the channel's `protected_history` BEFORE they fetch rows (the #155
  read-then-fetch order of R15), so a read in flight when `Requested` lands can serve
  pre-boundary plaintext once. Accepted, as R15's window is: the `ChannelUpdate {
  protected_history }` that follows makes stoat.js purge every cached plaintext row at or
  below B (7.5 "S4"), which covers the client.

### 4.4 Client verification and anti-rollback (`e2ee_text_seat_list_verify`)

**Order rewritten in W0-fix3** (anti-rollback FIRST, signer acceptance and the signer-leaf
check only for a NEWER list):

0. **Catch up first (DECISION (W0-fix3), aligned with the 7.2 snapshot in W0-fix5).**
   `GET .../seats` returns the list together with `as_of_epoch` and `as_of_group_id`. All
   three are read in ONE snapshot transaction (7.2), so they describe the same instant; there
   is no "list first, then epoch" ordering. A device that holds group state processes every
   commit in `as_of_group_id` up to `as_of_epoch` (gap refetch) BEFORE it verifies and adopts
   the `GET` list. If `as_of_group_id` is not its group, it takes the join path instead. Combined with the in-transaction AD
   check (3.12.2), this means every commit
   it processes afterwards embeds this list or a newer one, so a later-unseated user's
   earlier Add is processed while the older list is still held and never fails the 3.12.3
   step 6 check. If catch-up fails (commits pruned past retention, R9), the device is
   desynced and rejoins. A device without group state (a joiner) adopts directly.
1. Parse strictly (4.1, including the bounds); `channel_id` matches; 9 lines; sorted,
   unique, signer seated, at most 100.
2. **Anti-rollback FIRST.** Native stores the highest accepted `(version, sha256(body))` per
   channel in `mls_text_seat_lists`.
   - `version < stored`: `SeatListRollback`, stop.
   - `version == stored`: byte-identical body and signature give `unchanged`, stop; anything
     else is `SeatListEquivocation`, stop.

   A list at or below the held version therefore NEVER reaches signer acceptance and NEVER
   raises `OwnerChanged`. A hostile server replaying an older list signed by a previous owner
   key `K0` cannot get the pin moved back to `K0`.
3. **Signature (newer lists only, W0-fix).** Resolve the signer's identity key from this
   device's EXISTING slice-5 pin for `(signer_user_id, signer_device_id)` (no pin: the normal
   TOFU pin flow for that device; a pin in identity-changed state: `BadSig`, nothing
   persisted). The signature MUST verify under that key, else `BadSig`. `OwnerChanged` is
   never raised for a list that does not verify, so a forged list can never reach the owner
   confirmation dialog.
4. **Signer acceptance** (4.5; newer lists only). With no owner pin yet, the first-sight rule
   of 4.5 applies. Otherwise the verified signer key must be the pinned owner key, or reached
   FORWARD from it along the stored handover chain (4.6), or (same user only) the key the
   user confirmed natively for THIS newer list (4.7). Otherwise `OwnerChanged`: native records
   the pending signer as `(user_id, device_id, identity_key, same_user = (user_id == pinned
   owner_user_id), verified = slice-5 safety-number state of that device)` and persists
   nothing else. **The pin only ever moves forward:** along the chain, or by a same-user
   confirmation on a list newer than the held one.
5. **Signer-leaf check (newer lists only, DECISION (W0-fix3)).** If this device holds group
   state, the signer `(user, device)` holds a verified leaf whose credential identity key
   equals the signing key. It is NEVER run for an equal or older list. Otherwise removing
   the owner's device would invalidate the list every later commit must embed (the round-3
   BLOCKER). Exception (genesis): a version-1 list signed before the group exists (4.9); for a
   joiner the check runs at Welcome time. A Welcome whose roster lacks the newest list's
   signer is refused with **`SignerLeafMissing { channel_id }`** (**DECISION (W0-fix4)**: a
   distinct, non-owner-change error, mapped to `resecuring` in 9.2; it never opens the
   owner-change dialog). The usual cause is benign: the owner's signing device is mid-rejoin
   (its stale leaf was removed by the rejoin case and it has not been re-added). The joiner
   discards the Welcome and retries its join intent on the normal join-retry schedule.
6. Accept: store the list (with its chain), advance the version (and the pin, if the chain
   moved it), and mark every leaf whose user is not on the new list as off-list; `_encrypt`
   refuses until a Remove lands (3.8 step 3).

The same rules apply to a list that arrives embedded in a commit's `authenticated_data`
(3.12.3 step 3), with the embedded handovers as the chain, with two differences. Step 0 does
not apply, because the commit itself is the catch-up. And an embedded OLDER list is not an
error: it is simply not adopted (3.12.3 step 3). That check runs BEFORE the commit is
decrypted, and a failure there is a poisoned epoch instead of a refused fetch. A list is
stored together with the handover chain it arrived with (from `GET` or from the AD), because
the device's own commits must embed exactly that chain (3.12.1).

**Step 0 as built (S2-W3, #237; S2-D33).** With an active group, `as_of_epoch` and
`as_of_group_id` are required. The held group itself: a stated `as_of_generation` that
differs is `ChannelMismatch`, and a held epoch below `as_of_epoch` is `MlsEpochGap` (catch up
first). Another group: its id is RECOMPUTED for exactly `as_of_generation` with the held
list's salt; no `as_of_generation`, one above 65535 (no id derives from it: the server's
snapshot is wrong, W3 audit finding 4) or an id that is not that derivation is
`ChannelMismatch`; then a NEWER generation is `MlsGroupNotFound` (take the join path), an
OLDER one `SeatListBehind { have, need }` and the same one `ChannelMismatch`. The single
exception is the #223 upgrade over `GET` (3.1.1 "As built" (c)). Without an active group the
list is adopted directly, as a joiner's.
**Member recovery order (S2-D22).** A recovery successor's snapshot names a newer
generation, so a member whose old group is still active gets `MlsGroupNotFound` from
`_seat_list_verify` until it starts the join: `_join` of the successor writes a `joining`
row, which makes the successor the channel's current group, so the next verify adopts
directly. The order is therefore: join the successor; verify the recovery list (signed by
a device that is neither the pin nor in the held authority: `OwnerChanged { same_user:
true }`, step 4, or 4.4.1 rule 5 for the new authority on a v2 channel); confirm
(4.7, the pin moves, source `confirmed`); verify again (adopted); then process the
Welcome, whose signer-leaf check (step 5) now names the recovery device. A Welcome
processed before the confirmation is `SignerLeafMissing` and is retried.

#### 4.4.1 S2 rules for v2 lists and authorities (S2-D1, S2-D2, S2-D22)

**DECISION (S2-W0), #189, #191, #198.** Within step 2 (anti-rollback, which still runs
FIRST) and steps 3 to 6:

1. **Format.** A v1 list newer than a held v2 list is `SeatListRollback` (on the AD path
   too, poisoned). A v2 list over a held v1 list compares against the 4.1.1 predecessor.
2. **Immutable lines** (newer lists): `group_salt` and `history_boundary` equal the held
   ones (for a first v2 list over v1, any salt is accepted and the boundary is empty, #222),
   else `SeatListInvalid { reason: immutable_changed }`.
3. **One-way lines** (newer lists): `pre_history` from `wiped` to `kept` is
   `SeatListRollback`; `wiped` with an empty boundary is
   `SeatListInvalid { reason: malformed }`; `kept` to `wiped` has no native effect in S2
   (S4). `history` may change either way: hidden to visible is growth for the SIGNER (4.9),
   not a member check.
4. **Authority, structure** (a newer list that carries one): the body parses (4.10), its
   SHA-256 is the list's `authority:` line, `channel_id` matches, `owner_user_id` is the
   list's `signer_user_id`, its `signer_device_id` names one of its own `owner_devices`
   entries, and the signature verifies under THAT entry's key (no other entry's key is
   tried, #215); else `SeatListInvalid { reason: authority_invalid }`. An empty `authority:`
   line after a held non-empty one, or a lower authority `version`, is `SeatListRollback`;
   the same authority version with a different body is `SeatListEquivocation`.
5. **Authority, acceptance (S2a, RR#S2-2b).** A NEW authority (a higher version than held,
   or the first) is accepted only if its named signer entry (`signer_device_id` with that
   entry's key) is the pinned owner device with the pinned key, an entry (device and key) of
   the newest HELD authority's `owner_devices`, or the same-user signer the user confirmed
   for this list (4.7). `prev` must equal the SHA-256 of the held authority body when the
   version is exactly held + 1; a member that skipped versions cannot check it and does not
   (no history is fetched). Otherwise the list raises `OwnerChanged { same_user }` as an
   unaccepted signer does (step 4), nothing is persisted, and the S1 dialog rules apply.
   Eligibility is judged on the named signer entry ONLY (#215): listing the pinned device
   elsewhere in the authority grants nothing, so an authority listing {pinned D1, X} but
   signed by X is refused (`OwnerChanged` for X), never a silent re-pin. So a member that
   missed an authority which added a device sees the confirmable same-user dialog when that
   device signs, never a silent acceptance.
6. **Signer acceptance gains a case (step 4, S2-D22).** The list signer is also accepted
   when `(signer_device_id, key)` is an `owner_devices` entry of the authority accepted for
   THIS list (or of the held authority, when the list carries it unchanged), `key` being the
   key its signature verified under. There is no dialog. **Adopting such a list MOVES the
   pin to the signer device** (`source = owner_device`, 4.5); from then on rule g (3.12.3
   step 6) protects that device. The signing key is still resolved through the device's
   slice-5 pin (step 3): an entry whose key differs from it is not eligible.
7. **`delegates`, `delegate_scope`, `delegate_max_device_cap` and `successors`** are parsed
   and validated (4.10) and carried, with NO effect in S2a: a list signed by a delegate
   device is an unaccepted signer (`OwnerChanged`), exactly as in S1. S2b gives them effect
   behind their own flags.
8. **First sight** is unchanged in S2a: the first verified list's signer is pinned and must
   be the server-reported owner; an authority it carries must name the same owner user.
9. **Owner-device alerts (S2a detection for R27; fix round, #216).** On a device of
   `owner_user_id`, adopting a newer authority raises a loud native alert when it drops THIS
   device from `owner_devices`, and a notice when it was signed by ANOTHER device of the
   owner ("Your signing devices were changed from {device}", 9.2). **Extended in the second
   fix round (#227):** adopting ANY list signed by ANOTHER owner device raises a notice on
   the owner's devices, at the least whenever the seat set grows ("Your other device
   {device} seated {names}"). Members see nothing new.

Native stores the newest accepted authority per channel (`mls_text_authorities`, 8.2) with
the list.

**As built (S2-W3, #236; W3 audit finding 1, W3 re-review items 1 and 3).** The rules run in
one function on BOTH paths (`GET` and AD), in this order: anti-rollback, rules 1 to 3, the
chain bodies, rule 4, (AD only) the signer's leaf present, the list signature, rule 5,
signer acceptance with rule 6, the signer-leaf check, adoption, rule 9. Native details the
rules above leave open:

- **Rule 4, the native mirror of #225.** A NEW authority (not byte-identical to the held
  one) must also name the list's signer device as its `signer_device_id`, but ONLY when the
  list is exactly the held version + 1 (the server compared it with the authority it
  stored, 4.3 step 3b, which a member holding the previous version also holds). A member
  that skipped versions, or sees its first list, may get an authority an earlier list
  introduced, carried unchanged by another owner device, and cannot tell the two apart;
  checking it there would poison a skipper and make the channel unjoinable at first sight.
  For those, signer acceptance (below) holds the signer to the carried authority instead.
  A failure is `SeatListInvalid { reason: authority_invalid }`. The rule 4 owner-user check
  also applies to a NEW authority only: a list by anyone else that carries the held
  authority unchanged reaches signer acceptance and is `OwnerChanged` (rule 7).
- **Rule 5, `prev`.** At exactly the held authority version + 1, a `prev` that is not the
  held body's SHA-256 is `authority_invalid`, not `OwnerChanged`: no confirmation could make
  that authority acceptable.
- **Rule 6, signer acceptance under a carried authority.** When the list carries an
  authority (new or held), the handover-chain walk from the pin may keep or hand over the
  pin only to a signer that is an `owner_devices` entry (device and key) of THAT authority.
  Otherwise the rule-6 case decides, and failing it the list is `OwnerChanged`. So a pinned
  device that an authority dropped is answered with `OwnerChanged` by a member that skipped
  the dropping list, exactly as by members that adopted it.
- **Rule 9, one notice, the loudest.** Only on a device of the list's signer user, and never
  at first sight (no held list): (1) `dropped_this_device` for a NEW authority signed by
  another device that no longer lists this device (device and key) while this device was
  signing (the pinned owner device, or listed in the held authority); (2) else
  `changed_by_other` for a NEW authority signed by another device; (3) else
  `seated_by_other`, naming the users, for a list signed by another device that seats users
  the held list does not. It is returned as `owner_notice` (8.3). The `dropped_this_device`
  case is ALSO stored in `mls_text_owner_alerts` in the adoption's transaction (on the AD
  path, before decryption, so a refused decryption cannot lose it) and read back as
  `TextChannelState.owner_alert`; an adoption that leaves this device the pinned owner
  device, or an entry of the authority now held, clears it.

**S4 additions (S4-W0, S4-D11, S4-D16, S4-PA-1, #264).** Within steps 1 to 6:

1. **Future boundary.** A list whose non-empty `history_boundary` has a `ulid_time` later than
   the list's own `issued_at` is `SeatListInvalid { reason: malformed }`, on the GET path and
   on the AD path alike (poisoned on the AD path).
2. **`kept -> wiped` now has effect** (S2's rule 3): adopting it moves the channel's local
   `pre_history` to `wiped`, one-way; the row policy reads it (9.5).
3. **Earliest `issued_at`.** Native records per channel the `issued_at` of the EARLIEST list it
   ever verified for that channel (never raised; kept on wipe-and-rejoin;
   `mls_text_history_state`, 8.2 "S4") and reports it as `TextChannelState.history_time_limit`
   (8.3 "S4"): a plaintext row timed after it is red whatever B says (9.5). For the owner's
   device and every member that saw the genesis it is the genesis `issued_at`; a later member's
   first list is later and still at or after `ulid_time(B)`, so no legitimate pre-boundary row
   turns red. (The server keeps the newest list only, 2.4, so a late joiner never sees the
   genesis; this is the plan's "or the earliest held list's".)
4. **hidden -> visible** stays a SIGNER check (the growth dialog, 4.9); members adopt either
   direction without a dialog, and the change acts through the per-epoch record (3.14.3).

**As built (S4-W3, #322).** Rule 3 is written in the adoption's own transaction, on the GET
path and on the AD path, and only ever lowers the stored value. Nothing backfills it for a
list adopted before S4: the first adoption under an S4 build sets it. The signer-side rule
that a `kept -> wiped` list changes nothing else (4.9 "S4") is NOT a member check: a member
adopts such a list under rule 2 and S2's rules, and the wipe write's own comparison is the
server's (4.3 "S4").

### 4.5 Owner pinning

Native stores per channel `mls_text_owner_pins (channel_id, owner_user_id, owner_device_id,
owner_identity_key, source, pinned_at, pending_signer)`, where `pending_signer` holds the
pending signer's `user_id`, `device_id` and **identity key** (not just user/device;
**DECISION (W0-fix)**), plus `same_user` and `verified` (4.4 step 4). The key never crosses IPC.

- **At protect (genesis):** the owner's own device signs the genesis list (`_seat_list_sign`,
  version 1). **DECISION (W0-fix):** genesis is allowed only when **the server holds no seat
  list for this channel** (the bridge passes the `GET .../seats` result, whose `list` is
  `null`; the server independently refuses version 1 when it holds a list and refuses protect
  on a protected channel, except a byte-identical re-protect, 7.2). The absence of a local pin is NOT the criterion: a member device or
  an owner's replacement device also has no pin. The owner device pins itself
  (`source = protect`) only when it verifies the genesis list it reads back (4.9).
- **At first sight:** a member's device that has no pin for the channel pins the signer of the
  first list it verifies (`source = first_sight`), provided the signer's identity is the
  slice-5 pinned identity for `(signer_user_id, signer_device_id)` (TOFU through the existing
  pin flow; a pin in identity-changed state refuses). **DECISION (W0):** at first sight only,
  `signer_user_id` MUST also equal the server-reported owner; otherwise the list is refused
  with `OwnerChanged { same_user: false }`, and in S1 no confirmation is offered (4.7,
  **DECISION (W0-fix2)**). This is a consistency
  check only: the pin is never derived from `server.owner`, and after first sight
  `server.owner` is ignored.
- **The owner is never taken from `server.owner`.**
- The pin's trust level is the slice-5 verification state of that device; an unverified
  (TOFU) owner pin still allows the green shield (**DECISION (W0)**, consistent with DMs and
  calls; the roster panel shows per-member verification).
- **S2 (S2-W0, #198; S2-D22, S2-D27).** The pin also moves when a list signed by an
  `owner_devices` member is adopted (4.4.1 rule 6), with `source = owner_device`. The native
  `source` CHECK therefore gains `owner_device` (S2a) and [S2b] `transfer`, `succession` and
  `confirmed_other` (8.2). The pin still never moves backward and is never taken from
  `server.owner`.

### 4.6 Handover statement

```
sloga-owner-handover-v1
v:1
channel_id:{channel_id}
from_user_id:{user id}
from_device_id:{device id}
from_identity_key:{b64 Ed25519 public key}
to_user_id:{user id}
to_device_id:{device id}
to_identity_key:{b64 Ed25519 public key}
issued_at:{decimal ms, 0 ..= 2^53 - 1}
```

Exactly 10 lines, no trailing LF, signed by the `from` device's identity key (b64 signature).
`issued_at` is bounded to `2^53 - 1` like the seat list's (**DECISION (W0-fix4)**); builders
refuse to produce anything larger, and the server and native parsers refuse it. The 3.12.1
worst case already assumes this bound.
S1 uses it for the owner moving to a new device (`to_user_id == from_user_id`). A different
`to_user_id` is format-valid, but **in S1 such a link is refused** (the chain walk stops
there, and `_owner_handover_sign` refuses to create one). Server ownership transfer is
refused in S1 (7.4), and cross-user succession is S2 (**DECISION (W0-fix2)**).
**S2 (S2-W0):** unchanged in S2a (S2-D4: S2a only parses a cross-user link; S2b accepts it
behind a native dialog).

Chain walk (client): starting from the pinned key `K`, repeatedly find a stored statement
with `from_identity_key == K` whose signature verifies under `K` and whose `channel_id`
matches; set `K = to_identity_key` (and the pinned user/device to `to_*`). Stop when `K`
equals the list signer's key (accept, `source = handover`, persist the new pin) or when no
statement matches (`OwnerChanged`). Cycles are impossible to exploit (each step is signed) but
the walk is bounded by the chain length (16). The walk only moves FORWARD from the current
pin; it never re-pins a key earlier in the chain (W0-fix3).

**Self-qualification of the successor device (DECISION (W0-fix3)).** A device `K1` of the
owner user, whose own key is reached from its pinned owner key `K0` by this walk over the
chain it holds, qualifies as the owner device for signing. `_seat_list_sign` accepts "this
device is the pinned key OR a chain-verified successor of it" (8.3). The flow is in 6.3.

### 4.7 Blocking owner-change confirmation

When `OwnerChanged` is raised, the bridge calls `e2ee_text_owner_confirm_change`, which shows
a **native** blocking dialog (like `e2ee_call_confirm_downgrade`, so a compromised webview
cannot accept on the user's behalf) naming the channel and the new signer.
**DECISION (W0-fix):** the dialog states which case it is, from the stored pending signer.

- **Same user, new device** (confirmable): "The owner of #channel is now signing from a
  different device". It shows the verification state of the new signer's device ("You
  verified this device" / "This device is not verified; compare safety numbers first").
  Confirm re-pins to exactly the stored pending key (`source = confirmed`); a different key
  arriving later raises a fresh `OwnerChanged`. Cancel (`Declined`, the existing variant)
  leaves the channel in the `unverified` shield state with the composer disabled.
- **Different user** (**DECISION (W0-fix2)**: refused outright in S1, with NO confirm button):
  server ownership transfer is refused server-side in S1 (7.4), so a seat list signed by a
  different person can only come from a hostile or broken server. The native dialog is
  informational only ("#channel's member list is now signed by a different person: {name}.
  This is not allowed and the channel has been locked."). `e2ee_text_owner_confirm_change`
  returns `OwnerChanged { same_user: false }` without changing anything. The channel stays
  `unverified` with no composer until S2 succession exists.

No other path changes the pin.

**S2 (S2-W0, #198).** Two more paths move the pin: adopting a list signed by an
`owner_devices` member (4.4.1 rule 6, no dialog), and the recovery list (S2-D22), which
members confirm with the same-user dialog above (the new device is in no held authority).
The different-user case stays refused in S2a; [S2b] makes it confirmable for succession and
transfer only (S2-D23, S2-D25, S2-D41).

### 4.8 Signer rules (summary)

A seat list is ADOPTED only if all hold, checked in this order (W0-fix3):

1. the version is newer than the held one (anti-rollback first; an equal byte-identical list
   is a no-op, an older or equivocating one never reaches the later checks);
2. the signature verifies under the signer device's slice-5 pin;
3. the signer key is the pin, chain-reached forward from it, or same-user-confirmed for this
   newer list;
4. the signer is on its own list;
5. the signer holds a verified leaf (newer lists only; genesis exception, 4.4 step 5).

**S2 (S2-W0):** step 3 also accepts an `owner_devices` member of the authority accepted for
the list (4.4.1 rules 5 and 6), and the 4.4.1 format, immutable-line and authority rules run
with step 1.

### 4.9 Signing and publishing a seat list (no wedge, no equivocation)

**DECISION (W0-fix).**

- `e2ee_text_seat_list_sign` **persists nothing**: no stored version, no pin, no list. It
  returns signed bytes only.
- **Native confirmation on growth.** When the new list ADDS users relative to the base list
  (the device's stored verified list; at genesis, every seat other than the signer), `_sign`
  shows a native blocking dialog listing every added user (display name and user id) and the
  channel; cancel is `Declined` and nothing is signed. **Any INCREASE of `device_cap` is also
  growth** and gets the same dialog, stating the old and new cap (**DECISION (W0-fix2)**).
  Changing it to `0` (unlimited) from any non-zero value counts as an increase. Only a list
  that removes seats and/or lowers `device_cap` (a non-zero value below the old one, or any
  non-zero value when the old one was `0`) needs no dialog. `e2ee_text_owner_handover_sign`
  ALWAYS shows a native dialog naming the target device; in S1 it refuses a target of a
  different user (4.6).
- The bridge keeps the returned signed bytes until the publish resolves, and PUTs them. On a
  lost response, a transport error, or ANY 5xx (including `DatabaseError` from exhausted
  transaction retries, which may follow a commit that landed) it **re-PUTs the SAME bytes**
  (**DECISION (W1.5)**, extending W0-fix). Only a 2xx or a 4xx other than 429 resolves the
  publish; the bridge never signs a new version while a publish is unresolved. **A 429 is
  retryable, not a resolving 4xx (DECISION (W1.5)):** the bridge re-sends the SAME bytes
  after the server's stated delay, else backs off. Delta sends no standard `Retry-After`
  header. The bridge prefers the `X-RateLimit-Reset-After` header, in MILLISECONDS (the
  limiter's `left_until_reset`, `ratelimiter.rs`). Otherwise it uses the body's
  `retry_after` in the unit of that error type: the rate limiter's own 429 body is in
  MILLISECONDS (`ratelimits/src/rocket.rs`, the same `left_until_reset` value); route-level
  errors such as `InSlowmode` are in SECONDS. The server treats a PUT
  whose `version` equals the stored version and whose body and signature are byte-identical
  to the stored row as an idempotent success (no seat changes, no new pending removals).
- **Protect uses the same rule (DECISION (W1.5), N3).** The genesis list's publish is
  `PUT /channels/:id/protect`. The bridge keeps the signed genesis bytes and re-sends the
  SAME protect request on a lost response, a transport error, any 5xx or a 429. A
  byte-identical re-protect returns success while the stored list is still version 1 (7.2).
  ANY non-429 4xx on a protect whose earlier attempt is unresolved (`InvalidOperation`, or
  e.g. `NotAuthenticated` after a re-login) is NOT taken at face value: the bridge resolves
  it by read-back, the same rule as the crash case below. It reads
  `GET /channels/:id` and `GET .../seats`. If the channel is `protected: true` and the
  server's list is version 1 and byte-identical to its genesis bytes, the protect landed: it
  runs `_seat_list_verify` on that list, which is the only path to the genesis self-pin (4.5).
  Any other read-back (not protected, no list, a different version-1 list, or a list past
  version 1) resolves the protect as REFUSED: the device does not self-pin, does not sign
  another genesis (the server holds a list, 4.5), and shows the owner the failure. A list
  past version 1 is unreachable with an honest server, because only this device can sign
  version 2 and it signs nothing before verifying version 1; refusing is the fail-safe
  reading.
- The owner device's stored version (and, at genesis, its self-pin) advance only when it
  reads the list back with `GET .../seats` and `_seat_list_verify` accepts it. The owner's
  following Remove commits embed that read-back list (3.12).
- If the signed bytes are lost (crash) before a confirmed publish, the bridge first GETs: a
  list it signed at the new version means the earlier PUT landed (verify it); otherwise it
  signs again from the server's current list as the base. A second, different body at an
  already-stored version is refused by the server (`FailedValidation`, version not
  stored + 1 and not byte-identical), so the owner can never equivocate by retrying.
- `_sign` refuses (`SeatListBehind`) when the server's current list, as passed by the
  bridge, is not byte-identical to the device's stored verified list. The owner must verify
  the newest list first (`_seat_list_verify`), so it never signs a successor to a list it
  has not verified. This is the only remaining use of `SeatListBehind` by `_sign` (3.12 no
  longer uses it). **(W4 plan D24, #185)** `_seat_list_verify` also answers `SeatListBehind`
  when the list it is given is of an older group generation than the state this device
  holds; the bridge keeps its held state and shows `resecuring` (9.1, 9.2). Recorded from
  the W4 plan; the native side is W3's and is not in this tree.
- **`SeatListNamesRemovedUsers { users }` on a seat PUT (W2 audit C1, #179; W3
  `_seat_list_sign` and W4 MUST handle it).** It is a non-429 4xx, so it RESOLVES the
  publish: the bridge never re-sends those bytes (they can never land). The owner's client
  signs the SAME next version (the refused list never landed, so `stored + 1` is still
  free) from the same base, WITHOUT the named users, and publishes that (removal only: no
  growth dialog, unless the same change also adds someone). The owner acknowledges the
  removal (the audit's decided fix): the UI says the server removed those users, rather
  than dropping them unannounced. Adding one of them back is a later, separate list, an
  ordinary growth add with the native dialog of this section. The frontend needs the usual
  `ErrorType` cast for the new variant (7.6).
- **S2 additions (S2-W0, #189, #198, #205).**
  - Growth (the dialog above) also covers `history` hidden to visible, and re-seating a user
    who is in forced-removal memory for the channel since the held version (S2-D16; "added"
    no longer means only "absent from the previous list").
  - `_seat_list_sign` builds v2 whenever the held list is v2, and for a genesis or a
    v1-to-v2 upgrade only while `formats_v2` is on (the bridge passes the format from the
    root advert, 7.2; #218): a genesis draws the `group_salt` and uses the defaults (4.1.1);
    a first v2 list over v1 emits `history:hidden` and draws a salt; later lists copy the
    held salt and boundary. It embeds the held authority unchanged unless the bridge passes
    a new one signed by `e2ee_text_authority_sign` (8.3).
  - **Recovery (S2-D22; reordered in the fix round, #213).**
    `_seat_list_sign(recovery: true)` from a NEW device of the owner user signs a list
    carrying a new authority (`owner_devices` and `signer_device_id` = this device, version
    held + 1, `prev` = the held authority's hash). Its native dialog "Take over signing
    #channel on this device" runs FIRST, before anything is created or sent: the bridge
    calls it BEFORE the recovery successor create (6.3). It is therefore exempt from the
    `SignerLeafMissing` refusal, like genesis (the server's 4.3 step 5b checks the leaf
    against the successor). It persists nothing: if the device dies between the successor
    create and the PUT, the signed bytes are lost and recovery starts again from this or
    another owner-user device (6.3). Members confirm the list with the same-user dialog
    (4.7).
  - `_seat_list_sign` refuses `format: 1` while this device holds a v2 list for the channel
    (`SeatListRollback`; #222).
  - **Signer qualification as built (S2-W3, #236; W3 re-review item 1).** The sign side
    refuses what members would answer with `OwnerChanged` (4.4.1 "As built"). Under a held
    authority, `_seat_list_sign` needs the pinned owner user and this device to be an
    `owner_devices` entry (device and key) of the held authority, or the pinned owner device
    (device and key) passing a NEW authority that names it; the held handover chain
    qualifies no one there, so an unlisted handover target is `NotOwner`, a stricter rule
    than 8.3's "pinned owner key OR a chain-verified successor", which still holds with no
    held authority. `_authority_sign` needs the pinned owner user and this device to be the
    pinned owner device or an entry of the held authority. A recovery list is exempt from
    both (#232; its own dialog, members confirm it in 4.7). Accepted consequence: a
    same-user device that the carried authority does not list gets a 4.7 confirmation that
    can never settle, so W4 words that dialog accordingly.
  - **A recovery list keeps the held list's format (second fix round, #232).** On a v1
    channel it is a v1 list and the recovery successor gets a v1 id; the upgrade to v2 is a
    later ordinary list (the #223 supersession then applies). Chosen over "a v2-id recovery
    successor" because the server verifies a create's id against the STORED list, which on a
    v1 channel has no salt, and over "g + 1 then g + 2" because one successor suffices.
  - **`RemovalReasonRequired`** is a 4xx that does NOT use up the bytes: the reason is a
    header, not part of the signed body, so the bridge asks the owner for a reason and
    re-sends the SAME bytes with it.

**S4 additions (S4-W0, S4-D11, S4-D13, S4-D20; S4-PA-10, S4-PA-18, S4-RR-3 to S4-RR-5;
#265).**

- **Genesis with a boundary.** `_seat_list_sign` gains `history_boundary: Option<String>` and
  `pre_history: Option<"kept" | "wiped">`, accepted for a genesis only (refused on a later
  list, which copies both from the held list). It refuses `ulid_time(B) > local_now + 2 min`
  (`SeatListInvalid { reason: future_boundary }`, fix F15, 8.4 "S4") and sets
  `issued_at := max(local_now, ulid_time(B))`; every later list on such a channel sets
  `issued_at := max(local_now, ulid_time(B), held.issued_at)` (fix F5, 4.1.1 "S4"). With a
  boundary the
  genesis seats ONLY the signer (4.3 "S4"), so it has no growth dialog.
  **As built (S4-W3, #322; rulings R-W3-1, R-W3-2, R-W3-13).** "Accepted for a genesis only"
  was a doc bug for `pre_history`, and a third input exists:
  - `history: Option<"visible" | "hidden">` sets the `history:` line of any v2 list (a
    genesis, the first v2 list over v1, a later list); absent, the S2 defaults above apply (a
    later list copies the held line). On a list that is not v2, or with `recovery`, it is
    `InvalidArgument { field: "history" }`. hidden -> visible is growth.
  - `history_boundary` is accepted for a v2 GENESIS only, as an id that passes `ulid_time`
    (4.1.1 "S4"); anything else is `InvalidArgument { field: "history_boundary" }`. A genesis
    with a boundary that seats anyone but the signer is refused by native too
    (`InvalidArgument { field: "seats" }`), not only by the server.
  - `pre_history` is NOT genesis-only. It is accepted on any v2 list (else `InvalidArgument {
    field: "pre_history" }`). `kept` over a held `wiped` is `SeatListRollback`. `wiped` needs
    a boundary: the genesis's own, or the held one on a later list (else the same error). A
    LATER list that moves `kept -> wiped` is the wipe list: it must equal the held list in
    everything but `version`, `issued_at`, the two signer lines and `pre_history` (the seats,
    `device_cap`, `history`, the boundary, the salt AND the `authority` line: no new authority
    rides a wipe), and it is never a recovery list; else `InvalidArgument { field:
    "pre_history" }`. This is the server's wipe-write rule (4.3 "S4"), enforced before
    anything is signed.
  - **`issued_at`.** With a boundary input: `max(local_now, ulid_time(B))`. On a later list
    under a HELD boundary: `max(local_now, ulid_time(B), held.issued_at)`. On every other
    list: `local_now`, as before S4. The rule is idempotent, so the commit half reproduces
    the previewed value.
  - **Order.** These argument checks run right after the `SeatListBehind`, version and
    format checks and BEFORE the signer rules, so a caller that would be `NotOwner` or
    `SignerLeafMissing` gets the `InvalidArgument` (or `future_boundary`, or
    `SeatListRollback`) first. The one exception is the wipe list's "nothing else changed"
    comparison, which needs the built body and so runs after the signer rules.
- **`ProtectHistoryMoved` retry (S4-D13, O-10).** On `ProtectHistoryMoved` (409, returned only
  after the N3 check inside the transaction; nothing landed) the bridge reads back as this
  section says (channel not protected, no list), fetches the newest message id again
  (`GET /channels/:id/messages?limit=1&sort=Latest`) and signs a NEW owner-only genesis with
  a strictly larger B, at most 5 automatic attempts in all, with no new growth dialog
  (nobody is added). After the fifth the owner sees "This channel is too busy to protect right
  now. Try again in a quiet moment." (9.5). A 5xx, a 429 or a lost response keeps the N3 rule:
  re-send the SAME bytes.
- **Keep every genesis (S4-RR-5).** In this retry loop the bridge keeps EVERY genesis it
  signed and treats a read-back that equals ANY of them byte for byte as "landed" (a delayed
  earlier genesis can land after a later one was signed), and only then verifies it (the
  self-pin, 4.5). This amends the read-back rule above ("byte-identical to its genesis bytes")
  for this loop only. A replayed older genesis has a smaller, stricter B; an equal-version
  list that matches none is `SeatListEquivocation` as before. R29 records that a hostile
  server can collect several valid owner-only geneses.
- **Wipe dialog and consent (S4-PA-18, S4-RR-4).** `_seat_list_sign` shows a NATIVE dialog
  before it signs any list that moves `pre_history` from `kept` to `wiped`, and before a
  genesis that is `wiped` from the start: "Delete {N} earlier unencrypted messages from
  Sloga's servers? This can't be undone." ({N} comes from the bridge and is informational;
  9.5). A compromised webview must not be able to sign a wipe. For a WIPED genesis the
  confirmed dialog grants a short-lived per-channel wipe consent held natively (at most 5
  signatures or 60 s, whichever ends first), valid ONLY for signing version-1 geneses of that
  channel (fix F15), which the `ProtectHistoryMoved` retries use; a later `kept -> wiped` list
  always shows its own dialog, and there is never a webview-supplied "skip the dialog" flag. A
  `kept` genesis needs no consent.
  **As built (S4-W3, #322; rulings R-W3-12, R-W3-20, R-W3-32).**
  - **Copy.** The dialog's title is "Delete earlier messages", its buttons "Delete" and
    "Cancel" (the default), and its text depends on the bridge's display-only `wipe_count`
    (8.3 "S4"):
    - a count of 2 or more: "Delete {N} earlier unencrypted messages from Sloga's servers?
      This can't be undone.";
    - a count of 1: "Delete 1 earlier unencrypted message from Sloga's servers? This can't be
      undone.";
    - no count, or a count of 0 (never rendered as a number): "Delete the earlier unencrypted
      messages from Sloga's servers? This can't be undone.".

    Every variant is followed by the scope paragraph "This deletes every message sent in
    {channel} before it is protected, and the files sent with them. Copies on people's
    devices, forwards, crossposts and reports may remain." ("was protected" on a later wipe
    list, "is protected" at a genesis), so what is deleted is stated without the number. When
    a number is shown, a last line says "The number comes from the app and is not verified by
    this device.". The count decides nothing.
  - **Growth, then wipe.** A wipe list may change nothing else and a boundary genesis seats
    only its signer, so the two dialogs rarely meet; they can when an otherwise unchanged wipe
    list keeps a user who is in forced-removal memory (re-seating is growth, S2 above). Then
    the growth dialog is shown FIRST, the wipe dialog second, and the list is signed only when
    both were confirmed. Each dialog has its own decline lockout (`text:sign:{channel}`,
    `text:wipe:{channel}`): declining one does not lock the other.
  - **Consent.** At most 5 signatures in all, the confirmed one included, within 60 s of it,
    held in memory only (none after a restart), per channel. It covers version-1 WIPED
    geneses of that channel and nothing else; a later `kept -> wiped` list neither reads nor
    writes it. It is GRANTED by the commit half of `_seat_list_sign` that follows the
    confirmed dialog, not by the dialog itself, so the shell calls that commit for a wipe
    only after the dialog was confirmed; each later signature that needs no dialog spends
    one. A consent that ran out between a preview and its commit refuses that commit
    (`SeatListBehind`, as a preview that moved does), and the next attempt shows the dialog.
    No input skips a dialog. Follow-ups before the flag: an explicit confirmation token from
    the shell to the commit instead of the "dialog was required" bit, and a monotonic clock
    for the 60 s.
- **hidden -> visible** is growth (S2 above); the copy is in 9.5.

### 4.10 Channel authority (S2-D2, `sloga-channel-authority-v1`)

**DECISION (S2-W0), #191.** An owner-signed statement of which devices may sign the
channel's seat lists, carried with each v2 list (2.4, 3.12.1) and named by the list's
`authority:` line:

```
sloga-channel-authority-v1
v:1
channel_id:{channel id}
version:{decimal, 1 ..= 2^53 - 1}
owner_user_id:{user id}
signer_device_id:{device id}
issued_at:{decimal ms, 0 ..= 2^53 - 1}
owner_devices:{device_id "." b64 identity key; 1 to 5 entries; sorted; joined by ","}
delegates:{user_id "." device_id "." b64 identity key; 0 to 10 entries; sorted; joined by ","}
delegate_scope:seat
delegate_max_device_cap:{decimal u32; 0 = unlimited}
successors:{user_id "." device_id "." b64 identity key; 0 to 10 entries; RANK ORDER; joined by ","}
prev:{64 lowercase hex = SHA-256 of the previous authority body, or empty}
```

- Exactly 13 lines (the `signer_device_id` line was added in the fix round, #215), no
  trailing LF, at most 3072 bytes (the largest valid body is 2836 bytes, 3.12.1). `.` and
  `,` cannot occur in ULIDs, hex or b64, so entries split unambiguously. Ed25519 signature
  (b64) by the `owner_devices` entry that `signer_device_id` names (4.4.1 rule 4; on the
  server, the PUT's signer device, 4.3 step 3b).
- **Format rules, both sides** (natively `SeatListInvalid { reason: authority_invalid }`; on
  the server `FailedValidation`): every id and key in its charset (0.1); "sorted" is
  ascending by the byte value of the whole entry, with no duplicate entry and no device id
  twice in one line; `owner_devices` non-empty, with no identity key twice and with an entry
  for `signer_device_id` (#215); no `delegates` or `successors` entry for `owner_user_id`;
  `delegate_scope` exactly `seat` (a closed set with one value in v1); `successors` names at
  most 5 distinct users, each user's entries contiguous and sorted by device id within the
  user, a user's RANK being its position among the distinct users (1 to 5); `prev` empty
  exactly when `version` is 1.
- **Effect in S2a: `owner_devices` only** (signing eligibility, 4.4.1 rules 5 and 6). The
  device that rule 1 and rule g protect is still the newest list's signer device, never "any
  owner device" (S2-D22). `delegates` (S2-D24) and `successors` (S2-D23) are parsed,
  validated and carried with no effect until S2b and its flags, so one format bump covers
  both slices.
- An authority changes only on an owner-signed list (version + 1). The server stores the
  newest only (`SeatList.authority`), like lists.
- Vector: 5.8 (`authority_*`).

### 4.11 Owner succession statement ([S2b], format only; S2-D5, `sloga-owner-succession-v1`)

**DECISION (S2-W0), #192.** Signed by the SUCCESSOR's device; in S2b, a chain entry of the
AD (3.12.1) and of `SeatList.handovers`:

```
sloga-owner-succession-v1
v:1
channel_id:{channel id}
from_user_id:{user id}
from_identity_key:{b64 Ed25519 public key}
to_user_id:{user id}
to_device_id:{device id}
to_identity_key:{b64 Ed25519 public key}
authority_sha256:{64 lowercase hex}
rank:{decimal, 1 ..= 5}
issued_at:{decimal ms, 0 ..= 2^53 - 1}
```

- Exactly 11 lines, no trailing LF, at most 1024 bytes (the largest valid one is 429 bytes).
  Signature by `to_identity_key`. S2b semantics, summarized from the plan and not specified
  here: a link from pinned key K is accepted when the receiver holds an authority with that
  hash verified under K (or K's `owner_devices`), that authority is the NEWEST held one, and
  `to_*` is listed in its `successors` at `rank`.
- **In S2a** builders never emit it, the server never appends it, and a native chain walk
  stops at it (the S1 behavior for a link it cannot follow).
- Vector: 5.8 (`succession_*`).

---

## 5. Test vectors (server and native parity)

Reading rule: each vector is the fenced block right after an HTML comment `tv:NAME`. A text
block's exact bytes are its lines joined by LF with **no trailing LF**. A `*_hex` block's
bytes are the concatenation of its lines (line breaks are for reading only). Every value was
recomputed by an independent checker before this document was committed (section 13).

**Where each side tests them.** Server (W1/W2): the seat list builder and parser (body bytes,
signature verify), the handover parser and signature verify, the text group id derivation,
the payload JSON structural validation, the 5.7 `commit_ad` built from a stored seat-list row,
and the 5.7 MLS framing-prefix parser. Native (W3): all of them, plus the exporter
context, AAD, envelope, XChaCha20-Poly1305 output, signature payload and signature. The
Ed25519 secret keys below are RFC 8032 32-byte seeds; Ed25519 is deterministic, so the
signatures are fixed and both sides can check them exactly (sign with the seed using
`ed25519-dalek`, and verify).

### 5.1 Inputs

<!-- tv:inputs -->
```text
channel_id = 01J9Z3K4M5N6P7Q8R9S0T1V2W3
owner_user_id = 01HZXAAAAAAAAAAAAAAAAAAAAA
owner_device_id = 00112233445566778899aabbccddeeff
owner_seed_hex = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
member_user_id = 01HZXBBBBBBBBBBBBBBBBBBBBB
member_device_id = ffeeddccbbaa99887766554433221100
member_seed_hex = 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
new_owner_device_id = 0123456789abcdef0123456789abcdef
new_owner_seed_hex = 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
seats_unsorted = 01HZXCCCCCCCCCCCCCCCCCCCCC,01HZXAAAAAAAAAAAAAAAAAAAAA,01HZXBBBBBBBBBBBBBBBBBBBBB
seat_version = 3
seat_device_cap = 5
issued_at = 1790812800000
epoch = 7
epoch_key_hex = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
aead_nonce_hex = 606162636465666768696a6b6c6d6e6f7071727374757677
cid = 01JA0000000000000000000MSG
ts = 1790812800000
text = hello, protected world
replies = 01J9Z3K4M5N6P7Q8R9S0T1V2W0
```

The member (`01HZXB...`, device `ffee...`) is the message author. The epoch key is a fixed
input (the MLS exporter itself needs live group state and is covered by native round-trip
tests, not by this vector).

### 5.2 Identity public keys (b64 of the Ed25519 public key for each seed)

<!-- tv:owner_identity_key -->
```text
A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg
```

<!-- tv:member_identity_key -->
```text
Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc
```

<!-- tv:new_owner_identity_key -->
```text
zRSzf5VulTGU/3+3Oz2B3MVh1hp1OAlLfD4aZD7l86o
```

### 5.3 Seat list (signed by the owner device)

Built from `seats_unsorted` (the builder sorts), `seat_version`, `seat_device_cap`,
`issued_at`, signer = owner user and owner device.

<!-- tv:seat_list_body -->
```text
sloga-seat-list-v1
v:1
channel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3
version:3
device_cap:5
issued_at:1790812800000
signer_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA
signer_device_id:00112233445566778899aabbccddeeff
seats:01HZXAAAAAAAAAAAAAAAAAAAAA,01HZXBBBBBBBBBBBBBBBBBBBBB,01HZXCCCCCCCCCCCCCCCCCCCCC
```

Same bytes as hex, one body line per row (each row but the last ends in `0a`):

<!-- tv:seat_list_body_hex -->
```text
736c6f67612d736561742d6c6973742d76310a
763a310a
6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a
76657273696f6e3a330a
6465766963655f6361703a350a
6973737565645f61743a313739303831323830303030300a
7369676e65725f757365725f69643a3031485a584141414141414141414141414141414141414141410a
7369676e65725f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a
73656174733a3031485a584141414141414141414141414141414141414141412c3031485a584242424242424242424242424242424242424242422c3031485a58434343434343434343434343434343434343434343
```

<!-- tv:seat_list_body_sha256 -->
```text
1d4a02cc0065715b926db563902ca4a6bc7961cb6bd832a9f03544ab59bf7b48
```

The signature input is the body bytes above, exactly. Signature (owner seed):

<!-- tv:seat_list_signature -->
```text
HtbS6jbLvwSZxAe4i2a4lwmKhv4hM+3NkMY1EuwRaPyv9kI3x/3t1SsalteuxoxmG4YFczXUA77134HTJwLRCA
```

### 5.4 Handover (owner device to the owner's new device, signed by the owner device)

<!-- tv:handover_body -->
```text
sloga-owner-handover-v1
v:1
channel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3
from_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA
from_device_id:00112233445566778899aabbccddeeff
from_identity_key:A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg
to_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA
to_device_id:0123456789abcdef0123456789abcdef
to_identity_key:zRSzf5VulTGU/3+3Oz2B3MVh1hp1OAlLfD4aZD7l86o
issued_at:1790812800000
```

<!-- tv:handover_signature -->
```text
JKnYtaiK/i3tYSxV71XoXyz9l0XaDsWIhzoCu8s9IuTdmFmWX5BNtoEhpt+v9gSvhE+nqS2/kZEA0CX6giR6BA
```

### 5.5 Text group ids (3.1)

Generation 0 (used by 5.6) and generation 1:

<!-- tv:group_id_g0 -->
```text
4a4ba4afc6e6ea1c9f4a271f7eded44ea860fdb814e4e1377121e02635a715b5
```

<!-- tv:group_id_g1 -->
```text
b4989a8d9b082e1668a726aa3303d3eb8b52688d340ca4dc1e0184f61fc67000
```

### 5.6 Message (author = member, group = generation 0, epoch 7)

Exporter context (raw group id, then `u64_be(7)`), 40 bytes:

<!-- tv:exporter_context_hex -->
```text
4a4ba4afc6e6ea1c9f4a271f7eded44ea860fdb814e4e1377121e02635a715b5
0000000000000007
```

AAD, one length-prefixed field per row (context, channel id, group id, epoch, author, sender
device, cid), 209 bytes:

<!-- tv:aad_hex -->
```text
000d736c6f67612d746578742d7631
001a30314a395a334b344d354e365037513852395330543156325733
004034613462613461666336653665613163396634613237316637656465643434656138363066646238313465346531333737313231653032363335613731356235
00080000000000000007
001a3031485a58424242424242424242424242424242424242424242
00206666656564646363626261613939383837373636353534343333323231313030
001a30314a41303030303030303030303030303030303030304d5347
```

Envelope (the AEAD plaintext, 134 bytes):

<!-- tv:envelope_json -->
```text
{"v":1,"cid":"01JA0000000000000000000MSG","ts":1790812800000,"text":"hello, protected world","replies":["01J9Z3K4M5N6P7Q8R9S0T1V2W0"]}
```

XChaCha20-Poly1305(key = `epoch_key_hex`, nonce = `aead_nonce_hex`, plaintext = envelope,
aad = AAD), ciphertext with the 16-byte tag appended (150 bytes), b64:

<!-- tv:ciphertext_b64 -->
```text
7lyFR0kjzwme2lNYYODt2rZmmYbNUdZ30V/L+qdgbzKONjAeYv8uelDf4K/WcWB+eZH5NVTNV+9i0rW+AGfyD6wMllEfcDpoWSemybsLAnUd2vkx5tmdCrhnWkKmIt4AYuiW2wJroVo6I6KRe9NVyjAYMDwcOtyPnYobI5CPNwg3O7QjdMMjhdkjNGEVh4oGVS+nI04P
```

Signature payload (3.7), exact bytes:

<!-- tv:sig_input -->
```text
sloga-text-sig-v1
nonce:YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3
aad:AA1zbG9nYS10ZXh0LXYxABowMUo5WjNLNE01TjZQN1E4UjlTMFQxVjJXMwBANGE0YmE0YWZjNmU2ZWExYzlmNGEyNzFmN2VkZWQ0NGVhODYwZmRiODE0ZTRlMTM3NzEyMWUwMjYzNWE3MTViNQAIAAAAAAAAAAcAGjAxSFpYQkJCQkJCQkJCQkJCQkJCQkJCQkJCACBmZmVlZGRjY2JiYWE5OTg4Nzc2NjU1NDQzMzIyMTEwMAAaMDFKQTAwMDAwMDAwMDAwMDAwMDAwMDBNU0c
ciphertext:7lyFR0kjzwme2lNYYODt2rZmmYbNUdZ30V/L+qdgbzKONjAeYv8uelDf4K/WcWB+eZH5NVTNV+9i0rW+AGfyD6wMllEfcDpoWSemybsLAnUd2vkx5tmdCrhnWkKmIt4AYuiW2wJroVo6I6KRe9NVyjAYMDwcOtyPnYobI5CPNwg3O7QjdMMjhdkjNGEVh4oGVS+nI04P
cid:01JA0000000000000000000MSG
ts:1790812800000
replies:01J9Z3K4M5N6P7Q8R9S0T1V2W0
```

<!-- tv:sig_input_sha256 -->
```text
5665222b571fdfa2c8974a570ee2d15dda0db4164c97f0d1da813ef4bab08d03
```

Signature (member seed):

<!-- tv:message_signature -->
```text
Ylo7oNHshb/EPJ67afoJrw2H0t6FKRiM3dDOUbHGchXCtq3AqxJLv0GuR87KNu8msVg2nKn3iVs4OCDOu15MAA
```

The resulting `encrypted` JSON (compact, `franking` absent); the REST body adds
`"nonce":"01JA0000000000000000000MSG"`:

<!-- tv:payload_json -->
```text
{"v":1,"group_id":"4a4ba4afc6e6ea1c9f4a271f7eded44ea860fdb814e4e1377121e02635a715b5","epoch":7,"sender_device_id":"ffeeddccbbaa99887766554433221100","nonce":"YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3","ciphertext":"7lyFR0kjzwme2lNYYODt2rZmmYbNUdZ30V/L+qdgbzKONjAeYv8uelDf4K/WcWB+eZH5NVTNV+9i0rW+AGfyD6wMllEfcDpoWSemybsLAnUd2vkx5tmdCrhnWkKmIt4AYuiW2wJroVo6I6KRe9NVyjAYMDwcOtyPnYobI5CPNwg3O7QjdMMjhdkjNGEVh4oGVS+nI04P","sig":"Ylo7oNHshb/EPJ67afoJrw2H0t6FKRiM3dDOUbHGchXCtq3AqxJLv0GuR87KNu8msVg2nKn3iVs4OCDOu15MAA"}
```

XChaCha20 here is HChaCha20(key, nonce[0..16]) as the subkey with IETF ChaCha20-Poly1305 over
the 12-byte nonce `00000000 || nonce[16..24]` (draft-irtf-cfrg-xchacha-03); the checker
validated that construction against the draft's own section 2.2.1 and A.3.1 vectors.

### 5.7 Commit `authenticated_data` (3.12) and its MLS framing prefix

Replaced in W0 fix round 2 (the round-1 version/hash form is withdrawn); the 5.1 to 5.6
vectors are unchanged. The AD embeds the 5.3 seat list (body and signature) and a one-entry
handover chain (the 5.4 statement), 832 bytes. One row per element, in order: context field,
seat-list body field, seat-list signature field (raw 64 bytes), handover count (`u16_be`),
handover body field, handover signature field (raw 64 bytes):

<!-- tv:commit_ad_hex -->
```text
0017736c6f67612d746578742d636f6d6d69742d61642d7631
011e736c6f67612d736561742d6c6973742d76310a763a310a6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a76657273696f6e3a330a6465766963655f6361703a350a6973737565645f61743a313739303831323830303030300a7369676e65725f757365725f69643a3031485a584141414141414141414141414141414141414141410a7369676e65725f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a73656174733a3031485a584141414141414141414141414141414141414141412c3031485a584242424242424242424242424242424242424242422c3031485a58434343434343434343434343434343434343434343
00401ed6d2ea36cbbf0499c407b88b66b897098a86fe2133edcd90c63512ec1168fcaff64237c7fdedd52b1a96d7aec68c661b86057335d403bef5df81d32702d108
0001
017f736c6f67612d6f776e65722d68616e646f7665722d76310a763a310a6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a66726f6d5f757365725f69643a3031485a584141414141414141414141414141414141414141410a66726f6d5f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a66726f6d5f6964656e746974795f6b65793a41364548762f504f454c3464634e3059353076416d57666b316a436270513166486479475a424a564d62670a746f5f757365725f69643a3031485a584141414141414141414141414141414141414141410a746f5f6465766963655f69643a30313233343536373839616263646566303132333435363738396162636465660a746f5f6964656e746974795f6b65793a7a52537a663556756c5447552f332b334f7a3242334d5668316870314f416c4c664434615a44376c38366f0a6973737565645f61743a31373930383132383030303030
004024a9d8b5a88afe2ded612c55ef55e85f2cfd9745da0ec588873a02bbcb3d22e4dd9859965f904db68121a6dfaff604af844fa7a92dbf919100d025fa82247a04
```

<!-- tv:commit_ad_sha256 -->
```text
9cc01bfe85923de2a68126c90f891806c0ced23191dc1b44c0d02edb0a4b0ea4
```

The serialized commit (`MLSMessage`) a server receives for this AD, a commit created in epoch 7
of the generation-0 group, begins with these bytes, one element per row: `version` = mls10,
`wire_format` = mls_private_message, `group_id` length (varint) and bytes, `epoch` (u64),
`content_type` = commit, `authenticated_data` length (varint `0x4000 | 832`). The 832 AD bytes
above follow immediately, then the opaque `encrypted_sender_data<V>` and `ciphertext<V>`:

<!-- tv:commit_prefix_head_hex -->
```text
0001
0002
20
4a4ba4afc6e6ea1c9f4a271f7eded44ea860fdb814e4e1377121e02635a715b5
0000000000000007
03
4340
```

### 5.8 S2 vectors (S2-W0, #193; `tv2:` blocks)

**Reading rule.** S2 vectors sit after an HTML comment `tv2:NAME` instead of `tv:NAME`: the
S1 blocks are frozen byte for byte against the S1 baseline by the document checker, which
refuses any unknown `tv:` name (13), and the S2 blocks are checked by their own recompute.
Otherwise the 5.x rule applies: a text block's bytes are its lines joined by LF with no
trailing LF; a `*_hex` block's bytes are its rows concatenated. Seeds, ids, `cid` and the
5.4 handover come from `tv:inputs` and 5.4; the S2-only inputs are:

<!-- tv2:inputs -->
```text
group_salt_hex = a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
seat_v2_version = 4
seat_v2_device_cap = 5
seat_v2_issued_at = 1790812860000
seat_v2_history = visible
seat_v2_pre_history = kept
authority_version = 1
authority_issued_at = 1790812860000
authority_delegate_max_device_cap = 5
join_generation = 0
join_key_package_ref = S2JvaW5LZXlQYWNrYWdlUmVmVjE+/0123456789
join_issued_at = 1790812870000
succession_rank = 1
succession_issued_at = 1790812880000
extra1_seed_hex = c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf
extra2_seed_hex = e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
```

`seat_v2_*` and `authority_*` feed the list and the authority below, and `extra1_seed_hex`
and `extra2_seed_hex` only the worst case; the list carries no boundary and the authority no
`prev` (both lines empty). Every value in 5.8 was computed by two independent programs and
agrees byte for byte (13).

**Channel authority (4.10)**: version 1; `signer_device_id` = the owner device; owner
devices = the owner device and the new owner device (5.1, with their 5.2 keys); one delegate
and one successor, both the member's device; signed by the owner seed.

<!-- tv2:authority_body -->
```text
sloga-channel-authority-v1
v:1
channel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3
version:1
owner_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA
signer_device_id:00112233445566778899aabbccddeeff
issued_at:1790812860000
owner_devices:00112233445566778899aabbccddeeff.A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg,0123456789abcdef0123456789abcdef.zRSzf5VulTGU/3+3Oz2B3MVh1hp1OAlLfD4aZD7l86o
delegates:01HZXBBBBBBBBBBBBBBBBBBBBB.ffeeddccbbaa99887766554433221100.Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc
delegate_scope:seat
delegate_max_device_cap:5
successors:01HZXBBBBBBBBBBBBBBBBBBBBB.ffeeddccbbaa99887766554433221100.Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc
prev:
```

<!-- tv2:authority_body_sha256 -->
```text
0277b8d50e6322568380e1fede0ee1a7a03ae70444420445e86d10e99dc7cd71
```

<!-- tv2:authority_signature -->
```text
xRMnLtvVVtb5tra2OK01NOd+gCbkWfTqnQSYJThQ1Wlc5Cv2XObDdLXviQH/kji2qjWDRj7PMWDTfqkQusupAA
```

**Seat list v2 (4.1.1)**: 5.3's seats, version 4, carrying that authority,
`history:visible`, no boundary, `pre_history:kept`, the salt; signed by the owner seed.

<!-- tv2:seat_list_v2_body -->
```text
sloga-seat-list-v2
v:2
channel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3
version:4
device_cap:5
issued_at:1790812860000
signer_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA
signer_device_id:00112233445566778899aabbccddeeff
seats:01HZXAAAAAAAAAAAAAAAAAAAAA,01HZXBBBBBBBBBBBBBBBBBBBBB,01HZXCCCCCCCCCCCCCCCCCCCCC
authority:0277b8d50e6322568380e1fede0ee1a7a03ae70444420445e86d10e99dc7cd71
history:visible
history_boundary:
pre_history:kept
group_salt:a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
```

<!-- tv2:seat_list_v2_body_sha256 -->
```text
6822d2c987006383581ee0cf0c5fd758dd3785bb2c214d514332dd7eed336806
```

<!-- tv2:seat_list_v2_signature -->
```text
2fpKyQ7i80lUPxe8a4K8CjJAeoRR1xH4s3owXpN4L92AeR2ot0pcaRD/qLR8bbH97vLzYNNQ/5jP+M6GXybwAg
```

**Text group ids v2 (3.1.1)** with the salt. The 91-byte hash input for `g = 0`, one row per
element (context field, channel field, `u64_be(g)`, salt field):

<!-- tv2:group_id_v2_input_g0_hex -->
```text
0013736c6f67612d746578742d67726f75702d7632
001a30314a395a334b344d354e365037513852395330543156325733
0000000000000000
0020a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
```

<!-- tv2:group_id_v2_g0 -->
```text
6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3
```

<!-- tv2:group_id_v2_g1 -->
```text
f5d67f0df1e16b362c46ede8a927a8cb63b95ddca63822da6d691475b56fe81f
```

<!-- tv2:group_id_v2_g64 -->
```text
787025fd12b11b64a85630a1fa261c420d919691633a6ab349a51173c671eb95
```

<!-- tv2:group_id_v2_g65535 -->
```text
c6e859ede61183b2d91d57c50484667f004a96e931dc5cbc38d614674ae5e4c3
```

**Commit AD v2 (3.12.1)** embedding the v2 list, a one-entry chain (the 5.4 handover and its
5.4 signature) and the authority: 1744 bytes. One row per element: context field, seat-list
body field, seat-list signature field (raw 64 bytes), chain count (`u16_be`), handover body
field, handover signature field, authority body field, authority signature field (raw 64
bytes):

<!-- tv2:commit_ad_v2_hex -->
```text
0017736c6f67612d746578742d636f6d6d69742d61642d7632
01e8736c6f67612d736561742d6c6973742d76320a763a320a6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a76657273696f6e3a340a6465766963655f6361703a350a6973737565645f61743a313739303831323836303030300a7369676e65725f757365725f69643a3031485a584141414141414141414141414141414141414141410a7369676e65725f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a73656174733a3031485a584141414141414141414141414141414141414141412c3031485a584242424242424242424242424242424242424242422c3031485a584343434343434343434343434343434343434343430a617574686f726974793a303237376238643530653633323235363833383065316665646530656531613761303361653730343434343230343435653836643130653939646337636437310a686973746f72793a76697369626c650a686973746f72795f626f756e646172793a0a7072655f686973746f72793a6b6570740a67726f75705f73616c743a61306131613261336134613561366137613861396161616261636164616561666230623162326233623462356236623762386239626162626263626462656266
0040d9fa4ac90ee2f349543f17bc6b82bc0a32407a8451d711f8b37a305e93782fdd80791da8b74a5c6910ffa8b47c6db1fdeef2f360d350ff98cff8ce865f26f002
0001
017f736c6f67612d6f776e65722d68616e646f7665722d76310a763a310a6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a66726f6d5f757365725f69643a3031485a584141414141414141414141414141414141414141410a66726f6d5f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a66726f6d5f6964656e746974795f6b65793a41364548762f504f454c3464634e3059353076416d57666b316a436270513166486479475a424a564d62670a746f5f757365725f69643a3031485a584141414141414141414141414141414141414141410a746f5f6465766963655f69643a30313233343536373839616263646566303132333435363738396162636465660a746f5f6964656e746974795f6b65793a7a52537a663556756c5447552f332b334f7a3242334d5668316870314f416c4c664434615a44376c38366f0a6973737565645f61743a31373930383132383030303030
004024a9d8b5a88afe2ded612c55ef55e85f2cfd9745da0ec588873a02bbcb3d22e4dd9859965f904db68121a6dfaff604af844fa7a92dbf919100d025fa82247a04
0282736c6f67612d6368616e6e656c2d617574686f726974792d76310a763a310a6368616e6e656c5f69643a30314a395a334b344d354e3650375138523953305431563257330a76657273696f6e3a310a6f776e65725f757365725f69643a3031485a584141414141414141414141414141414141414141410a7369676e65725f6465766963655f69643a30303131323233333434353536363737383839396161626263636464656566660a6973737565645f61743a313739303831323836303030300a6f776e65725f646576696365733a30303131323233333434353536363737383839396161626263636464656566662e41364548762f504f454c3464634e3059353076416d57666b316a436270513166486479475a424a564d62672c30313233343536373839616263646566303132333435363738396162636465662e7a52537a663556756c5447552f332b334f7a3242334d5668316870314f416c4c664434615a44376c38366f0a64656c6567617465733a3031485a584242424242424242424242424242424242424242422e66666565646463636262616139393838373736363535343433333232313130302e4b61793634554738797643794c6871553030304c787a5965556d304c2f684c496c3553386b794b576264630a64656c65676174655f73636f70653a736561740a64656c65676174655f6d61785f6465766963655f6361703a350a737563636573736f72733a3031485a584242424242424242424242424242424242424242422e66666565646463636262616139393838373736363535343433333232313130302e4b61793634554738797643794c6871553030304c787a5965556d304c2f684c496c3553386b794b576264630a707265763a
0040c513272edbd556d6f9b6b6b638ad3534e77e8026e459f4ea9d0498253850d5695ce42bf65ce6c374b5ef8901ff9238b6aa3583463ecf3160d37ea910bacba900
```

<!-- tv2:commit_ad_v2_sha256 -->
```text
38495363a9d10a817ed464523a1d17852f6c634008124118d6ff814397299d46
```

**Text join payload (3.13)**: the member's device joining the generation-0 v2 group, signed
by the member seed.

<!-- tv2:text_join_body -->
```text
sloga-text-join-v1
v:1
user_id:01HZXBBBBBBBBBBBBBBBBBBBBB
device_id:ffeeddccbbaa99887766554433221100
channel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3
generation:0
group_id:6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3
key_package_ref:S2JvaW5LZXlQYWNrYWdlUmVmVjE+/0123456789
issued_at:1790812870000
```

<!-- tv2:text_join_signature -->
```text
l6DoK5goYia40tveyilADPFzJ46y8uVz/IUGtdn3DuybteG/t0xU1Hfur8G0siBGCbEVQNxzNiGKayHnCjKABw
```

**Succession statement (4.11, [S2b] format only)**: from the owner to the member's device at
rank 1, naming the authority above, signed by the member seed (the successor's device).

<!-- tv2:succession_body -->
```text
sloga-owner-succession-v1
v:1
channel_id:01J9Z3K4M5N6P7Q8R9S0T1V2W3
from_user_id:01HZXAAAAAAAAAAAAAAAAAAAAA
from_identity_key:A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg
to_user_id:01HZXBBBBBBBBBBBBBBBBBBBBB
to_device_id:ffeeddccbbaa99887766554433221100
to_identity_key:Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc
authority_sha256:0277b8d50e6322568380e1fede0ee1a7a03ae70444420445e86d10e99dc7cd71
rank:1
issued_at:1790812880000
```

<!-- tv2:succession_signature -->
```text
FTQqMwVpolS3sn+iveaRPZwuthYIbGn1P99OBmLp1OpCrcOYSG8C3o90XFn1LsqMt3yxRBiJqtHkW+6mOEZhCw
```

**AD v2 worst case (3.12.1).** Too large to print, so pinned by its length and SHA-256.
Construction (every "i as 20 digits" is zero-padded decimal; every "n as 32 hex" is
zero-padded lowercase hex; `MAX` = 9007199254740991; `MAXU32` = 4294967295; the channel, the
owner and the keys are those of 5.1 and 5.2):

- authority A: `version` and `issued_at` `MAX`; `signer_device_id` = the owner device;
  `owner_devices` = the owner device with the owner key, the new owner device with the new
  owner key, device 1 as 32 hex with the member key, and devices 2 and 3 as 32 hex with the
  keys of `extra1_seed_hex` and `extra2_seed_hex` (no identity key twice, 4.10); `delegates`
  = for i in 0..9, user `01HZXD` + i as 20 digits, device 16 + i as 32 hex, the member key;
  `delegate_max_device_cap` `MAXU32`; `successors` = for u in 0..4 in that order, user
  `01HZXW` + u as 20 digits with devices 32 + 2u and 33 + 2u as 32 hex (in that order), the
  member key; `prev` = `authority_body_sha256` above; signed by the owner seed. It is 2836
  bytes.
- list L: `version` and `issued_at` `MAX`, `device_cap` `MAXU32`, signer = the owner user
  and device, seats = the owner user plus `01HZXS` + i as 20 digits for i in 0..98,
  `authority` = SHA-256 of A, `history:visible`, `history_boundary` = `cid` of 5.1,
  `pre_history:wiped`, the salt; signed by the owner seed. It is 3161 bytes. (The boundary
  and `wiped` are format-valid but refused by S2's semantic rules until S4; they only set
  the length bound.)
- chain: for i in 0..15, a succession statement from the owner user and owner key to user
  `01HZXT` + i as 20 digits, device i as 32 hex, the member key, `authority_sha256` =
  SHA-256 of A, `rank:5`, `issued_at` `MAX`; each signed by the member seed. Each is 429
  bytes.
- AD = `commit_ad_v2(L, chain, A)`: 14112 bytes.

<!-- tv2:worst_commit_ad_v2_len -->
```text
14112
```

<!-- tv2:worst_commit_ad_v2_sha256 -->
```text
745d6adff648976eb588bab96cb005001819f66858b6556bba5f59bf3dcd68c1
```

### 5.9 S4 vectors (S4-W0, #266; `tv4:` blocks)

**Reading rule.** As 5.8, under their own marker `tv4:NAME` (the S1 checker freezes every
`tv:` block and refuses unknown `tv:` names; the S2 blocks keep `tv2:`). A text block's bytes
are its lines joined by LF with no trailing LF; a `*_hex` block's bytes are its rows
concatenated. Seeds, ids and keys come from `tv:inputs` and 5.2; the salt from `tv2:inputs`, so
G0 is `tv2:group_id_v2_g0` and G1 is `tv2:group_id_v2_g1`. The MLS exporter needs live group
state, so 5.9 pins the exporter's INPUTS (label and context bytes) and everything downstream of
FIXED 32-byte exporter outputs (the `*_key_hex` inputs), as 5.6 does for the epoch key. The
S4-only inputs:

<!-- tv4:inputs -->
```text
link_epoch = 7
link_holder_epoch = 8
link_text_key_hex = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
link_history_key_hex = 707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f
link_holder_history_key_hex = 909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf
link_nonce_hex = c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf
link_seat_list_version = 4
link_observed_at = 1790812900000
bridge_prev_epoch = 12
bridge_holder_generation = 1
bridge_text_key_hex = 303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f
bridge_history_key_hex = 505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f
bridge_holder_history_key_hex = 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
bridge_nonce_hex = 6162636465666768696a6b6c6d6e6f707172737475767778
bridge_seat_list_version = 5
bridge_observed_at = 1790812950000
seal_epoch = 7
seal_source = derived
seal_visible = 1
boundary_message_id = 01J9Z3K4M5N6P7Q8R9S0T1V2W0
```

`link_*` is `W(G0, 7)`: held at (G0, 8), carrying the keys of (G0, 7). The commit 7 -> 8 added
the member's device at leaf 1 (`roster(G0, 7)` is the owner's device at leaf 0, `roster(G0, 8)`
both devices, with their 5.2 keys), so `added` holds the member's entry and `removed` is empty;
written and signed by the member's device. `bridge_*` is a bridge link held at (G1, 0), whose
roster is the owner's device at leaf 0, carrying the keys of (G0, 12), whose roster is both
devices, so `added` is empty and `removed` holds the member's entry; written and signed by the
owner's device (the creator of G1). `seal_*` feeds the history-key seal AAD. `boundary_message_id` is the 5.1 reply id used
as a boundary B.

**History exporter (3.14.1):** the label (21 bytes) and the context for (G0, 7) (40 bytes: the
raw G0, then `u64_be(7)`):

<!-- tv4:history_exporter_label_hex -->
```text
736c6f67612f746578742f686973746f72792f7631
```

<!-- tv4:history_exporter_context_hex -->
```text
6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3
0000000000000007
```

**History-key seal AAD (3.14.2),** one row per element (label, `0x00`, G0 as ASCII, `0x00`,
`u64_be(7)`, `0x00`, `derived`, `0x00`, visible `0x01`), 106 bytes:

<!-- tv4:history_key_seal_aad_hex -->
```text
736c6f67612d746578742d686973746f72792d6b6579
00
36303336303232383733653930383864373633323931333333666433616164346565643265666134616439376564633734333439343934643066613234616333
00
0000000000000007
00
64657269766564
00
01
```

**Boundary time (4.1.1):** `ulid_time(boundary_message_id)` in ms. It is before the 5.1
`issued_at`, so a genesis with this B and that `issued_at` passes the future-boundary rule.

<!-- tv4:boundary_ulid_time -->
```text
1728694555269
```

**Link `W(G0, 7)` (3.14.5).** Plaintext, 453 bytes:

<!-- tv4:link_plaintext_json -->
```text
{"v":1,"group_id":"6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3","epoch":7,"text_key":"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8","history_key":"cHFyc3R1dnd4eXp7fH1+f4CBgoOEhYaHiImKi4yNjo8","added":[{"leaf_index":1,"user_id":"01HZXBBBBBBBBBBBBBBBBBBBBB","device_id":"ffeeddccbbaa99887766554433221100","identity_ed25519":"Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc"}],"removed":[],"seat_list_version":4,"observed_at":1790812900000}
```

AD, one row per element (context field, G' field, `u64_be(e')`, G field, `u64_be(e)`), 176
bytes:

<!-- tv4:link_ad_hex -->
```text
001a736c6f67612d746578742d686973746f72792d6c696e6b2d7631
004036303336303232383733653930383864373633323931333333666433616164346565643265666134616439376564633734333439343934643066613234616333
0000000000000008
004036303336303232383733653930383864373633323931333333666433616164346565643265666134616439376564633734333439343934643066613234616333
0000000000000007
```

XChaCha20-Poly1305(key = `link_holder_history_key_hex`, nonce = `link_nonce_hex`, plaintext,
AD), the 16-byte tag appended (469 bytes), b64:

<!-- tv4:link_ciphertext_b64 -->
```text
zi8Wt3tUkiiujR/wXPLhtV/pSalw6ozn2nhFJIiSbRQfB3+IOC7lOdWFA7MD2NBTe8KPi9QWSVllGFNAeWpSEXWtQ1MnL2dyEWkzN8ICC60inCX4ZCK0gT5KHCef9fWF1FFBd8futwVIqGdV0qOUGDW2j9odwMCYArWtSBT7ITs3xBK65CWr9vr/Z/qROyQfmZJdq8nTILrpv8CBE/t6S4BsQCy5rDxaSKigsK+q5hDNV85ngjdZFnUYyUAI7PAoslSfLKsEjDuO/O7q1LRRtIfpYAxnDor8WKNEaXPZxEuUmmr9XqgH1tl7fEdLNXMXn133bo6Ji9jeCi2eYQsJua3Ru+aMxOe80c6CV3rKr353Ubn7kg01fmzkSVkSxfEF/Lf8VAG17E31K+Qy3V4zMNd5MeFKMZjJAEliZW6sQFtWCFPjG6dsjX4mTlchItpMrTt9hvs4o1JI3Qv5f8U8U1YFVMgSMvYd6TaWOnNHGWHxHIZaBwLAO0JS7FeXSZ7rgSFc2+LS5jLNFZBKs9MiF5KJeshsOiLbMz9FdSlkl9ehWOHsmkG77lnf6EPZkgPzPBJqnAiJ+PWCeyiEVahWihUw38odspgrVk/13m5KmK3SBADUMg
```

Signature payload (3.14.5), exact bytes, and its signature (member seed):

<!-- tv4:link_sig_input -->
```text
sloga-text-history-link-sig-v1
group:6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3
epoch:8
prev_group:6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3
prev_epoch:7
writer_user:01HZXBBBBBBBBBBBBBBBBBBBBB
writer_device:ffeeddccbbaa99887766554433221100
nonce:yMnKy8zNzs/Q0dLT1NXW19jZ2tvc3d7f
ciphertext:zi8Wt3tUkiiujR/wXPLhtV/pSalw6ozn2nhFJIiSbRQfB3+IOC7lOdWFA7MD2NBTe8KPi9QWSVllGFNAeWpSEXWtQ1MnL2dyEWkzN8ICC60inCX4ZCK0gT5KHCef9fWF1FFBd8futwVIqGdV0qOUGDW2j9odwMCYArWtSBT7ITs3xBK65CWr9vr/Z/qROyQfmZJdq8nTILrpv8CBE/t6S4BsQCy5rDxaSKigsK+q5hDNV85ngjdZFnUYyUAI7PAoslSfLKsEjDuO/O7q1LRRtIfpYAxnDor8WKNEaXPZxEuUmmr9XqgH1tl7fEdLNXMXn133bo6Ji9jeCi2eYQsJua3Ru+aMxOe80c6CV3rKr353Ubn7kg01fmzkSVkSxfEF/Lf8VAG17E31K+Qy3V4zMNd5MeFKMZjJAEliZW6sQFtWCFPjG6dsjX4mTlchItpMrTt9hvs4o1JI3Qv5f8U8U1YFVMgSMvYd6TaWOnNHGWHxHIZaBwLAO0JS7FeXSZ7rgSFc2+LS5jLNFZBKs9MiF5KJeshsOiLbMz9FdSlkl9ehWOHsmkG77lnf6EPZkgPzPBJqnAiJ+PWCeyiEVahWihUw38odspgrVk/13m5KmK3SBADUMg
```

<!-- tv4:link_signature -->
```text
axkfh3Uwi6uZMXT6C47i3SBEUCTvDwiqCcWGob94L3B8AmBtYWeyayKENT4QwPPuBy1QzP7aAg92tblg+E73BQ
```

The `HistoryLinkWire` (compact JSON, 1073 bytes):

<!-- tv4:link_wire_json -->
```text
{"group_id":"6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3","epoch":8,"prev_group_id":"6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3","prev_epoch":7,"nonce":"yMnKy8zNzs/Q0dLT1NXW19jZ2tvc3d7f","ciphertext":"zi8Wt3tUkiiujR/wXPLhtV/pSalw6ozn2nhFJIiSbRQfB3+IOC7lOdWFA7MD2NBTe8KPi9QWSVllGFNAeWpSEXWtQ1MnL2dyEWkzN8ICC60inCX4ZCK0gT5KHCef9fWF1FFBd8futwVIqGdV0qOUGDW2j9odwMCYArWtSBT7ITs3xBK65CWr9vr/Z/qROyQfmZJdq8nTILrpv8CBE/t6S4BsQCy5rDxaSKigsK+q5hDNV85ngjdZFnUYyUAI7PAoslSfLKsEjDuO/O7q1LRRtIfpYAxnDor8WKNEaXPZxEuUmmr9XqgH1tl7fEdLNXMXn133bo6Ji9jeCi2eYQsJua3Ru+aMxOe80c6CV3rKr353Ubn7kg01fmzkSVkSxfEF/Lf8VAG17E31K+Qy3V4zMNd5MeFKMZjJAEliZW6sQFtWCFPjG6dsjX4mTlchItpMrTt9hvs4o1JI3Qv5f8U8U1YFVMgSMvYd6TaWOnNHGWHxHIZaBwLAO0JS7FeXSZ7rgSFc2+LS5jLNFZBKs9MiF5KJeshsOiLbMz9FdSlkl9ehWOHsmkG77lnf6EPZkgPzPBJqnAiJ+PWCeyiEVahWihUw38odspgrVk/13m5KmK3SBADUMg","writer_user_id":"01HZXBBBBBBBBBBBBBBBBBBBBB","writer_device_id":"ffeeddccbbaa99887766554433221100","signature":"axkfh3Uwi6uZMXT6C47i3SBEUCTvDwiqCcWGob94L3B8AmBtYWeyayKENT4QwPPuBy1QzP7aAg92tblg+E73BQ"}
```

**Bridge link (3.14.4, 3.14.5).** Plaintext (454 bytes), AD (176 bytes), ciphertext (470
bytes) under `bridge_holder_history_key_hex` with `bridge_nonce_hex`, signature payload,
signature (owner seed) and wire JSON (1075 bytes):

<!-- tv4:bridge_plaintext_json -->
```text
{"v":1,"group_id":"6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3","epoch":12,"text_key":"MDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk8","history_key":"UFFSU1RVVldYWVpbXF1eX2BhYmNkZWZnaGlqa2xtbm8","added":[],"removed":[{"leaf_index":1,"user_id":"01HZXBBBBBBBBBBBBBBBBBBBBB","device_id":"ffeeddccbbaa99887766554433221100","identity_ed25519":"Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc"}],"seat_list_version":5,"observed_at":1790812950000}
```

<!-- tv4:bridge_ad_hex -->
```text
001a736c6f67612d746578742d686973746f72792d6c696e6b2d7631
004066356436376630646631653136623336326334366564653861393237613863623633623935646463613633383232646136643639313437356235366665383166
0000000000000000
004036303336303232383733653930383864373633323931333333666433616164346565643265666134616439376564633734333439343934643066613234616333
000000000000000c
```

<!-- tv4:bridge_ciphertext_b64 -->
```text
NS+dYd1ABXnEMJWPBe1aVlFcfklyUndpJ7IPYY5KK+IDXEavpv63lbi/q4CYT9jfoe9SUK9B2ShzbcIpWI+QfwQ2Cohr1KCtfTaI+noUbemx+cJTAoxCxcE+Im1SJZPuMa0bfAGUKlQvybwQXqtArixxbR1EOPMVwNF5ysgmB4JkFb70ZI6buEbh/iVBKZleJyszC0+UzM19vZmBem9oWd4LzhqZc0TmXpWgVK5p6lAm6/Rh4S0qO4iKqU4AHwgKScoCxcLxmcZxAn7LOxaduGXYZ8d3vKfKPUYI7f+N+uDb6bG4YqLGHlU7a9ILHAKVSCFYL1RUX8rbjAwYx/vHwzYjV4u7sgUaTRgU/bYv8OgYTx2ROl2ctwAnMqgu0IAywMGbw8BzSdm6Bk/KxrHHnA2/C75R29kXXzGcPLBDSCzghxtowb/DwV4H1bIvCiBTk7moWvMBcbIUdm70GqwhCM28N4zCpk/2MnVjIXg5Hd2SjQ9XGmNoGibvg4oTm4gBMNkaXfZnR4HYOzjTiuwYJKHEmDH0uBM6sViuOFCBC54hnqG/njDM6Mha51CfVxNOzVqGLOPOiIRQZEGX0TuiF4aAGtXKiNBeB+IeQ1a0UO+sn/wTnDU
```

<!-- tv4:bridge_sig_input -->
```text
sloga-text-history-link-sig-v1
group:f5d67f0df1e16b362c46ede8a927a8cb63b95ddca63822da6d691475b56fe81f
epoch:0
prev_group:6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3
prev_epoch:12
writer_user:01HZXAAAAAAAAAAAAAAAAAAAAA
writer_device:00112233445566778899aabbccddeeff
nonce:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4
ciphertext:NS+dYd1ABXnEMJWPBe1aVlFcfklyUndpJ7IPYY5KK+IDXEavpv63lbi/q4CYT9jfoe9SUK9B2ShzbcIpWI+QfwQ2Cohr1KCtfTaI+noUbemx+cJTAoxCxcE+Im1SJZPuMa0bfAGUKlQvybwQXqtArixxbR1EOPMVwNF5ysgmB4JkFb70ZI6buEbh/iVBKZleJyszC0+UzM19vZmBem9oWd4LzhqZc0TmXpWgVK5p6lAm6/Rh4S0qO4iKqU4AHwgKScoCxcLxmcZxAn7LOxaduGXYZ8d3vKfKPUYI7f+N+uDb6bG4YqLGHlU7a9ILHAKVSCFYL1RUX8rbjAwYx/vHwzYjV4u7sgUaTRgU/bYv8OgYTx2ROl2ctwAnMqgu0IAywMGbw8BzSdm6Bk/KxrHHnA2/C75R29kXXzGcPLBDSCzghxtowb/DwV4H1bIvCiBTk7moWvMBcbIUdm70GqwhCM28N4zCpk/2MnVjIXg5Hd2SjQ9XGmNoGibvg4oTm4gBMNkaXfZnR4HYOzjTiuwYJKHEmDH0uBM6sViuOFCBC54hnqG/njDM6Mha51CfVxNOzVqGLOPOiIRQZEGX0TuiF4aAGtXKiNBeB+IeQ1a0UO+sn/wTnDU
```

<!-- tv4:bridge_signature -->
```text
1haHQEC4icTkVB4a/gnceVc2XX+ce2RxtlBiOqkaiBd5gc529ZFrs/CdyeLHDWeiVWt4EQSIRwGl2RhfOMhcBA
```

<!-- tv4:bridge_wire_json -->
```text
{"group_id":"f5d67f0df1e16b362c46ede8a927a8cb63b95ddca63822da6d691475b56fe81f","epoch":0,"prev_group_id":"6036022873e9088d763291333fd3aad4eed2efa4ad97edc74349494d0fa24ac3","prev_epoch":12,"nonce":"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4","ciphertext":"NS+dYd1ABXnEMJWPBe1aVlFcfklyUndpJ7IPYY5KK+IDXEavpv63lbi/q4CYT9jfoe9SUK9B2ShzbcIpWI+QfwQ2Cohr1KCtfTaI+noUbemx+cJTAoxCxcE+Im1SJZPuMa0bfAGUKlQvybwQXqtArixxbR1EOPMVwNF5ysgmB4JkFb70ZI6buEbh/iVBKZleJyszC0+UzM19vZmBem9oWd4LzhqZc0TmXpWgVK5p6lAm6/Rh4S0qO4iKqU4AHwgKScoCxcLxmcZxAn7LOxaduGXYZ8d3vKfKPUYI7f+N+uDb6bG4YqLGHlU7a9ILHAKVSCFYL1RUX8rbjAwYx/vHwzYjV4u7sgUaTRgU/bYv8OgYTx2ROl2ctwAnMqgu0IAywMGbw8BzSdm6Bk/KxrHHnA2/C75R29kXXzGcPLBDSCzghxtowb/DwV4H1bIvCiBTk7moWvMBcbIUdm70GqwhCM28N4zCpk/2MnVjIXg5Hd2SjQ9XGmNoGibvg4oTm4gBMNkaXfZnR4HYOzjTiuwYJKHEmDH0uBM6sViuOFCBC54hnqG/njDM6Mha51CfVxNOzVqGLOPOiIRQZEGX0TuiF4aAGtXKiNBeB+IeQ1a0UO+sn/wTnDU","writer_user_id":"01HZXAAAAAAAAAAAAAAAAAAAAA","writer_device_id":"00112233445566778899aabbccddeeff","signature":"1haHQEC4icTkVB4a/gnceVc2XX+ce2RxtlBiOqkaiBd5gc529ZFrs/CdyeLHDWeiVWt4EQSIRwGl2RhfOMhcBA"}
```

**Largest link (3.14.5):** the length of plaintext plus tag for the largest change one commit
can carry, 99 entries removed and 99 added, at the widest values: entry k has leaf index
`4294967000 + k`, user id `01HZXS` + k as 20 digits, device id k as 32 hex and the member key,
with k = 0 to 98 removed and k = 100 to 198 added; group id 64 x `f`; `epoch`,
`seat_list_version` and `observed_at` at `2^53 - 1`; all-zero keys. It fits the 40960-byte
cap (3.14.5 "Size"; both programs assert the comparison):

<!-- tv4:worst_link_raw_len -->
```text
35379
```

<!-- tv4:worst_link_within_cap -->
```text
35379 <= 40960
```

The most changed entries (k = 0 to n - 1, all in `removed`, the same widest values) whose link
still fits the cap; it is above 198, the most entries one commit can change:

<!-- tv4:link_entries_within_cap -->
```text
229
```

---

## 6. Admission and removal rules

### 6.1 Server side (Delivery Service, defense in depth; W2)

**Check order on every MLS route (DECISION (W2), #131; rewritten by the W2a audit, #155,
and again by the fix re-reviews, #156 and #157).**

**Invariant.** For ANY caller (a member, a bot, an unbound session), a Text group whose
channel the caller cannot view, or whose channel no longer exists, answers BYTE-IDENTICALLY
(error type, HTTP status, body) to a group id the server does not hold.
**(W2c, #158)** The error body no longer carries `location`: upstream `2e8bf9d7` ("keep
error locations out of responses", in the base `ab530457`) skips it on serialization
(`revolt_result::Error`; it stays on the Rust value, in `Display` and in logs, and a body
without it still deserializes). So "byte-identical" now means (type, status, body). The
single source sites of `require_mls_caller` and of the final `NotFound` stay: the wire
answer no longer depends on them, but they keep the server's own error logs identical too.

Two helpers carry it (7.1). `require_mls_caller(db, user, session)` holds the caller checks:
not a bot, then a bound session (`assert_bound_session`); it is the ONE source site of those
errors on every unknown-group answer. `as_unknown_group(db, user, session)` is the
unknown-group answer: the media gate (`require_media_e2ee_enabled`), then
`require_mls_caller`, then `NotFound` (also one source site).

1. Kind dispatch on the STORED `MlsGroup.kind` (`dispatch_group`). A Call group, and a group
   id the server does not hold, get the media gate FIRST, inside `dispatch_group`. A Text
   group passes with NO gate applied yet. A read error other than `NotFound` also runs the
   media gate first (so media-off still answers 400), then returns the error.
   - **Unknown id:** `as_unknown_group(db, user, session)` (media gate -> caller checks ->
     `NotFound`). No request validation runs. Its answers differ from before W2 in the
     ways listed under "exception" below.
   - **Call group:** the route's existing checks, request validation included, in their
     existing order, unchanged. Call group ids are random, so they cannot be confused with
     a computed `text_group_id`.
   - **Text group:** steps 2 to 8.
2. Fetch the group's channel. ANY failure (the channel was deleted while its Text group
   stayed, or a read error) gets `as_unknown_group`.
3. ViewChannel on that channel. A caller WITHOUT it gets `as_unknown_group`.
4. `require_mls_caller` (the same helper as the unknown-id answer): not a bot, bound session.
5. The route's request validation (#157).
6. The availability or growth gate (7.1, `require_text_gate`).
7. Seated.
8. The route's own rules (the table below).

**Where request validation goes (#157).** ONLY inside a branch: a Call group keeps it at its
existing position, a Text group runs it at step 5 (right after `require_mls_caller`, before
the Text gate), and an unknown id never runs it (it answers `as_unknown_group`). It NEVER
runs between `dispatch_group` and the branch, and never before `dispatch_group` (that would
reorder the Call path). Why: with media off, an unknown id stops inside `dispatch_group`
(`FeatureDisabled { feature: "media_e2ee" }`) while a hidden Text group passes it ungated.
Validation placed between dispatch and the branch would then answer `FailedValidation` to a
malformed body for the hidden Text group only, which recreates the oracle. Every b1 oracle
test includes a MALFORMED-request case, with media off and with media on, for every caller
class.

Why this order: W2a gated Text BEFORE access, so a non-viewer of a hidden channel could
compute `text_group_id(id, n)` (3.1) and tell protected from unprotected by which gate
answered (`FeatureDisabled` vs `NotFound`) in the expected S1 configuration (growth off,
media on). The first fix (#155) still ran the bot and bound-session checks only on the Text
branch. With media off, a bot or an unbound session then got its caller error from a Text
group and the media error from an unknown id, and a deleted channel's still-closed Text group
answered differently too, so both were oracles again (#156). The caller checks now run, from
ONE helper, on the unknown-id answer as well, and a missing channel takes the unknown answer.

Commit submit's access is ViewChannel, the caller checks AND seated (the commit-fetch
authorization, table below), so after step 5 it checks seated and runs its existing-row
check right after that, BEFORE the AD pre-check and the growth gate (2.5 step 0; 11: a
resubmit with the flag off gets `Lost { winning: self }`).

The Call branch of every MLS route stays byte-identical to before W2 for every Call group
that EXISTS, and the existing `mls/tests.rs` passes unchanged. **(#158)** Byte-identical
means (type, status, body). W2 moved each route's Call path into its own function
(`call_join_intent`, `fetch_call_commits`, `submit_call_commit`, ...), so the internal
`location` of every Call-path error shifted to the moved lines; since `location` never
serializes this is visible only in server logs and on the Rust value, and no client may
rely on it. (A test can still tell refusal sites apart only by reading `error.location`
from a direct handler call, never from an HTTP body.)
**Accepted exception (#156,
#157):** an UNKNOWN group id now answers through `as_unknown_group` (media gate ->
`require_mls_caller` -> `NotFound`), so for an unknown id ONLY these answers change:

- (a) the error `location` (WITHDRAWN as a wire change by #158: `location` no longer
  serializes, so it is not part of any answer; it differs only in server logs);
- (b) for a bot or an unbound caller, the check order (media gate -> caller checks ->
  `NotFound`, which may differ from the route's own order before W2);
- (c) route-specific per-device checks no longer run. For example, `commits_submit`'s
  per-device bound-session check: a session bound to device X submitting for device Y was
  `NotAuthenticated` and is now `NotFound`; a caller with no registered device was
  `FailedValidation` (400) and is now `NotAuthenticated`;
- (d) a malformed request body was `FailedValidation` and is now `NotFound`, for a caller
  who passes the caller checks.

Clients never rely on these answers for an unknown id. Every b1 route's oracle test compares
the FULL JSON body for each caller class (member, bot, unbound session) x flag combination x
{valid, malformed} request. On a Call route, the Mongo
repair write inside `fetch_mls_group_repaired` can run before the media gate; this is
accepted, because it only applies an epoch the server already arbitrated. **Accepted leak
(#147, narrowed in #155):** dispatch on the stored kind runs before the access checks, so a
VIEWER can still tell from the answering gate whether a group id is a Text group. This is
accepted because `protected` is already on the channel object for viewers. A non-viewer, of
any caller class, learns nothing (the invariant above; 7.4 "Refusal placement").

| Operation (Text group) | Rule |
|---|---|
| Create or successor (`POST /mls/groups`, `kind: Text`) | Channel protected; entitlement `Active`; **the caller is the CURRENT seat list's `signer_user_id` and the session is bound to its `signer_device_id`** (the owner's pinned device; not "any seated member", **DECISION (W0-fix)**); `generation` present, `<= 63`, and `group_id == group_id(channel, generation)` (3.1); without `supersedes` the generation is `0`, with `supersedes` it is the superseded Text group's generation + 1 and the superseded group belongs to this channel; growth gate (7.1). Skips the voice/presence checks of call create. The caller must also be **seated** (`NotSeated`; W2 lane B5, #159). Exact order and errors: see "Text group create (W2 lane B5)" below this table |
| Join intent | Caller **seated**; device session-bound; growth gate. Rejoin = this `(user, device)` is already a member (device-aware lookup, replacing `member_device_of`). A new device is refused when the user's member devices already equal the **enforced** device cap, `min(signed-list cap, entitlement cap)` (2.5; W0-fix5, was "effective"). **(W2 lane B3, #161)** A NEW device (not a rejoin) also needs an `Active` entitlement and a stored seat list (else `InvalidOperation`: a new device is an Add to come, and Adds need an Active entitlement); over the cap is `DeviceCapReached { max }`. The count is every member device of the user in the group, a revoked device whose leaf is still there included (R23). A rejoin is exempt from the cap. There is NO early 100-leaf check on Text (the Call path refuses `MlsCallFull` at join): the 100-leaf cap is enforced on the Add commit (`MlsCallFull`, inside the commit transaction) and by every admitter natively (`TextGroupFull`). A closed (superseded) group answers `NotFound` after the seat check. The route never closes a Text group |
| KeyPackage claim (group is Text) | Claimer is a current member device AND seated (else `NotSeated`); growth gate. Each target must be seated and hold ViewChannel, else that target's status is `NotFound` |
| Every Text commit: existing-row check (W0-fix7; position pinned W0-fix8) | In BOTH the route and the driver: AFTER the access checks (not a bot; `assert_bound_session` for the submitting device; seated AND ViewChannel, the commit-fetch authorization) and BEFORE every validity check (membership, AD, Remove/Add rules, growth gate, `pending_removal`), a commit row already at `{group}:{epoch}` returns `Lost { winning: <that row> }` (409). This makes an identical-bytes resubmit idempotent without letting an unauthorized caller read commit rows (2.5 step 0). **(#177)** Only a Text-marked row counts; an unmarked (Call-plane) row at the id is replaced by the commit transaction (2.5 "Text commit marker") |
| Every Text commit (W0-fix2, W0-fix3) | The MLS framing prefix parses (3.12.2, else `FailedValidation`), and its `authenticated_data` is byte-identical to the `commit_ad` of the newest stored seat list (else `ProtectedChannelResecuring { reason: "stale_seat_list" }`). The route pre-checks; the binding check is **inside the Text commit transaction** (Mongo multi-document transaction; Reference lock order), via `seat_list_ad_sha256` (2.5, 3.12.2; W0-fix4). Applies to Add, Remove and Update commits alike, including with the flag off |
| Commit with `added` | Committer is a current member device. **Refused while `pending_removals` is non-empty** (`ProtectedChannelResecuring { reason: "pending_removal" }`, **DECISION (W0-fix3)**, so a joiner never receives a roster with an unseated user). Every added device: **not already a member, and not also listed in `removed`** (no same-commit Remove + re-Add of one device in S1, **DECISION (W0-fix7)**; matches today's `commits_submit.rs` refusal and the driver's "added device already a member"); registered E2EE device; its user **seated AND has ViewChannel** (the friend/DM-eligibility OR is dropped for Text); per-user device count within the **enforced device cap = min(signed-list cap, effective entitlement cap)** (inside the commit transaction, 2.5); total leaves `<= 100`. Growth gate. **S2 replaces the pending refusal and the cap count:** Add-clears-pending and the post-commit count (6.1 "S2 additions", #212, #223) |
| Commit `removed` list (any Text commit; W0-fix3 main-session decision, amended W0-fix4) | The exact rule is 3.12.2 "Remove rule". **The current list signer's device can be removed ONLY in the rejoin case** (a stored, verified, outstanding rejoin intent from that device, copied into the commit's `rejoin_intents`), regardless of every other case. Every other removed device must be one of: a device of the committer's own user other than the committing device; a device of a `pending_removals` user; a device whose E2EE identity was revoked (looked up inside the transaction); ONLY when the committer is the current list signer's device, a device of a user absent from the newest signed list; or a device with an outstanding rejoin intent. Anything else is `FailedValidation`. Checked in the route and inside the commit transaction. **Enforceable only together with the receiver declaration binding (3.12.3 step 6)** |
| Commit with only `removed` or an Update | Committer is a current member device. No seat-list signature is needed for a removal, but the Remove rule above applies. Allowed with the flag off |
| `pending_removals` clearing | After a won commit, every pending entry whose user has no remaining member device is removed from the list |
| Commit fetch | Caller seated and has ViewChannel. Answers 200 with the stored commits from `from_epoch` upward; a pruned gap is a missing leading epoch, never a 404 (R9, #164). Every returned `MlsCommitInfo` carries all four declarations: `committer`, `added`, `removed` and `rejoin_intents` (#163). **(#177)** Only Text-marked rows are returned (`fetch_mls_text_commits_from`), so a Call-plane stray at the group's id is never served |
| Ctl pipe (`POST /mls/groups/:id/messages`) | Refused for Text groups (`InvalidOperation`) |
| Encrypted send | 7.3 |

**Text group create (W2 lane B5, #159).** `POST /mls/groups` names a CHANNEL, not a stored
group, so it has no kind dispatch on a stored row: an absent or `Call` `kind` takes the
Call path (unchanged), `kind: Text` takes this order (`groups_create.rs`
`create_text_group`):

1. The channel exists and the caller has ViewChannel. Either failing (any read error
   included) answers the shared caller checks, then `NotFound`, from one site
   (`as_missing_channel`), so a non-viewer cannot tell a hidden protected channel from an
   unprotected or a missing one. No body validation runs first.
2. `require_mls_caller`: a bot is `IsBot`; a session not bound to any of the caller's
   E2EE devices is `NotAuthenticated`.
3. Request validation, `FailedValidation`: group id, `supersedes` id (and not itself),
   `device_id` shape; `generation` present (`a text group needs a generation`), `<= 63`,
   `group_id == group_id(channel, generation)`, and `generation == 0` without `supersedes`.
4. The growth gate: `FeatureDisabled { feature: "e2ee" }` or `{ feature:
   "protected_channels" }`.
5. The channel is protected, else `InvalidOperation`.
6. The entitlement exists and is `Active`, else `InvalidOperation`.
7. The caller is seated, else `NotSeated`.
8. A seat list is stored, else `InvalidOperation`; the caller is its `signer_user_id`
   AND the request's `device_id` is its `signer_device_id`, else `NotOwner`; that device is
   registered (else `FailedValidation`) and the session is bound to it, else
   `NotAuthenticated`.
   **S4 (As built, S4-W2):** right after "a seat list is stored", on a v2 list, the minimum
   text protocol (6.1 "S4"), BEFORE the id derivation (which S2 moved here: a v2 id needs
   the stored salt, 3.1.1) and the signer check, so an S1 client sending a v1 id still gets
   `ProtectedClientOutdated`.
9. With `supersedes`: it names a Text group of THIS channel (an unknown id, a Call group
   and another channel's group get one answer) and `generation` is its generation + 1, else
   `FailedValidation`.
10. `create_text_mls_group` re-checks the signer, the generation and the successor rule
    inside its transaction and binds the newest list's AD hash. An open Text group of the
    channel answers 409 `Conflict { open_group_id, channel_id }`; another Text row at the
    id is `InvalidOperation`; a Call squat at the derived id is evicted (3.1, #168).

**`generation` on a Call create is IGNORED, not refused (doc fix, #159).** The Call path
stores `generation: None` whatever the request carries; it never reads the field. The W0
text "refused for `Call`" (7.2) was never implemented and the code is kept as is: refusing
would change the Call path's answers (decision 1 keeps it byte-identical).

**Errors (DECISION (W2), #137).**

- An ineligible Add target (unseated, not a server member, no ViewChannel, a bot, or
  `privileged`): `NotSeated`.
- An unregistered target device: `FailedValidation`.
- Over the per-user enforced device cap: the new `DeviceCapReached { max }` (400, 7.6).
- Over 100 leaves: the existing `MlsCallFull { max }`, reused for Text (its name is
  historical).
- A KeyPackage claimer that is not a member device: `NotSeated`.
- A missing or inactive entitlement: Adds are refused with `InvalidOperation`; Remove and
  Update commits are allowed.
- Blocked user pairs are not checked on Text (the friend/DM-eligibility rule is dropped,
  Add row above).
- Only Text envelopes carry the commit declarations (`committer`, `added`, `removed`,
  `rejoin_intents`, 8.1); Call envelopes omit them. **(#162, #163)** On the envelope every
  declaration is `skip_serializing_if` empty, so a Text commit envelope omits an empty
  `added`, `removed` or `rejoin_intents` (absent = empty; 8.1). `MlsCommitInfo` (the commit
  fetch and the `Lost { winning }` body) is different: `committer`, `added` and `removed`
  always serialize, and `rejoin_intents` is `#[serde(default)]` WITHOUT a skip, so EVERY
  commit, a Call commit included, carries `"rejoin_intents": []` when it has none (W2 lane
  B2). Call clients ignore the key.
- **Advisory `removed_reasons` (DECISION (W2c), lane B48, #169).** A Text commit row, its
  `MlsCommitInfo` and its `mls_commit` envelope carry `removed_reasons: [{ user_id,
  device_id, reason }]`, one entry per removed leaf, with `reason` one of `own_user`,
  `pending_removal`, `off_list`, `revoked`, `rejoin` (snake_case), `#[serde(default,
  skip_serializing_if = "Vec::is_empty")]` (absent = empty; a row stored before the field
  reads as empty). `check_removals` evaluates EVERY admitting Remove-rule case for each
  removed leaf and stamps the strongest: `pending_removal` > `off_list` > `revoked` >
  `own_user` > `rejoin`. It is ADVISORY ONLY: the server is untrusted, the field never
  changes admission, and native does not use it for forced-removal memory in S1 (6.2). Call
  commits never carry it (always empty, never serialized). S2 may consume it.
  **Route-time view (W2 audit A7, #178).** The reasons are computed by the submit route
  from ITS reads (the group, the newest seat list, the pending removals, the stored rejoin
  intents and identities), not re-derived inside the commit transaction. A state change
  between those reads and the transaction (a pending removal cleared, an identity
  re-registered) can leave a stored reason that no longer matches what the transaction
  saw. Admission is unaffected (the transaction re-checks the Remove rule itself); only the
  advisory label can be stale, which is one more reason no client may act on it in S1.

**S2 additions to the Delivery Service rules (S2-W0, #195, #196, #197, #203, #204).**

- **Remove rule 3a (S2-D17a; the plan's "3-prime").** Any committer may remove a device
  listed in the group's `pending_device_removals`, whether or not its user is on the list.
  Like rules 2 to 5 it never applies to the current list signer's device (rule 1), which a
  release primitive never queues (S2-D15, 2.5). [S2b] rule 7: the signer device may remove a
  device idle past `idle_device_days` (reason `idle`, S2-D34).
- **Add-clears-pending (S2-D17b). S2 replaces** "Adds refused while `pending_removals` is
  non-empty": an Add is allowed when the SAME commit removes every device that either
  pending list names (MLS applies removes before adds, RFC 9420), so a reinstalled device is
  admitted in one commit. A partial clear is still refused (`pending_removal`). Every
  pending device entry names a current member, because the clearing rule (2.5, #224) drops
  the others on every seat-list write and every won commit. The DS accepts the removes and
  the Add in one commit or in two; S2a natives use two (6.2, #230).
- **Added-identity claim (S2-D17c).** Inside the Text commit transaction each ADDED device's
  E2EE identity is looked up (absent: `FailedValidation`), and on Mongo it is claimed with
  `$inc txn_serial` (the #143 pattern), so a concurrent revocation write-conflicts with the
  Add. Together with the revocation's second pending pass (6.3) every ordering ends with no
  member or with a pending entry.
- **Device cap counts (S2-D17b; corrected in the fix round, #212).** The join-intent route's
  count (today every member device of the user, `join_intent.rs`) excludes devices listed in
  `pending_device_removals`: the Add that follows must remove them in the same commit
  (Add-clears-pending), so they never coexist with the new device. That is the ONLY
  exclusion. The commit transaction counts EVERY leaf of the user in the POST-commit roster
  against the enforced cap, exactly as native `_admit` and every receiver do (receivers
  cannot see `signer_lost` or the server's pending lists; W3 `checks.rs` step 6 (h) at
  `da03abc` counts every post-commit leaf); an exclusion there would let the DS sequence an
  Add that members must refuse, poisoning the group. So while `signer_lost` is set, a
  replacement Add that would exceed the cap (the lost device still holds its leaf) is
  refused, and recovery goes through the signer-user successor `g + 1` (6.3).
- **`signer_lost` (S2-D17d).** While it is set: an encrypted send is refused with
  `ProtectedChannelResecuring { reason: "owner_device_lost" }` (confidentiality first: a
  logged-out or stolen signing device must not keep receiving traffic unnoticed); Adds of
  the signer USER's devices stay allowed (recovery-gated, S2-D32); other Adds are refused
  with the same reason (**DECISION (S2-W0)**: the plan names only the signer user's Adds as
  allowed, and refusing the rest keeps growth frozen while a lost device still holds a leaf
  and receives every new epoch's secrets); Removes and Updates are allowed. It is COPIED
  into every successor created while it is set, and clears only in the seat-list write of
  4.3 step 7 (#213).
- **Sends and pending devices.** S2 extends 7.3 step 5: a non-empty `pending_removals` OR
  `pending_device_removals` refuses a send with `pending_removal`. After the clearing rule
  (2.5, #224) every remaining entry names a member, so a send is never blocked by an entry
  no commit can clear.
- **`removed_reasons` in S2 (S2-D7, RR#S2-4; amends B48, #169).** The planner stamps
  `pending_device` for rule 3a and [S2b] `idle` for rule 7. The code enum is
  `MlsRemovalReason` (`mls/model.rs`; the plan's name `RemovedReason` predates the B48
  code); it gains `PendingDevice` and `Idle`. **S2 replaces the B48 priority**
  `pending_removal > off_list > revoked > own_user > rejoin` **with
  `pending_removal > rejoin > own_user > pending_device > revoked > idle > off_list`.** Why
  (RR#S2-4): native now records forced-removal memory whenever the label is
  `pending_removal` (6.2), so `pending_removal` must win over every other admitting case;
  the locally derivable cases (`rejoin`, `own_user`) come next, so a label native cannot
  check never hides one it can; `off_list` goes last because an off-list user needs no
  memory (the list already refuses them). **S2 replaces the route-time view of #178 (fix
  round, #222):** the labels are stamped INSIDE the Text commit transaction from its own
  reads, so no stale route-time label decides memory. No client may let a label WIDEN what
  it accepts; a label can only ADD memory (`pending_removal`, missing or unknown). The enum
  gains a `#[serde(other)] Unknown` catch-all (#219).
- **Text create (S2-D1b, S2-D17d, S2-D32, S2-D33).** `generation <= 65535` (S2 replaces 63)
  and the id check with the 3.1.1 derivation. **Recovery exception (widened in the fix
  round, #213):** while the open group carries `signer_lost`, OR the newest stored list's
  signer device has no registered E2EE identity (a fact the server derives from its own
  directory, so recovery never depends on `signer_lost` having been written), a
  session-bound, registered device of the signer USER may create generation `g + 1` (with
  `supersedes`; the seated check as before) and then publishes its recovery list against
  that successor (4.9). A successor create when the channel already has a Text group is
  recovery-gated (S2-D32), so it works with the growth flag off and in Grace; a first create
  needs the growth flag and `allows_text_traffic()` (#220). **Rate limit:** at most
  `successor_rate_per_day` (default 10; `0` is no limit) successors per channel per 24 h,
  else `InSlowmode`; the owner is told which committer's commit forced each successor (9.2;
  the S2a backend does not report it yet, S2-W2). A successor create empties both pending
  lists and COPIES `signer_lost` (#213).
- **Join intent (S2-D6, S2-D28, S2-D32).** A Text intent signs the Text join payload (3.13)
  on a channel whose list is v2 (#218), and stays outstanding for
  `TEXT_REJOIN_OUTSTANDING_WINDOW_SECONDS` = `text_rejoin_window_secs` (86400; the driver's
  rule-6 window too; the Call window stays 30 s). A rejoin intent (the device is already a
  member) is recovery-gated; a new device of a seated member needs the growth flag and
  `allows_text_traffic()` (#220). The signer user's replacement device's intent is
  recovery-gated under the widened recovery condition above (#213).
- **KeyPackage claim (S2-D32).** A claim for the re-Add of a device in `rejoin_readd`, or
  for the signer user's replacement device while `signer_lost` is set or the stored list's
  signer device has no registered identity (#213), is recovery-gated; other claims need the
  growth flag and `allows_text_traffic()` (#220). The gate is checked after the seated
  check, so an unseated claimer gets `NotSeated` with the growth flag off too and cannot
  probe `signer_lost`.
- **Commit with `added` (S2-D29, S2-D32).** The commit row stores the Welcome
  (`MlsCommit.welcome`) and `removed_reasons`. The re-Add of a device in `rejoin_readd` is
  recovery-gated and consumes the entry; the Add of a new device of a seated member needs
  the growth flag and `allows_text_traffic()`; claiming a NEW seat is the seat PUT's and
  protect's, which need the growth flag and `allows_new_seats()` (#220).
- **Pending clearing (S2-D17a; redefined in the second fix round, #224).** Drop every
  `pending_device_removals` entry whose device is not a member of the open group, after
  every won commit and in every seat-list write, both drivers (2.5 "Clearing"), together
  with the existing user-level clearing.
- **Commit fetch (S2-D30).** `ResponseFetchMlsCommits` gains an optional `oldest_epoch` (the
  oldest stored Text commit); the stored Welcome is never part of it.
- **Welcome fetch (S2-D29).** A new route (7.2).

**S4 additions to the Delivery Service rules (S4-W0, S4-D2, S4-D6, S4-PA-4, S4-PA-5, S4-RR-1,
#267).**

| Operation (Text group) | Rule |
|---|---|
| History link write (`PUT /mls/groups/:id/history_links/:epoch`) | The 6.1 order: kind dispatch (an unknown id AND a Call group get `as_unknown_group`: the route has no Call path, like the Welcome route), the channel, ViewChannel, `require_mls_caller`, request validation (shapes, the body's `group_id` and `epoch` equal the path, the decoded ciphertext at most 40960 bytes (40 KiB, #300) with the encoded length checked first), the available gate AND `history_setting` (else `FeatureDisabled { feature: "protected_history" }`), seated. Then: the session is bound to `writer_device_id` and `writer_user_id` is the caller (`NotAuthenticated`); the writer device is a current member of G' (else `ProtectedChannelResecuring { reason: "not_member" }`) and, for e' >= 1, its `member_added` epoch is BELOW e' (`member_added < e'`; fix F14, #298, tightened by fix round 2 LOW 7, #307: the writer must have held epoch e = e' - 1; a bridge's writer is the creator, added at epoch 0); else `InvalidOperation`; `e' <= current_epoch(G')` (`FailedValidation`). For e' >= 1: `prev_group_id == G'`, `prev_epoch == e' - 1`, and the Text-marked commit rows at `{G'}:{e'}` AND `{G'}:{e' - 1}` exist with `history_visible == Some(true)` (fix F3, #287; for e' = 1 the second is G''s `history_visible_at_create`; an absent or pruned row, `None` or `false`: `InvalidOperation`). For e' = 0: `prev_group_id` is the channel's Text group at generation g - 1, `prev_epoch <= current_epoch(G)`, the writer device is G''s creator (its `member_added` entry at epoch 0), `history_visible_at_create == Some(true)`, and G's visibility of `prev_epoch` is `Some(true)` (its commit row at that epoch, or G's `history_visible_at_create` when it is 0; fix F3) (else `InvalidOperation`). **DECISION (S4-W0):** the signature (3.14.5) must verify under the writer device's DIRECTORY identity key (`verify_payload`, a garbage filter like 4.3 step 3; members verify against the leaf-bound key, 3.14.7). Then `insert_mls_history_link` (2.8: an identical re-PUT succeeds, `HistoryLinkExists`, the caps). The optional query parameter `?contest=true` (fix F9) only adds the contest AUDIT line and the rate-limited event (3.14.6, 7.5 "S4"); it changes no rule. A closed (superseded) G' still accepts late links |
| History link fetch (`GET /mls/groups/:id/history_links`) | The access of the commit fetch (seated AND ViewChannel, the 6.1 order, the unknown-group answer for a Call group too), the available gate only (a read never needs `history_setting`, so links stored before a flag flip-back stay readable); `before` and `limit` as 2.8. A closed group answers too (the walk crosses bridges into predecessors) |
| Commit submit | Stores `MlsCommit.history_visible` (2.5 "S4") from the AD it already parses. **Rewritten (S4-W2):** the S4-W0 "no new refusal" no longer holds: an Add on a v2 list meets the minimum text protocol, and every Text Add stores `added_protocols` (below; 2.5 "S4") |
| Text group create | Stores `history_visible_at_create` from the bound list for every create (2.5 "S4", fix F3). **As built (S4-W2):** the driver's create transaction stores it (`prepare_text_group`); the route stores nothing. On a v2 list the route meets the minimum text protocol (below; "Text group create (W2 lane B5)" step 8) |
| Join intent (As built, S4-W2) | On a v2 list, the minimum text protocol (below). Stores `MlsJoinIntent.protocol` on every Text intent (2.5 "S4") |
| Welcome fetch (As built, S4-W2) | On a v2 list, the minimum text protocol against the serving commit's `added_protocols` (below) |

Both new routes join the b1 oracle matrix (member, bot, unbound session x flags x {valid,
malformed} body, full JSON compared; 6.1 above).

**History links as built (S4-W2).** The link PUT's order is the row above. Its unnamed
answers: the writer user is not the caller, or `writer_device_id` is not a registered device
of the caller bound to this session, `NotAuthenticated`; a member device with no
`member_added` entry, or whose LATEST entry's epoch is at or after e' (for e' = 0: is not 0),
`InvalidOperation` (never assumed to be an old member); e' past `current_epoch(G')`
`FailedValidation`; any failed holder-chain or visibility rule `InvalidOperation`; a signature
that does not verify under the directory key `FailedValidation`. Then the store's own answers
(2.8). The contest event's rate limit is kept per delta process (a client-claimed hint, never
security-bearing), so each replica may emit one. The fetch defaults `limit` to 200 when it is
absent and clamps it to `5 ..= 200`; its `next_before` is in 7.2 "History links".

**Minimum text protocol (As built, S4-W2; the S4 plan's 2026-11-11 appendix "MINIMUM TEXT
PROTOCOL", rulings R-REJOIN and R-WELCOME, #313).** On a channel whose STORED seat list is
v2, the four routes that can bring a device into a Text group refuse a device whose text
protocol (8.3 "Text protocol") is absent or below `MIN_TEXT_PROTOCOL_V2` (2) with
`ProtectedClientOutdated { min: 2 }` (400, 7.6), before any write. A v1 list is never read
for it. It is unconditional (no flag): an S1-only client gets a clean "update Sloga"
refusal instead of being poisoned by v2 commits it cannot read. `protocol` is CLIENT-CLAIMED
(`DataMlsJoinIntent.protocol`, `DataCreateMlsGroup.protocol`, both `Option<u32>`, serde
default): the floor turns away an honest S1 client and protects nothing against a dishonest
one. Every placement follows the route's access checks, so a non-viewer's answer never
depends on the list's format (the 6.1 invariant).

| Route | Placement and source |
|---|---|
| Join intent (Text) | After the access checks, the gate, the seat and the open check, after `bound_identity` (the session bound to the joining device) and the stored-list check (`InvalidOperation` without one), and BEFORE the signature, which an S1 client fails on a v2 channel: it gets `ProtectedClientOutdated`, not `FailedValidation`. A rejoin intent is floored too (its eviction hands the protocol to the re-Add, R-REJOIN). A Call intent stores `protocol: None` (planner ruling: Text only) |
| Text group create (first or successor) | "Text group create (W2 lane B5)" step 8: right after "a seat list is stored", before the id derivation and the signer check. It covers recovery successors |
| Commit submit, an Add | The LAST validity check before the write, so every earlier answer is unchanged. Each added device's protocol is its stored join intent's, else the group's `rejoin_readd` entry's (R-REJOIN), else `None`; an intent without `protocol` is never topped up from the entry. On a refusal the route re-reads the row at the epoch: a commit that took the epoch meanwhile consumed the intents it added, so the answer is that row's `Lost { winning }`, not `ProtectedClientOutdated`. Not re-checked inside the commit transaction: an intent changes only through the device's own (floored) join intent, an entry only on re-membership, and a v1 -> v2 list change fails the AD hash (3.12.2) |
| Welcome fetch | The last step before serving, after `last_added_at` (the device is still a member whose `member_added.epoch` is that commit's epoch). The commit's `added_protocols` must hold an entry for (caller, `device_id`), and EVERY entry for that pair must be `>= 2` (none, or one without `protocol`, refuses). A missing stored list answers the unknown-group answer (no Welcome; fails closed). Rows written before S4 record nothing and are refused on a v2 channel (v2 was dark before S4, so no live rows exist). The route writes nothing |

**`MlsCommitInfo.created_at` (As built, S4-W3 lane W3-BE; ruling R-W3-4, #324).** The v0
`MlsCommitInfo` (the commit fetch and the `Lost { winning }` body; "Errors" above) gains
`created_at: Option<i64>` as its LAST field: the server's store time of the commit row in
whole milliseconds since the Unix epoch, always a JSON INTEGER in `0 ..= 2^53 - 1`
(truncated from the stored `MlsCommit.created_at`: Mongo keeps milliseconds, the Reference
driver nanoseconds; clamped to the range). Every commit the server serves carries it, Call
commits included (one construction site, `MlsCommit::into_commit_info`); the field is
`Option` with a serde default and omitted when `None` only so a body written before the
field existed still deserializes. No migration: the stored row always had `created_at`.
Its one use is the history walk's cap on a link's
`observed_at` (3.14.7), which is applied only when the field is present. The native reader
(`wire::MlsCommitInfo`, the field last as well) takes an integer or an integral float (a
napi bridge hands a number above `2^32` over as a float, the `issued_at` rule of 8.3) and
REFUSES a negative value, a fraction, a value above `2^53 - 1` and a string; `null` and an
absent field read as none. It is server data, unsigned: a server that lies about it can only
move a value that feeds the grey timing marker (3.9 "S4" step 9), never a red verdict.

### 6.2 Client side (native; W3). The real trust decisions.

| Operation | Rule |
|---|---|
| Admit a device (`_admit`) | The join intent verifies under the pinned slice-5 identity of `(user, device)`; the user is on the **newest verified seat list** (and the bridge has seen them seated per the server); not forced-removed since that list (below); the user's leaf count stays `<= device_cap` of the signed list; total leaves `<= 100` (`TextGroupFull`) |
| Process any commit (W0-fix2) | 3.12.3, in order: read and parse the AD BEFORE decrypting; verify the embedded list under the owner pin; adopt it if newer; only then decrypt; assert the authenticated AD equals the pre-checked bytes. Any failure before decryption is a poisoned epoch and nothing is decrypted |
| Process a commit that adds or removes | Runs AFTER the embedded list has been adopted (3.12.3 step 6). Every added leaf passes the leaf acceptance rule (3.2), its user is on the newest held list, it is not in forced-removal memory, and the per-user `device_cap` and 100-leaf cap hold. The actual adds, removes and committer equal the server-recorded declarations (W0-fix4). A Remove of the owner's pinned signing device is accepted only with a verified rejoin intent from that device in `rejoin_intents` (W0-fix4). A failure takes the **poisoned-epoch / successor path** (loud), NOT a per-device rejoin (**DECISION (W0-fix3)**) |
| Process a Welcome (`_process`) | Outstanding join intent for this group (else `MlsUnsolicitedWelcome`); group id equals `group_id(intended channel, generation)` for the generation recorded with the join intent (`ChannelMismatch`); every leaf verified; the newest list's signer holds a leaf (4.4 step 5; else `SignerLeafMissing`, resecuring, retry the join, W0-fix4). A leaf user absent from the newest held list does NOT refuse the Welcome (W0-fix3): verdict `roster_mismatch`, shield `resecuring` for 60 s, then `unverified` (3.12.3 "Welcome during a pending unseat") |
| Remove (`_remove`) | No seat-list signature needed. The bridge only stages Removes the 6.1 Remove rule allows from this device: its own user's OTHER devices (never itself; OpenMLS refuses self-removal), `pending_removals` users, revoked devices, (owner device only) off-list users, and devices with a verified outstanding rejoin intent. **It never stages a Remove of the owner's pinned signing device except in the rejoin case** (W0-fix4). Native refuses a forbidden target with `NotOwner`. **(W2c, #169; W3 D26)** S1 native does not stage a revoked-ONLY Remove (a device covered by no case but "revoked"): the DS still allows that case (3.12.2 rule 4), but no S1 client builds it until S2's signed revocation (R23) |
| Forced-removal memory (REWRITTEN in W2c, #169; mirrors W3 D26) | Native records `(channel, user, list_version)` in `mls_text_forced_removals` ONLY for a Remove that meets ALL of: (1) the removed user is ON the newest verified list (an off-list user needs no memory: the list already refuses them); (2) it removes that user's LAST leaf in the group (a user who keeps another device was not forced out); (3) it is NOT a rejoin-case Remove justified by a verified rejoin intent from that device (3.12.3 step 6; the device rejoins next, 6.3 "Owner signing device rejoin", so memory there would refuse the very rejoin the flow needs); (4) it is NOT an own-user Remove (a device of the committer's own user, e.g. 6.3 handover step 6). Such a user is not re-admitted until a list with a **higher** version includes them, and a visible marker is shown (9.3). Native IGNORES the server's advisory `removed_reasons` (6.1) for this decision in S1: it decides from the commit it verified and the list it holds (fail closed: no server hint widens or narrows it). A `revoked` hint earns no exemption and no memory of its own: native records nothing on the strength of "revoked" until S2 adds a signed revocation (S1 native never stages a revoked-only Remove; `e2ee_text_remove` drops `revoked_devices`, W3 D26). This replaces the W0 wording "any Remove of a user still on the list", which contradicted 6.3 (an owner-device rejoin Remove would have barred the owner's own device from re-admission). **Server half (W2 audit C1, #179):** a server-forced release does not edit the signed list, so the newest list can still name the removed user; the DS now refuses a NEW list that still names a user whose seat the server released (`SeatListNamesRemovedUsers`, 4.3 step 4b), so the owner's own client cannot re-seat them silently either. The owner first lands a list without them; seating them again is a later growth add, whose native dialog is the owner's explicit decision. Native's memory rule is unchanged: such a later list has a higher version and names the user, so it clears the memory |
| Encrypt | 3.8: refused on any roster member off the newest list or locally removed (`RosterMismatch`), owner pin changed, not seated, Update ceiling |
| Decrypt | 3.9 |
| Call commands | `mls_call_*` / `e2ee_call_*` refuse text group ids (`WrongGroupKind`); text commands refuse call ids |

**S2 changes to the native rules (S2-W0, #198, #199, #200).**

| Operation | S2 rule |
|---|---|
| Admit (`_admit`) | The join intent verifies over the Text join payload when it carries `generation` and `issued_at` (3.13). When pending devices must go first, the bridge commits them with `_remove` and then calls `_admit`: two commits, no new argument (#230). The per-user cap counts EVERY leaf of the user in the post-commit roster (after the commit's removes), with no exclusion, as the commit transaction and every receiver do (#212). **Staging only (#214):** this device does not stage a re-Add citing a join intent whose `issued_at` is older than the `issued_at` of the join intent that device's latest Add consumed (the same remote clock, never a local time; native records it from the intent it saw, the join-request event or `join_requests`, and the rule does not apply when it never saw that intent; #229). A user in forced-removal memory is admitted only under a higher list version that includes them (unchanged) |
| Remove (`_remove`) | **S2 replaces S1's "no revoked-only Remove" (W3 D26) for pending devices:** any member device may stage a Remove of a device the bridge reports in `pending_device_removals` (new argument `pending_device_targets`, from `GET .../text_group`), mirroring the DS's rule 3a. What native verifies before acting on that server claim: the target is a current leaf of this group, is not this device, and is not the device rule g protects (the newest adopted list's signer, 3.12.3 "S2"). That is all it CAN verify: S2a has no signed revocation. The claim can only make native REMOVE a leaf, never admit one, so the worst a hostile DS gets is the eviction of a live device, which then rejoins (availability, not confidentiality). A revoked-only Remove of a device NOT in `pending_device_removals` stays unstaged, as in S1. **Staging only (#214):** this device does not stage an eviction (a rule-6 Remove) citing a rejoin intent whose `issued_at` is older than the `issued_at` of the join intent that device's latest Add consumed (the same remote clock, never a local time; native records it from the intent it saw, the join-request event or `join_requests`, and the rule does not apply when it never saw that intent; #229); this narrows R14 for staging only and is never a receiver check (3.12.3) |
| Forced-removal memory | **S2 rewrite of W3 D26 (S2-D7, RR#S2-4).** Native still records `(channel, user, list_version)` only when (1) the user is on the newest held list and (2) the commit removes that user's last leaf. Within that, the label now decides: memory is recorded when the server label of any of that user's removed devices in the commit is `pending_removal`, missing, or unknown (a value native does not know, including the `Unknown` catch-all of #219, or a checkable label it finds false, such as `own_user` from another user's committer or `rejoin` without a verified intent), EVEN IF a rejoin intent from that device also verifies. That closes the kicked-user escape (sign a rejoin intent, get removed under `rejoin`, avoid the memory). No memory for a `rejoin` or `own_user` that native verified itself, nor for `pending_device`, `revoked` or `idle`; an `off_list` user already fails (1). Missing or unknown never narrows. Native derives `rejoin` and `own_user` itself and verifies EVERY rejoin intent's signature, not only the owner device's |
| Rule g (protected device) | The signer device of the newest list adopted after 3.12.3 step 3, not the pin's device (S2-D22; the two coincide once the pin moves, 4.4.1 rule 6) |
| Seat-list sign | 4.9 "S2 additions" |

**Why memory now follows the label (DECISION (S2-W0), #199).** D26's local rule would record
memory for a revoked single-device user removed under `pending_device` (on the list, last
leaf, not a rejoin, not own-user), so honest members would refuse that user's next device
until the owner signs a higher list: the plan's finding 3 again, now reachable by any
logout. The plan (S2-D7) therefore records memory ONLY for `pending_removal` (missing and
unknown included). The S2-W0 contract's wording "local rules (1) to (4) otherwise unchanged"
would keep D26's rules (3) and (4) as a second recording path and re-create that case; this
document follows the plan and lists the difference as #210 OPEN item (b). The cost of acting
on a label is R8's (1.3): a hostile server can mislabel a kick to avoid memory, which is no
stronger than never reporting the kick.

**Staging-only `issued_at`, as built (S2-W3, #238).** The record is
`mls_text_admitted_intents` (8.2): `_admit` writes the `issued_at` of the intent its Add
consumes, keyed `(group, user, device)`, in the SAME transaction as the OpenMLS stage (at
stage time, not when the commit wins; the latest Add replaces it). Only this device's own
Adds write it: a join-request event, `join_requests` or another member's Add write nothing,
so "the intent it saw" in the rows above means, natively, the intent this device itself
admitted. An S1 intent (no `issued_at`) writes no record, and with no record the rule does
not apply. The comparison is strict: an `issued_at` EQUAL to the record is allowed, only an
older one is refused. `_admit` and `_remove` refuse it as `ReplayedRejoinIntent`, nothing
staged (for `_remove`, before any target is looked at). A group wipe deletes the group's
records.

**S4 changes to the native rules (S4-W0, S4-D1, S4-D4, S4-D5, #268).**

| Operation | S4 rule |
|---|---|
| Derive (Welcome, `_process`, `_commit_won`, `_group_create`) | also derive and store the history key and the visibility record, in the same SQLite transaction as the epoch key (3.14.1 to 3.14.3) |
| Build a link (`_commit_won`, `_history_link_build`) | DERIVED rows with sealed keys only, the records of BOTH epochs visible (fix F3), never the currently held list; a link over the cap is refused `too_large` (3.14.3, 3.14.5, 3.14.6). As built (S4-W3): also this device's own leaf in the holder roster, else `not_derived`; the committer's link is also built on a `duplicate` `_commit_won` (3.14.6 "As built") |
| Import (`_history_import`) | 3.14.7 and 3.14.8: the level-by-level search over states with probe, anchor and descent evidence, staged then committed, a refusal per candidate (fix rounds 1 and 2); never overwrites a held row. As built (S4-W3): disagreeing rosters are kept as variants and stored as the disputed row's candidates, never merged to their union; at most 3 probes per step (3.14.7 "Merged roster", "Evidence") |
| Derive over an identical link import (As built, S4-W3) | `record_derived_epoch` replaces a `history_link` or `history_link_disputed` row whose keys equal the derived ones by the derived record; any other difference is a fork (3.14.2 "Writes") |
| Decrypt a disputed epoch (As built, S4-W3) | the sender leaf from the recorded roster or any stored candidate roster, never verified; the hard time clause from the first `derived` or `backup` epoch without the leaf (3.9 "S4" steps 5, 8, 9) |
| Membership run and removed self (fix F6, F7) | a Welcome join and a create record `joined_epoch` and CLEAR `removed_self_epoch` in `mls_text_membership` (8.2 "S4"); `_process` of a commit that removes this device records `removed_self_epoch` in the transaction that moves the group to `left`; 3.9 step 4 reads both (S4-D4, S4-PA-21). Never inferred from `left` alone |
| Keys are never deleted | removal, `left`, wipe-and-rejoin and successor creation keep `mls_text_epoch_keys` AND `mls_text_history_keys` (S4-D4; 2.5 "Wipe-and-rejoin" already keeps epoch keys) |
| Seat-list sign / verify | 4.9 "S4" / 4.4.1 "S4" |

### 6.3 Flows

**Protect (owner).** Admin grants the entitlement (7.2). Owner device: `GET .../seats`
(`list: null`); `_seat_list_sign` (version 1, seats = owner plus any initial members; native
dialog if it seats anyone besides the owner); `PUT /channels/:id/protect` with that list
(re-sent with the same bytes per 4.9; any non-429 4xx on a retry is resolved by
read-back);
`GET .../seats` and `_seat_list_verify`, which is when the owner device pins itself (4.9);
`_group_create` (generation 0); `POST /mls/groups` (`kind: Text`, `generation: 0`). Then seat
and admit as below.

**Seat a member.** Owner: `_seat_list_sign` (version n+1, native dialog listing the added
users); `PUT /channels/:id/seats` (re-PUT the same bytes on a lost response, a transport
error, any 5xx or a 429 until a 2xx or another 4xx, 4.9); `GET .../seats`,
catch up to its `as_of_epoch`, then `_seat_list_verify` (the owner's stored version advances
here; 4.4 step 0). The member's device: `GET /channels/:id/seats`; `_seat_list_verify` (pins
the owner on first sight; a joiner has no group state, so no catch-up);
`GET /mls/channels/:id/text_group`; `_join` (with the stated `generation`) and
`POST .../join_intent`. An online member device admits (leaf-index stagger as for calls):
`_admit`, claim, commit Add + Welcome. The commit's `authenticated_data` embeds the
admitter's newest verified list (3.12.1), and the server accepts it only if that is its newest
list (inside the commit transaction). On `ProtectedChannelResecuring { reason: "stale_seat_list" }` the
admitter calls `_commit_lost`, catches up, verifies `GET .../seats` and re-admits. On
`reason: "pending_removal"` it waits for the pending Remove to land (Adds are refused while
any removal is pending, 6.1). Every other member processes the Add in the 3.12.3 order: adopt
the embedded list, then check the added user against it. The member processes the Welcome.

**Owner unseat.** Owner device: `_seat_list_sign` without the user (no dialog: removal only);
`PUT .../seats` (server releases the seat and adds the pending removal, so sends are refused);
`GET .../seats`, catch up to `as_of_epoch`, `_seat_list_verify`; `_remove` for every leaf of
that user (permitted: the user is in `pending_removals`, and also off the newest list with
the owner device committing), embedding the new list (3.12.1); submit the commit; on win the server clears the pending entry. This is one
UI action. Every member adopts the new list from that commit's AD before decrypting it. If the
owner's commit never wins, the owner's shield goes `unverified` (its own `_encrypt` refuses:
the user is off its list). Members learn the new list from the next sequenced commit that
carries it (an honest server only accepts commits carrying its newest list, 6.1) or from the
periodic `GET .../seats` refresh (7.5). From then on their `_encrypt` refuses too, and any
member may commit the Remove. Against a hostile server, see R11.

**Server-forced removal (kick, ban, leave, account deletion).** `Member::remove` and
`clear_memberships` release the user's seat in every protected channel of the affected
server(s) and add a pending removal on each open text group where the user has a device.
These writes are not best-effort: a failure fails the operation (the exact W2 order is
below). Member clients learn of it
from `ProtectedChannelResecuring { reason: "pending_removal" }` on send or from the text-group
state refresh, and any member device commits the Remove (leaf-index stagger, 2 s; permitted
because the user is in `pending_removals`, 6.1 Remove rule).
**S2 (W2 wave audit MAJOR-1).** Every server-forced release (`Member::create`, both
releases of `Member::remove_with_outcome`, both of `User::delete`, and the ban's own
release) sends `ProtectedChannelChanged { scope: ["seats", "text_group"] }` on the channel
topic of each channel it returned, right after that release succeeds and never after a
failed one (7.5). Both scopes, because the release returns one list for its seat releases
and its Text group writes (pending removals, `signer_lost`). These paths record no
`ProtectedSeatRelease` entry: a kick or a ban records only its `MemberKick` or
`MemberBanAdd` entry, and a leave or an account deletion records none.

**Removal order, fail closed (DECISION (W2), #141).** The release
(`release_channel_seats_for_user(user, Some(server), now)`) runs BEFORE the membership
delete, and again after it. `Member::remove`, in order:

1. **first release**, error returned, BEFORE upstream's thread-leave loop
   (`fetch_joined_thread_ids` -> `leave_thread` + `ThreadMemberLeave`), so a failed release
   has no side effect at all: thread memberships intact, no `ThreadMemberLeave`;
2. the thread-leave loop (unchanged);
3. `soft_delete_member`, error returned;
4. **second release**, its result KEPT and not returned yet. It catches a seat claim that
   committed between steps 1 and 3 (the claim's member check, 2.5 "Race closure", saw a
   member then);
5. the existing tail, including `ServerMemberLeave`, ALWAYS runs once step 3 succeeded.
   bonfire's `ServerMemberLeave` handler is the only thing that unsubscribes the removed
   user's live socket from the server's channels and threads, and no retry path would ever
   send it later (a retried kick fails the member lookup);
6. then the second release's error, if any, is returned (500, never "removed").
   **(W2 audit C3, #181)** It is now handed back as a distinguishable outcome:
   `Member::remove_with_outcome` returns `Ok(RemovalOutcome::Removed)` or
   `Ok(RemovalOutcome::ReleasePending(error))` (the membership is gone and
   `ServerMemberLeave` went out, but the second release failed), and `Err` only for a
   removal that did not go through (steps 1 to 3). `Member::remove` keeps its signature
   (`remove_with_outcome(..).await?.into_result()`).

**Callers' follow-ups (W2 audit C3, #181).** Before, a failed second release returned
through the caller's `?`, after the membership was gone, so the caller skipped its own
follow-ups for good (a retry fails the member lookup). Now each caller runs them first:

- **kick** (`member_remove.rs`): `remove_with_outcome(..).await?` (a FIRST-release, thread
  or soft-delete failure still returns at once: the kick did not happen, nothing to record),
  then the audit entry, then the eviction from every call in the server, then
  `removal.into_result()?`;
- **leave** (`server_delete.rs`): the same, with the eviction (whose own failure is
  reported and never fails the leave) before the kept error is returned;
- **ban** (`ban_create.rs`): see "Ban order" below; it also keeps a FIRST-release error,
  because the ban is already durable.

An eviction error in a kick answers that error, and the kept release error is then not in
the response (it was the second release's; the seat shows to the owner as
`seated_without_access`, and a ban or a rejoin releases it).

Consequences, stated so W3 and operators do not misread them:

- **"Never report removed" means the ROUTE RESPONSE.** Clients DO receive
  `ServerMemberLeave` and the kick/ban system message while the seat may still be active
  (a failed step 4). W3 MUST NOT treat `ServerMemberLeave` as proof the seat was released;
  only the seat state (`GET .../seats`, `pending_removals`) says so.
- **A failed second release** leaves the membership gone, the socket unsubscribed, the
  route answering 500, and the seat visible to the owner as `seated_without_access` (6.4).
  The documented repair is a ban: `ban_create` releases unconditionally, with no member
  needed, after the ban is persisted and before the message purge.
  **Ban order (W2 lane B42, #173).** `ban_create.rs`: (1) the rank check, nothing written;
  (2) the ban persisted; (3) the membership removed if the target is a member
  (`Member::remove`, the order above), then, for a ban this request created, the audit log
  entry; (4) ONE top-level, unconditional
  `release_channel_seats_for_user(target, Some(server), now)?` (member or not, scoped by the
  server's entitlements, never by `server.channels`); (5) the eviction from every call in the
  server; (6) the message purge, if asked. The release follows the audit record, so a failed
  release cannot lose the entry (the retry sees no new ban and writes no second entry), and
  precedes the eviction and the purge, so neither failing can skip it. An "already banned"
  retry answers success at step 2 and re-runs steps 3 to 6, which is how a failed release,
  eviction or purge is completed.
  **Amended by the W2 audit C3 (#181).** Step 3's removal error (first release, thread
  loop, soft delete, or `ReleasePending`) and step 4's release error are KEPT
  (`let removed = ...; let released = ...;`), not returned. The order is now: (1) rank
  check; (2) ban persisted; (3) removal, error kept; then the audit entry for a ban this
  request created, whatever the removal answered; (4) the unconditional release, error
  kept; (5) the eviction (`?`: an eviction error answers first, ahead of the kept ones);
  then `removed?; released?;`; (6) the purge. So a failed
  removal or release no longer skips the audit record or the eviction; it still skips the
  purge until the "already banned" retry, which records no second entry. Upstream's
  source-text pins in `ban_create.rs` and `member_remove.rs` were amended minimally to
  match (the REMOVE needle is now the `remove_with_outcome(..)` call; the release is
  `let released = ...;`).
- **A thread-loop failure** (step 2, after the first release landed) leaves the member in
  place but UNSEATED: the seats are released and the pending removals added, the membership
  and the remaining thread rows are kept, and the route answers 5xx. That fails closed (the
  user can no longer send or be added), and a retry is idempotent: the first release finds
  nothing left to release, and the loop resumes on the thread rows that remain (W2a audit,
  #155).
- **A persistent FIRST-release failure** makes the member unkickable and unbannable: a ban
  is persisted but the membership is kept (since #181 the ban's audit entry is recorded
  and the eviction runs anyway). The operator repair is to fix or delete the corrupt row,
  then retry the kick or ban. **(#155)** It blocks JOINS too: `Member::create` runs the same
  release first (below), so the same repair is needed before that user can join. A corrupt
  ENTITLEMENT row of another channel no longer blocks any of these: the release scoped to a
  server reads only the channel ids of that server's entitlements (a `{ channel_id: 1 }`
  projection), never decoding whole entitlement rows (WA#6).
  **Narrowed by the W2 audit C9 (#180).** The W2 text named "an undecodable seat row" as
  the example; that is STALE. The release no longer decodes seat or group documents
  either: Mongo reads only `channel_id` through a projection for each filter (active seats
  of the user; open Text groups holding a device of the user with no pending removal for
  them yet) and writes each with one `update_many` on the same filter, in the same
  snapshot. A seat or group row carrying an unknown or malformed field (a corrupt
  `seated_at`, say) now releases normally. What still fails the release, closed, is a
  matching row whose `channel_id` is not a string (the release can never act on fewer
  rows than match) or a database error.
- **Rejoin.** `Member::create` releases first
  (`release_channel_seats_for_user(user, Some(server), now)`, error returned) BEFORE it
  inserts the membership: a non-member never legitimately holds a seat. Without it, a rejoin
  by invite after a failed second release would quietly hand decryption access back and
  erase the owner's `seated_without_access` signal. A re-invited member is therefore not
  re-seated until the owner re-seats them (confirmed by the user, 2026-10-04).
  **"Re-seats them" means an explicit growth add (W2 audit C1, #179).** The W2 audit found
  the gap in that rule: the release kept the user on the signed list, so the owner's NEXT
  list for any reason (adding Carol) reactivated the rejoined user's seat with no dialog
  naming them. The DS now refuses such a list (`SeatListNamesRemovedUsers`, 4.3 step 4b);
  the owner lands a list without the removed user first, and seating them again is a
  separate growth add (4.9).
- `User::delete` releases before `clear_memberships`. No feature flag gates any removal
  path (7.1). **(#155)** crond's account deletion (`delete_accounts`) isolates each
  account's error (logged and reported to Sentry with ids only; the account is retried on
  the next run), so one account whose release fails no longer blocks the rest of the queue.
  **(W2 lane B46, #173)** Exactly: `delete_accounts_with` isolates every step of each
  account (reading the user, the payments cascade, `User::delete`, marking the account
  deleted). A failing step is logged and reported with the account id only; the account is
  skipped, NOT marked deleted, stays due and is retried from the start next run (every step
  is safe to re-run; a user left partly deleted is finished then); the accounts after it
  still go ahead.
  **(W2 audit C6, C11; #181)** `User::delete` now runs a SECOND release right after
  `clear_memberships` (decision-11 symmetry with `Member::remove`: a seat PUT that landed
  between the first release and `clear_memberships` could have seated the user again). It
  fails closed: the deletion stops with the memberships gone, the account is not marked
  deleted, and crond's next run releases first again. Unlike `Member::remove`'s, its error
  is returned at once (`clear_memberships` sends no leave event that must go out first).
  crond's Sentry report of a skipped account (`capture_message`) now carries the account id
  and the failing step in its message (crond has no Sentry scope API of its own; ids only,
  no account content), so each failing account is its own issue. The hourly retry never
  escalates: an account that keeps failing reports once an hour, indefinitely, with no
  attempt cap and no alert beyond that event; an operator watching Sentry is the backstop.

The owner is never a server-forced-removal target (W0-fix4 correction; the round-3 "owner
account deletion" exception is deleted because it cannot happen). The owner cannot be kicked
from their own server, and `User::delete` deletes every server the user owns BEFORE it calls
`clear_memberships` (`users/model.rs`). Deleting the owner's account therefore cascades as a
SERVER deletion: every protected channel of that server is deleted with its entitlement,
seats, seat list, Text group and commits (7.5 "Delete cascades"). No pending removal of the
owner is ever created.
**S2 (S2-W0):** unchanged in S2a (S2-D43 adds a warning before the deletion, 9.2);
succession is S2b.

**Update.** 3.11.

**Successor (poisoned epoch).** As calls (media plan 1.4), with `kind: Text`, generation
`g + 1` (3.1), created only by the current seat-list signer's device (6.1). Members that detect
the poisoned epoch stay `resecuring` until the owner's device creates the successor; with the
owner's device lost, the channel stays there (R12).
**S2:** the recovery exception (6.1) replaces that freeze for an owner who has any device.

**Every member wiped its state (DECISION (W0-fix5)).** If the group's only member, or every
member, has wiped its local group state, no leaf-holder remains to serve a rejoin (no one can
commit the Remove of a stale leaf, and a device cannot remove itself). The Call path closes
such a group at the join-intent route (`join_intent.rs`, sole-member case). For Text:

- the join-intent route does NOT close the group;
- the owner's signing device, or a chain-verified successor that has signed the current list
  (4.6), creates a SUCCESSOR group (`supersedes` the old one, generation `g + 1`, 6.1), and
  every seated member's device joins it through the normal join path;
- history stays readable from local epoch keys only where a device kept them (R4).

A bridge detects this case when its join intent goes unanswered past the join-retry budget
while `GET .../text_group` shows only stale members. It surfaces `resecuring`, and on the
owner's device it offers "Re-create the protected group". Under R12 (the owner's device lost
and no successor qualified) this is a **freeze**: no successor can be created in S1.
**S2:** the S2-D17d recovery successor (6.3 "Owner signing device lost") ends that freeze
for an owner who has any device.

**Owner moves to a new device (handover; DECISION (W0-fix3)).** Old owner device `K0` (pinned
everywhere), new device `K1` of the SAME user:

1. **K1 joins as an owner-user device.** The owner user is seated, so K1 joins like any
   member device of a seated user (`_join`, join intent, admitted by any member) within the
   enforced `device_cap`. K1 verifies the current list on the way in and pins `K0` on first
   sight. K1 now holds a leaf, which it will need for the signer-leaf check (4.4 step 5).
2. **K0 signs the handover.** `e2ee_text_owner_handover_sign(to = K1)` always shows K0's
   native confirmation naming the target device (4.9). K0 then publishes it: it signs the
   next list `v+1` (same seats; removal-or-equal, so no growth dialog) and PUTs it with
   `handover` attached. The server checks the 4.3 step 8 rules and appends the statement. K0
   reads it back and verifies it.
3. **K1 verifies the chain locally and qualifies.** K1 fetches `GET .../seats`, catches up
   and verifies `v+1` (signed by its pin `K0`; the chain `K0 -> K1` is now stored). Its
   chain walk from `K0` reaches its own key, so it is a chain-verified successor (4.6).
4. **K1 signs the next list.** `_seat_list_sign` accepts "pinned key OR chain-verified
   successor" (8.3). K1 signs `v+2` and PUTs it (the server's `signer == server.owner` holds;
   same user). K1 reads it back.
5. **Members re-pin.** Every member learns `v+2` (from the next commit's AD or `GET`). It is
   newer, signed by K1, and reached forward from the pin `K0` along the stored chain, and K1
   holds a leaf. So the member adopts it and re-pins to `K1` (`source = handover`). No dialog
   is shown to members.
6. **K1 removes K0 (own-user case; DECISION (W0-fix4)).** Once `v+2` is the server's list,
   K0 is no longer the current list signer's device. K1, the committer, then Removes K0 as a
   device of its own user (6.1 Remove rule case 2), embedding `v+2`. A device can never
   remove itself (OpenMLS `CannotRemoveSelf`), so K0 does not. Alternatively K0 simply stays
   a member device. From then on K1 is the owner device: it creates successors and commits
   owner Removes.

**Owner signing device rejoin (DECISION (W0-fix4)).** If the owner's signing device `K0` wipes
its local group state (crash, rejoin-fresh), its stale leaf can only be removed by ANOTHER
member, because self-removal is impossible:

1. K0 signs a rejoin intent (the normal join intent; `join_intent.rs` flags it `rejoin`
   because `(user, K0)` is already a member).

   **Eviction-loop guard (DECISION (W0-fix6), liveness only):**
   - a device NEVER sends a join (or rejoin) intent while native says it holds a leaf in
     the group's current epoch (`e2ee_text_state.state == "active"`); `_join` refuses in
     that state;
   - the bridge CANCELS all pending join retries the moment a Welcome for that group is
     processed.

   Otherwise a retry fired just after a re-Add could hand some member a fresh rule-6 intent
   and evict the device again.
2. A member device verifies the intent against its pinned identity for K0, then commits the
   Remove of K0's stale leaf. That is allowed by 6.1 Remove rule case 6, and the DS copies
   the intent into the commit's `rejoin_intents`.
3. Every receiver accepts that Remove of the owner's pinned device only because it verifies
   the copied intent (3.12.3 step 6).
4. K0's next intent is admitted normally (the owner user is seated), and K0 holds a fresh
   leaf.

The current list, signed by K0, stays valid throughout: equal-version lists are never
leaf-checked (4.4 step 5). A joiner whose Welcome lands while K0 is out sees
`SignerLeafMissing` and retries (4.4 step 5).

**Owner device loss.** Seat changes freeze (R12). Nothing in S1 can re-pin members to a new
owner device unless the old device ran steps 2 to 3 of the handover above before it was
lost. The lost device's leaf is never removed: the DS refuses every Remove of the current
list signer's device except the rejoin case (6.1), and a lost device never sends a rejoin
intent.
**S2 replaces this paragraph in S2a** (6.3 "Owner signing device lost", below).

**Server ownership transfer.** Refused while the server has any protected channel (7.4), so
`server.owner` and the pinned owner cannot drift apart in S1, except through the R16 race
(a transfer landing on a stale read right after protect), which fails closed and loud.

**S2 flows (S2-W0).** S2a unless marked.

**Reconciler (S2-D9 to S2-D16; #201).** One predicate,
`protected_access::seat_holder_lacks_access(user, member, channel, server)` (NEW
`crates/core/database/src/util/protected_access.rs`): true for a non-member, a missing user,
a bot, a privileged (staff) account, or no ViewChannel. Suspended or disabled accounts are
NOT in it (R17). `GET .../seats` computes `seated_without_access` from it, so the owner UI
and the reconciler agree on every holder except the list signer user, whom the reconciler
keeps (below, #222). Because the predicate counts bots and staff, a bot or staff holder is
flagged too, which S1's ViewChannel-only flag never did (6.4).
- `reconcile_channel(channel)` releases every active seat whose holder lacks access through
  the per-channel CAS release
  `release_channel_seat(channel_id, user_id, expected_seated_at, cause, now) -> Result<bool>`
  (both drivers; cause `AccessLost`). Mongo claims the open Text group first, then updates
  the seat filtered on `{ _id, released_at: null, seated_at: expected }` (setting
  `released_at`, `release_cause` and `cooldown_until = now + 14 d` unless 2.3's no-cooldown
  rule applies) and `$push`es a pending removal when the user has a member device and none
  is pending (never for the list signer: `signer_lost` instead, S2-D15). Reference takes
  `channel_seats` then `mls_groups`, a suffix of the 2.5 (d) order. The `seated_at` CAS
  stops a stale reconcile from undoing an owner re-seat. `reconcile_server` and
  `reconcile_member_in_server` iterate it.
- **Hooks (S2-D11)** run unconditionally (so retrying the same edit repairs a failed
  reconcile), after the write and its audit entry and BEFORE the existing voice sync. The
  reconcile result is KEPT (a failure is logged at once) and the voice sync always runs;
  then the route answers the reconcile's error, unchanged, after the voice sync (in practice
  500). A failing voice sync answers first, and the reconcile error stays in the log. A
  channel or server row the reconcile cannot find (deleted under the pass, or a legacy row)
  is nothing to reconcile, logged at `warn`, so a successful permission edit never answers
  404 for it (W2 wave audit MINOR-1). The permission write is never undone: the
  `Member::remove` kept-second-release shape. Routes:
  `servers/member_edit.rs` (roles change; that member); `servers/permissions_set.rs`,
  `servers/permissions_set_default.rs`, `roles_delete.rs`, `roles_edit_positions.rs` (the
  server); `channels/permissions_set.rs`, `channels/permissions_set_default.rs`, and
  `channel_edit.rs` with `remove: DefaultPermissions` (that channel). The upstream
  source-text pins in `roles_edit_positions.rs`, `permissions_set_default.rs` and
  `permissions_set.rs` are edited with stated reasons, each with a mutation proving it still
  bites. A timeout never loses ViewChannel (`ALLOW_IN_TIMEOUT` includes it), so there is no
  timeout hook; a test pins that.
- **Race closure (S2-D12).** `seats_put.rs` and `channel_protect.rs` run `reconcile_channel`
  with fresh reads AFTER their claim commits (write W then hook H; claim C then recheck R;
  every order ends reconciled). Permissions are not evaluated inside the transaction, which
  would contend with every send and role edit inside the 10 s retry budget.
- **Sweep (S2-D14).** NEW crond task `tasks/protected_access_sweep.rs` (registered like
  `afk_sweep.rs`, with the `include_str!("../main.rs")` pin) pages
  `fetch_channels_with_active_seats(after: Option<String>, limit: i64) -> Result<Vec<String>>`
  and runs `reconcile_channel` every `reconcile_sweep_secs` (300; `0` disables the sweep,
  the hooks still run). It runs regardless of both feature flags and of the entitlement
  state (removal always works; S5's growth predicates never gate it) and is idempotent
  across replicas (the CAS, and "already pending"). While `formats_v2` is on (#219), it
  also queues a pending device removal for every Text member device whose identity row is
  absent, whose bound session no longer exists, or which a newer identity on the same
  session superseded: the repair path of "Device revocation" below (RR#S2-9). The repair
  reaches the open Text group of each channel the sweep pages, i.e. each channel with an
  active seat. That covers every live channel: the list signer is always seated and the
  reconciler never releases them (#222; W2 wave audit ruling 5).
- **The reconciler never releases the current list signer user (fix round, #222).** A
  privileged owner (the staff flag set after protect) would match the predicate, and
  releasing the signer would wedge the channel; the reconciler skips that seat and logs and
  reports it (ids only, on every pass that finds it, the sweep included). `GET .../seats`
  still shows that seat to the owner as `seated_without_access` (owner only); the owner UI
  must not offer to unseat the signer (W2 wave audit ruling 10).
- **Regaining access never re-seats (S2-D16).** The user stays released; re-seating is an
  owner growth add (4.9).
- Every release with a non-empty result emits `ProtectedChannelChanged` (7.5) and records
  `ProtectedSeatRelease { channel, user, cause }`. Both live inside `reconcile_*`, so every
  caller emits the same: one entry per release that landed, and ONE event per channel with
  `scope: ["seats"]`, also when the release queued a pending removal on the open Text group
  (as the seat PUT's event does, 4.3). The entry's `cause` is the reason the seat was
  released for, `access_lost`, never `device_never_joined`, even when the row stored that
  (2.3: the stored value only says the slot freed at once) (W2 wave audit ruling 12).
- Role editors get copy only (the spec rule "a role that opens a protected channel uses a
  slot" is superseded by explicit seating): "makes them eligible; the owner seats them", and
  a generic warning before role or permission edits in a server with protected channels
  (9.2).

**Device revocation (S2-D17a, S2-D17c; #202).** While `formats_v2` is on (#219; with it off
revocation stays as in S1 and R23 stays open), `E2EEIdentity::revoke_device` (also behind
logout, session revocation, `DELETE /e2ee/keys/:id` and every path through
`Account::disable`) becomes, in order: (1)
`add_pending_device_removal(user_id, device_id, now) -> Result<Vec<String>>` (both drivers;
it claims the Text groups holding the device first, adds a `pending_device_removals` entry
in each, and for the device that signed a channel's current list sets that group's
`signer_lost` instead, S2-D15, reading that signer inside the same claimed transaction,
#222); (2) `delete_e2ee_device` and the KeyPackage delete, unchanged; (3) the pending pass
AGAIN (idempotent; it catches a Text commit that added the device between the first pass and
the delete); then the `E2EEDeviceDelete` broadcast and `ProtectedChannelChanged` for each
returned channel. A failed pending pass fails the revocation closed for the route.
`Session::delete` and `delete_all_sessions` delete the session BEFORE revoking, so a failure
there leaves an identity bound to a dead session: the sweep above repairs it.
**Disable and suspend order (W2 wave audit MAJOR-2).** `Account::disable` stores
`disabled` FIRST, then `delete_all_sessions` deletes every session and revokes EVERY device
(each one is attempted even after another fails, and each failure is logged), sends
`DeleteAllSessions`, and returns the first error. A device whose pending pass failed stays
intact (identity and leaf), bound to a dead session, and the sweep's repair queues it while
`formats_v2` is on. `User::suspend` stores the suspension (`SuspendedUntil`) BEFORE it
disables the account, so a failed revocation answers its error with the user already
suspended and disabled, never logged out and free to sign straight back in.
`Account::schedule_deletion` goes through `disable` too, so a failed revocation there answers
its error with the deletion already scheduled. The commit
transaction refuses an Add whose identity is absent and claims the identity of every added
device (6.1), so every ordering of a revocation and an Add ends with no member or a pending
entry. On `E2EEDeviceDelete` for one of its OWN devices, each of the user's other active
devices removes it too (rule 2; no server label needed).

**Owner signing device lost: `signer_lost` and recovery (S2-D17d, S2-D22; #197, #198).** S2
replaces "Owner device loss" above for S2a.

1. The owner logs out of, revokes, or loses through suspension the device that signed the
   current list. The revocation's pending pass sets
   `MlsGroup.signer_lost { user_id, device_id, cause: device_revoked, at }` on that
   channel's open Text group instead of queuing the device (S2-D15), and logs and reports it
   (ids only). Every successor created while it is set carries it over (#213).
2. Sends pause (`owner_device_lost`, 6.1). Members see the amber "owner device lost" state
   with copy (9.2), never silence; when the owner's ACCOUNT is suspended, deleted or banned
   the copy is "The owner's account is unavailable" (R28), derived at read time from the
   account flags (only `device_revoked` is stored, #222).
3. The owner's replacement device joins if it can: Adds of the signer USER's devices stay
   allowed and its join intent and KeyPackage claim pass the recovery gate (S2-D32), but the
   lost device's leaf still counts toward the cap (#212). Recovery never depends on another
   member being online (RR#S2-1): if nobody admits it (a solo owner, the normal state after
   S4's owner-only genesis; every member offline), or the Add would exceed the cap (cap 1,
   say), it recovers through successor generation `g + 1` in steps 4 and 5.
4. That device FIRST signs the recovery list (`_seat_list_sign(recovery: true)`, 4.9): the
   native dialog "Take over signing #channel on this device" runs before anything is created
   (#213). The list carries an authority of a higher version whose `owner_devices` omits the
   lost device. Then, if it holds no leaf, it creates successor `g + 1` (the 6.1 recovery
   exception, keyed on `signer_lost` OR on the stored signer device having no registered
   identity), where it holds the only leaf; the successor carries `signer_lost` over.
5. It PUTs the list. 4.3 step 5b passes (it holds a leaf in the open group). The write
   clears `signer_lost`. If the lost device still holds a leaf in the open group (no
   successor was needed), it is added to `pending_device_removals` and rule 3a removes it;
   in a recovery successor it holds no leaf, so nothing is queued (4.3 step 7, #224) and the
   channel sends and admits members at once.
6. Members adopt the list. When it is signed by an `owner_devices` member of an authority
   they hold, there is no dialog (4.4.1); a new device (the single-device case) gets the S1
   same-user owner-change confirmation (4.7). Members reach a recovery successor through
   `as_of_group_id` and the normal join path.

**A replacement device that dies between the successor create and the PUT strands nothing
(#213):** the successor still carries `signer_lost` and the stored list's signer device
still has no registered identity, so any device of the owner user (the same one after a
restart, or another) repeats steps 4 and 5, creating `g + 2` if it cannot join `g + 1`. The
lost device and the dead replacement hold no leaf in `g + 2`, so its recovery list queues
neither, and the channel resumes (#224).

Tests: a solo owner, cap = 1, and Grace each recover; a replacement device killed between
the create and the PUT, after which another owner device recovers. An owner with several
listed devices simply signs from another one (no successor needed while members are online).

**Async Text join (S2-D28; #203).** `GET .../text_group` gains
`join_requests: [{ user_id, device_id, generation, key_package_ref, signature, issued_at, created_at, rejoin }]`:
the stored intents of seated users that are newer than that device's `member_added.at`,
returned to SEATED callers only (absent for an unseated viewer, as it is when there are
none; `generation` and `issued_at` are absent on a v1 intent). Members admit on channel
open, on the 60 s refresh and on reconnect (leaf-index stagger), as well as on the live
event. A Text intent stays outstanding 24 h (`text_rejoin_window_secs`, route and driver;
Call stays 30 s); the native Text intent lifetime (W3 D22) goes from 1 h to 24 h. The joiner
re-broadcasts with backoff (from 10 s, doubling, capped at 15 min) instead of 3 retries; its
shield stays `resecuring` "Waiting for a member to come online" (9.1). Red (9.1 step 6d)
only on a verified failure, never on silence.

**Stored Welcome and refetch (S2-D29; #203).** Every Text commit with `added` stores its
Welcome on the commit row (2.5). `deliver()` exempts `mls_welcome` envelopes from the queue
DEPTH limit (the bytes limit stays) and logs every skipped envelope at `warn`. The bridge:
once `member_added` lists this device at an epoch after its intent and no Welcome arrived
within 20 s, it fetches `GET /mls/groups/:id/welcome?device_id=` (7.2); on the unknown-group
answer it sends a rejoin intent. A spike comes first (O-12): OpenMLS must keep the
KeyPackage private key long enough to process a Welcome up to 24 h late.

**Catch-up pager (S2-D30; #203).** NEW node-testable `textCatchUpPolicy.ts` (bridge): page
from `from_epoch = held + 1` up to `current_epoch`; every page must be contiguous (its first
row is the requested epoch, with no holes), else `catch_up_failed`, then `_mark_left`, then
the join path. An empty page while `current_epoch > held` is a gap too. `MlsEpochGap` runs
the same pager. `IdentityPinRequired`: pin from the signed device listing, then retry once
(W3 D5). A seat refresh catches up to `as_of_epoch` first (4.4 step 0, W3 D14). On a
successor: catch up the old group to its last stored epoch, then join the new one.

**`CatchUpLeafUnresolvable` (S2-D31; #203).** A leaf failure on a commit BEHIND the server
tip whose only cause is an unpinned or revoked identity returns native
`CatchUpLeafUnresolvable { group_id, epoch }` (8.4); the bridge calls
`_mark_left(catch_up_failed)` and rejoins, never poisoned (W3 D12 refuses `_mark_left` on a
poisoned group, so poisoning over a harmless history would brick the device). A key that
exists but mismatches stays poisoned. The rejoin Welcome re-verifies every current leaf.
**As built (S2-W3, #238).** Native cannot know the server tip by itself, so `_process`
takes `catch_up_tip: Option<i64>` (8.3): the server's current epoch while the bridge pages
through history, `None` for a live envelope (the S1 poisoned path). A commit is behind the
tip only when its epoch is below `catch_up_tip`. A bridge that lies there can only turn a
poisoned epoch into left plus rejoin, whose Welcome re-verifies every leaf. "Unresolvable"
means the added leaf's device is revoked, or still unpinned after its one pin retry (W3
D5). The rule covers LEAVES only: the signer of a newer list embedded in the commit's AD
(3.12.3 step 3) keeps the S1 handling even behind the tip, so an unpinned signer is retried
once and then poisoned as `BadSig`, and a revoked or re-keyed signer device is `BadSig`
and poisoned at once (W3 wave audit item (b), accepted).
**Late Welcome, as built (S2-D28, #238).** The Text join intent window is native's own
24 h constant (the boundary is inclusive; one millisecond past it a Welcome is
`MlsUnsolicitedWelcome` with nothing written); the call plane keeps its 1 h. A test
processes a Welcome 23 h 59 m after `_join` and joins. Those tests pass the clock in, so
they prove native's window; that OpenMLS keeps the KeyPackage private key for a real 24 h
(the O-12 spike above) is not proven by them.

**Recovery gates (S2-D32; #203).** Recovery operations pass under the available gate
(`e2ee_enabled`) plus the entitlement's `allows_text_traffic()` (S5's predicate: `Active` or
`Grace`; before S5 lands, `Active`), with NO growth flag: a rejoin intent (the device is
already a member); the re-Add of a device whose rule-6 eviction is recorded in
`rejoin_readd` (written by the eviction, consumed by the re-Add) and its KeyPackage claim; a
successor create when the channel already has a Text group; following a successor (second
fix round, #226): the join intent, the KeyPackage claim and the Add of a device that held a
leaf in the PREDECESSOR generation (the server finds it as the channel's closed Text group
at the open group's generation - 1, which the create's `supersedes` named, and checks its
member list), for recovery successors, poisoned-epoch successors and the v1-to-v2
supersession of #223 alike (OWED: not built in S2a; such a device is treated as a new one,
so it fails closed with the growth flag off; W2 wave audit MINOR-3); and, while
`signer_lost` is set or the stored list's signer device has no registered identity (#213),
the signer user's replacement device's join intent and KeyPackage claim (RR#S2-1).
**Gating tiers (aligned with S5 plan section 7; fix round, #220):** a NEW SEAT (the seat
claims of a seat PUT and of protect) needs the growth flag and `allows_new_seats()` (Active
only); a NEW DEVICE of a seated member (its join intent, its
KeyPackage claim and its Add) and a first Text group create need the growth flag and
`allows_text_traffic()` (Active or Grace); RECOVERY needs the available gate and
`allows_text_traffic()` and no growth flag. Before S5 lands both predicates are `Active`.
**S2 replaces** 7.1's consequence that "with the flag off, every Add is refused, including
the re-admission of a member device that desynced": recovery Adds pass with the growth flag
off (O-16). The predicate names are coordinated with S5. A MISSING entitlement row refuses
every KeyPackage claim and every Add, recovery included; at the S5b merge S5b's
pass-on-missing in `key_packages_claim` is dropped and its test rewritten (W2 wave audit
ruling 11).
**`rejoin_readd` lifetime (W2 wave audit MINOR-2).** Entries are never pruned today. The
list is bounded (one entry per device, and a successor create empties it), but an evicted
device that stays seated, viewing and registered keeps its recovery re-Add, a bypass of the
growth flag, indefinitely (the commit transaction still re-checks everything else). Pruning
on identity revocation or seat release, with a TTL of the Text rejoin window, is owed before
the `formats_v2` flip.

**Generations (S2-D33; #204).** The cap is 65535 on both sides (3.1, 3.1.1); `GET .../seats`
gains `as_of_generation`, and W3 D14 checks a stated generation by recomputing its id, never
by scanning. Successor creates are rate-limited (6.1). S1 clients refuse `g >= 64` loudly
(`ChannelMismatch`).

**Removal events and duty (S2-D18, S2-D19; #205).** `ProtectedChannelChanged { id, scope }`
(7.5) reaches viewers after every change of seats or pending entries. Any device holding an
active leaf runs the removal duty on the event even if the channel is not open (stagger: the
signer device at 0 s, the others at `leaf_index x 2 s`): it fetches `GET .../text_group` and
commits the Removes that rules 3 and 3a allow. The server NEVER clears a pending entry on a
timer. After 10 minutes the owner UI shows "Removal waiting" with "Finish now"; on a
poisoned group it points to "Re-create the protected group" (9.2).

**Removal reasons (S2-D20; #205).** New error `RemovalReasonRequired` (400) from the seam
`refuse_removal_without_reason(db, server_id, reason)` (`member_remove.rs`, shared with
`ban_create.rs`). The S2 rule: EVERY kick and ban in a server with at least one protected
channel (a channel of the server's entitlements that carries the `protected` flag), and
every seat PUT that releases someone (4.3 step 4d). A reason that is empty after
sanitizing, or only whitespace, counts as none. The seam takes no target: keying it on
"the target holds a seat" would tell a KickMembers moderator who cannot view the channel
whether the target is seated (O-2). Kick: after the rank check, before `remove`; the reason
is the `X-Audit-Log-Reason` header. Ban: after the rank check, BEFORE `ServerBan::create`
(coordinated with B42's source-text tests), and only for a ban this request creates (an
"already banned" retry writes nothing and needs no reason); the reason checked is the
request BODY reason, sanitized as a header reason is, which is the reason the
`MemberBanAdd` entry records (plan audit M4: a ban reason may run to 1024 characters, past
the header's 512). New audit actions
`ProtectedSeatsUpdate { channel, released, seated, reason }` and
`ProtectedSeatRelease { channel, user, cause }` (`#[serde(other)] Unknown` keeps a rollback
safe). **Audit visibility (fix round, #221):** both actions name a protected channel and its
seat holders, so `servers/audit_log_fetch.rs` returns a `ProtectedSeatsUpdate` or
`ProtectedSeatRelease` entry only to a reader who has ViewChannel on that entry's channel;
a reader with ViewAuditLog but without ViewChannel never sees it. **(S2-W2)** The route
filters inside its fetch loop, BEFORE it collects the page's `users`, so a hidden entry
contributes neither its actor nor its target. An entry with no channel, a channel that no
longer exists or a channel of another server is hidden from every reader, the owner
included (fail closed). Hidden entries are replaced from older ones: the route reads up to
10 further batches of 100 entries to fill the page. Accepted residuals: a run of more than
about 1000 hidden entries ends the page early; the response time leaks a rough count of
hidden entries; an `Unknown` entry (written by a newer build) is not filtered. Copy never
reveals contribution data. Role-edit releases bypass the rule (R26).

**Account deletion and leave (S2-D43).** Server behavior is unchanged in S2a: deleting the
owner's account deletes their servers (above), and the client warns first (9.2). [S2b]
succession and "Leave and hand over" (S2-D23), cross-user handover (S2-D4) and ownership
transfer (S2-D25) are specified by the plan, not here.

**S4 flows (S4-W0, #269).** S4a unless marked.

**Protect an existing channel (S4-D11 to S4-D13, S4-D18, S4-D19; S4-PA-19).** Who: the server
OWNER (the hard check of 7.2; a privileged owner is refused as in S1) with an `Active`
entitlement (S5 `allows_new_seats()`). The owner's device:

1. **Preflight (DECISION (S4-W0): client-side, over existing reads).** It lists the threads
   ("Delete N threads first", O-11; the server still refuses a channel with threads), the
   webhooks (shown as becoming inactive), the server's system-message channel when it is this
   channel ("Choose another system-message channel first": joins would otherwise stop posting
   silently, `server_members/model.rs` swallows the error), pending scheduled messages (will
   be cancelled), open polls and softres sheets (will be closed), and offers the wipe.
2. `GET .../seats` (`list: null`) and `GET /channels/:id/messages?limit=1&sort=Latest` (B; an
   empty channel has no B and takes the S1 flow above).
3. If the owner chose to delete the earlier messages: the native wipe dialog in step 4 grants
   the short-lived consent (4.9 "S4").
4. `_seat_list_sign`: genesis, `history_boundary: B`, `pre_history`, seats = the owner only.
5. `PUT /channels/:id/protect` with `wipe_history` matching the signed line. On
   `ProtectHistoryMoved`, back to step 2 (at most 5 attempts in all; every signed genesis kept,
   4.9 "S4").
6. Read back, `_seat_list_verify` (the self-pin, 4.5), `_group_create` (generation 0),
   `POST /mls/groups`.
7. Seat members with ordinary seat PUTs (the growth dialog, 4.9).

The server, after the protect transaction commits: the S1/S2 post-commit steps, the
carried-over actions of 7.4 "S4" (cancel scheduled messages, close polls and softres sheets),
the `ChannelUpdate` carrying `protected` and `protected_history`, the `ChannelProtect` audit
entry (7.5 "S4") and, for a wiped genesis, the `history_wipes` job.

**History walk (S4-D1, S4-D8, S4-D9).** 3.14.8. The same walk fills the gap of a device that
rejoined after its commits were pruned (R9) or restored from a backup (R4, 8.5), anchored at
both ends (3.14.7 "Anchor").

**Writer duty (S4-D1).** 3.14.6. It also runs on the event-driven path of "Removal events and
duty" above: a device holding an active leaf runs it even when the channel is not open.

**Opt-in wipe later (S4-D20 to S4-D23).** The owner's device signs the next version, identical
except `pre_history:wiped` (the native wipe dialog, 4.9 "S4"; nothing else may change in that
list, 4.3 "S4"); `POST /channels/:id/history_wipe` with it, re-sent with the same bytes per
4.9; read back and verify. Every client purges its cached plaintext rows at or below B on the
`ChannelUpdate` (7.5 "S4"), never encrypted rows.

**History setting.** The owner flips `history` in the channel settings page with an ordinary
seat-list PUT (hidden -> visible behind the growth dialog, 4.9), then commits a self-Update at
once (3.14.3, #309).

### 6.4 Permission loss (not handled in S1)

A seated member who loses ViewChannel keeps their seat and their leaves and still receives
new epochs. S1 mitigation only: `GET /channels/:id/seats` returns `seated_without_access: true`
for them (owner caller) and the owner's seat UI highlights them for unseating. The reconciler
is S2. This is why the HOLD in 1.1 exists.

**S2 replaces 6.4 (S2-W0, #201).** The reconciler (6.3 "Reconciler") releases the seat of a
seated member who loses ViewChannel (or who is a non-member, a missing user, a bot or a
staff account) within the request on every hook route, or within `reconcile_sweep_secs`
through the sweep, and queues a pending removal for their devices; any member then removes
their leaves. `seated_without_access` stays in `GET .../seats` (owner only) and reads the
same predicate; in S2 it is a transient state between a permission change and its reconcile,
not a standing one.

---

## 7. API (W2)

### 7.1 Feature flag and gates

```toml
[features.protected_channels]
enabled = false              # master switch for growth (grants, protect, seating, adds)
default_device_cap = 5       # 0 = unlimited (still bounded by 100 leaves)
commit_retention_days = 30   # crond prunes Text commits older than this; 0 = never prune
```

**DECISION (W1.5):** `commit_retention_days = 0` disables pruning (Text commits are kept
forever); crond skips `prune_mls_text_commits` entirely rather than using a cutoff of
`now - 0`, which would delete every commit (R9, 2.5).

Config struct `ProtectedChannelFeatures` (copy the `BoostFeatures` pattern: `#[serde(default)]`
fields, `impl Default`, documented block in `Revolt.toml`). Advertised in `routes/root.rs` as
`protected_channels: { enabled, default_device_cap }`, where `enabled` is the EFFECTIVE value
`e2ee_enabled && protected_channels.enabled` (W2, #133).

Gates (**kind-aware**; the media gate body is unchanged and stays pinned by `flag_delegation`):

- Call-kind MLS routes: `require_media_e2ee_enabled()` (unchanged).
- Text **growth** operations: `require_protected_growth()` =
  `e2ee_enabled && protected_channels.enabled`.
- Text **maintenance** operations: `require_protected_available()` = `e2ee_enabled`. This
  includes the encrypted send: **an encrypted send while `e2ee_enabled = false` is refused
  with `FeatureDisabled { feature: "e2ee" }`** (**DECISION (W0-fix)**). It is **the first
  check inside the handler, after the request guards and JSON parsing** (Rocket's `Json`
  guard parses the body before the handler runs). That includes the existing channel
  permission checks it follows, and it comes before any protected-send validation of the
  parsed body (7.3 step 0; **DECISION (W0-fix3)**, reworded from round 2's "before any body
  processing", which Rocket cannot do; one order for both sections). Plaintext stays refused
  on the protected channel either way.
  **DECISION (W0):** the text plane needs the E2EE identity directory, so `e2ee_enabled = false`
  stops it entirely (the global E2EE kill switch); `protected_channels.enabled = false` only
  stops growth.
- KeyPackage publish (shared directory): `e2ee_enabled && (media_e2ee_enabled || protected_channels.enabled)`.

**Gate functions (DECISION (W2), #133).**

- `require_protected_available()` = `e2ee_enabled`, else `FeatureDisabled { feature: "e2ee" }`.
- `require_protected_growth()` = available AND `protected_channels.enabled`, else
  `FeatureDisabled { feature: "protected_channels" }`.
- `dispatch_group(db, group_id)` fetches the group: a Call or unknown group gets
  `require_media_e2ee_enabled` and returns `CallOrUnknown`; a Text group returns `Text`
  with NO gate applied; any other read error runs the media gate first, then is returned
  (6.1 step 1).
- `require_mls_caller(db, user, session)`: not a bot, then a bound session. The ONE source
  site of those errors on every unknown-group answer, and the caller check of the Text
  branch (6.1 step 4) (#156).
- `as_unknown_group(db, user, session)`: `require_media_e2ee_enabled`, then
  `require_mls_caller`, then `NotFound` (one source site). It is the answer for an unknown
  group id, and for a Text group whose channel is missing or that the caller cannot view,
  for every caller class (6.1 invariant, steps 1 to 3) (#156). It runs no request
  validation (#157).
- Route request validation runs ONLY inside a branch (#157): a Call group at its existing
  position; a Text group right after `require_mls_caller` and before the Text gate (6.1
  step 5); an unknown id never. Never between `dispatch_group` and the branch, never before
  `dispatch_group` (6.1 "Where request validation goes").
- `require_text_gate(TextGate::Available | TextGate::Growth)`: the Text gate, called only
  after the channel fetch, ViewChannel, the caller checks and request validation (6.1
  step 6).
- (W2a's `require_gate_for_group`, which gated Text before access, is replaced, #155; the
  #155 `as_unknown_group()` without caller checks is replaced, #156.)
- `require_media_e2ee_enabled` stays byte-identical.
- KeyPackage publish requires
  `e2ee_enabled && (media_e2ee_enabled || protected_channels.enabled)` (above), so while
  `protected_channels.enabled` is on, turning the media flag off no longer stops it.
- `GET .../seats` and `GET .../text_group` use the available gate.
- The root advert reports the effective `enabled` (above).

**Flag-off semantics** (flag off never unprotects; the plan's rule, made concrete):

| Operation | Flag off |
|---|---|
| Admin grant, `PUT .../protect` | Refused `FeatureDisabled { feature: "protected_channels" }`, except a byte-identical re-protect, which writes nothing and returns the stored success (7.2, W1.5 N3) |
| `PUT .../seats` adding anyone | Refused `FeatureDisabled` |
| `PUT .../seats` that only removes | Allowed (removal must always be possible) |
| `PUT .../seats` that claims nobody but changes `device_cap` (W2, #135) | Allowed |
| Text group create, join intent, KeyPackage claim, commits with `added` | Refused `FeatureDisabled` |
| Remove/Update commits, commit fetch, text group state, `GET .../seats` | Allowed |
| Encrypted send, history, receive | Allowed (**DECISION (W0)**: existing protected channels keep working) |
| Plaintext send, attachments, every 7.4 refusal | Still refused: the channel is still protected |
| Pruning of Text commits (crond, R9; **DECISION (W2)**, #147) | Unaffected by BOTH flags: pruning runs with `e2ee_enabled` or `protected_channels.enabled` off. Only `commit_retention_days = 0` stops it (0 = never prune, 2.5). The daily crond task `prune_mls_text_commits` (W2 lane B43, #174) reads no flag |
| (S2, #218) `formats_v2` off, a channel already on a v2 list | Unaffected: v2 seat PUTs (removal-only included), commits, successors, the Text join payload and v2 ids keep working |
| (S2, #218) `formats_v2` off, a new v2 genesis or a v1-to-v2 upgrade list | Refused (`FailedValidation`); protect takes a v1 genesis |
| (S2, #219) `formats_v2` off, a device revocation | The S2 revocation hook writes nothing (no pending device entry, no `signer_lost`; R23 open) |
| (S2, #220) growth flag off, a recovery operation (rejoin, `rejoin_readd` re-Add, successor of an existing group, `signer_lost` replacement) | Allowed (available gate and `allows_text_traffic()`) |
| (S2, #226) growth flag off, a device that held a leaf in the predecessor generation joins the successor (intent, KeyPackage claim, Add) | OWED, not built in S2a (W2 wave audit MINOR-3): refused like a new device (fails closed). Specified: allowed as recovery; a device new to the channel is still refused |
| (S4, #270) `history_setting` off, a history-link PUT | Refused `FeatureDisabled { feature: "protected_history" }`; history-link GETs still answer |
| (S4) `history_setting` off, a genesis with a non-empty boundary or `pre_history:wiped` (protect) | Refused `FailedValidation` (4.1.1 "S4"). **Rewritten by planner ruling F1 (#310):** the S4-W0 row read "any list with `pre_history:wiped` (protect, the wipe route)"; only what would INTRODUCE history is refused (the next two rows) |
| (S4) `history_setting` off, the wipe route | Refused `FeatureDisabled { feature: "protected_history" }` (As built, S4-W2; 7.2 "S4"), a byte-identical re-POST included. The driver's own refusal of the wipe kind is `FailedValidation`, reached only past the route |
| (S4) `history_setting` off, a seat PUT on a channel with a boundary or `wiped` | Allowed when it carries the stored lines unchanged (ruling F1: the channel is not wedged). A seat PUT moving `kept -> wiped`, or setting a boundary the stored list never had, is refused `FailedValidation` whatever the flag (4.3 "S4") |
| (S4) any flag, the minimum text protocol (6.1 "S4") | Unconditional: no flag turns it off |
| (S4) `history_setting` off, the `history_wipes` job | **DECISION (S4-W0):** keeps running for wipes already `Requested`, so a signed wipe never stays half-done; the legal hold is the stop (7.5 "S4") |
| (S4) any flag, a legal hold on the channel's server | The wipe route and a wiped genesis refused (`InvalidOperation`); the job pauses before its next batch |
| (S3, #330) `attachments` off, the blob upload and fetch routes | Refused `FeatureDisabled { feature: "protected_attachments" }` (7.7.3 step 1b); nothing is deleted |
| (S3, #330) `attachments` off, a protected send carrying `blob_ids` | Unaffected: the send never reads the flag, so a blob uploaded before the flip can still be claimed (7.7.4) |
| (S3) any flag, the `protected_blobs` reconciler and sweep, the S5 purge, every delete path | Unaffected by every flag, like pruning (7.7.5); a legal hold pauses only the destructive sweep arm (7.7.6) |
| (S3) `e2ee_enabled` off, the blob routes | Refused `FeatureDisabled { feature: "e2ee" }` (7.7.3 step 1) |

**Flag off (DECISION (W2), #135).** The flag stops growth only. It refuses seat claims,
Adds, Text group create, join intents and KeyPackage claims (and the grant and protect,
except the N3 retry). It allows removal-only seat PUTs, `device_cap` changes (an increase
too: a cap change claims no seat), Remove and Update commits, commit fetch, the encrypted
send and every read. It never stops pruning. No refusal depends on a flag: `ChannelProtected`,
the 7.3 allowlist and every other refusal apply with either flag in any state. In the data
layer, `put_seat_list(.., allow_claims, ..)` with `allow_claims == false` refuses a
non-empty claim set with `FeatureDisabled { feature: "protected_channels" }`, AFTER the
byte-identical re-PUT has returned (4.3 step 4).

Consequence, stated so nobody mistakes it for a bug: with the flag off, every Add is refused,
including the re-admission of a member device that desynced and must rejoin. Such a device
stays in `resecuring` until the flag is back on. Growth is frozen; nothing is unprotected and
nothing falls back to plaintext.

**S2 replaces that consequence for recovery Adds** (6.3 "Recovery gates", O-16): a desynced
member device's rejoin and re-Add pass with the growth flag off.

**S2 configuration and gates (S2-W0, #204, #206).**

```toml
[features.protected_channels]
formats_v2 = false              # entry into v2 (genesis, upgrade) and the revocation hook; flip once every protected device runs S2
reconcile_sweep_secs = 300      # S2-D14 sweep period; 0 disables the sweep (the hooks still run)
text_rejoin_window_secs = 86400 # S2-D28 Text join and rejoin intent window (route and driver); never below 30 (the Call window)
successor_rate_per_day = 10     # S2-D33 successor creates per channel per 24 h; 0 is no limit
# idle_device_days              # [S2b] S2-D34; default commit_retention_days
```

- **Rollout gate (`formats_v2`; scope corrected in the fix round, #218).** An S1 build that
  receives a v2 list in a commit AD parses it as malformed and takes the poisoned path, so a
  channel ENTERS v2 (a v2 genesis, or a v1-to-v2 upgrade list) only while the flag is on.
  The flag governs nothing else about formats: a channel already on v2 keeps v2 bodies, v2
  ids, the AD v2, the Text join payload, removal-only and other seat PUTs, commits and
  successors whatever the flag says, so turning it off never strands a v2 channel. With it
  on protect accepts a v2 genesis only, with it off a v1 genesis only. It also gates the
  revocation hook (6.3 "Device revocation", #219). It is flipped once every protected device
  runs S2 (trivially true under the HOLD: dev and staging only until then). The root advert
  carries it (7.2).
- `successor_rate_per_day` is S2a: S2-D33 moved to S2a (plan audit PA-7) after plan section
  6 had tagged this key [b] (#204).
- **Recovery gate (S2-D32, 6.3).** A third Text gate beside Available and Growth
  (`TextGate::Recovery`, `require_text_gate_for` in `routes/mls/mod.rs`; no route calls it
  yet: the S2-W2 routes check the available gate and the entitlement inline, `Active` only
  until S5 lands): available AND the entitlement's `allows_text_traffic()` (the three gating
  tiers are in 6.3 "Recovery gates", #220). The route chooses Recovery or Growth from the
  operation (a rejoin, a `rejoin_readd` re-Add and its claim, the successor of an existing
  group, a `signer_lost` replacement), never from a client flag.
- Flag-off table, S2 rows: recovery operations are allowed with the growth flag off; the
  reconciler, its sweep, the revocation passes and every removal run with any flag in any
  state, like pruning.

**S4 configuration and gates (S4-W0, S4-D6, S4-D22, S4-PA-9, S4-PA-17, S4-RR-1, O-15, O-18,
#270).**

```toml
[features.protected_channels]
history_setting = false                  # S4: link writes, a non-empty boundary at protect, `wiped`; flip once every protected device runs S4
history_link_group_cap_bytes = 67108864  # S4-D6: per holder group, decoded ciphertext bytes (64 MiB)
history_link_user_cap_bytes = 13421772   # S4-RR-1: per writer user per holder group (64 MiB / 5)
history_wipe_batch = 1000                # S4-D22: rows per wipe batch
```

- **Per-user split (ruled in the S4-W0 fix round, #283 (d)).** The plan says "split into a
  per-writer-user budget" without the split. This document takes the group cap divided by the
  five candidate slots, so one user can use at most a fifth of a group's budget; the
  alternative (dividing by `slot_cap`) would starve the member who commits most of a busy
  channel's Adds and Removes, and with it the history of those transitions. At the 40 KiB
  link cap (#300) a user's default budget still holds at least 327 maximum-size links;
  realistic links are about 0.85 KB. The caps have no zero rule (As built, S4-W2): a link is
  refused only when the stored sum plus its `size` exceeds the cap, so a cap of `0` refuses
  every link. Exhausting the group cap is residual R32 (amended).
- **`history_wipe_batch` (As built, S4-W2).** Read only through
  `ProtectedChannelFeatures::history_wipe_batch_size()`, which clamps it to at least 1
  (`max(1)`), so a configured `0` never stalls the job; the job reads it on every pass (7.5
  "S4").
- **Legal hold (fix F8, #292; ruling (g) revised).** Stored in the database, the
  `server_legal_holds` collection (2.9), not in configuration; read by the wipe route, by
  protect with `wiped`, and before EVERY batch of the job. While a hold is set the wipe route
  and a wiped genesis answer `InvalidOperation` (**DECISION (S4-W0)**).
- **Gates.** History-link PUT: the available gate AND `history_setting`. History-link GET: the
  available gate. The wipe route: the available gate AND `history_setting` AND no legal hold;
  never the growth gate (S4-D20: every entitlement state). Protect keeps its S1/S2 gates and
  needs `history_setting` for a non-empty boundary or `wiped`.
- **Root advert (DECISION (S4-W0)).** `protected_channels` gains `history_setting` (the
  configured value, as `formats_v2`, 7.2), so the bridge offers the boundary, the wipe and the
  history toggle only when the server accepts them.

**S3 configuration and gates (S3-B0, #330, #334; plan 2.5, D-3, D-5; addendum "Pinned
names").** New fields on `ProtectedChannelFeatures`:

```toml
[features.protected_channels]
attachments = false                  # S3: the blob upload and fetch routes; flip only when every protected device carries N0 (1.1 "S3")
storage_per_slot_bytes = 5000000000  # D-3: pooled allowance per paid slot (i64, > 0)
storage_max_share_pct = 50           # D-5: one uploader's live bytes, percent of the allowance (u8, 1 ..= 100)
blob_orphan_hours = 6                # reconciler arm (a): Reserved/Uploaded rows older than this become Deleted{Orphan}
blob_reconcile_grace_minutes = 10    # reconciler arm (b): an Attached row younger than this is never judged (7.7.5)
channel_egress_bytes_per_day = 50000000000  # BE-FR1: served bytes per channel per UTC day (i64, > 0); over it = 429, never a delete (7.7.12)
channel_egress_user_share_pct = 25   # BE-FR2: one member's share of that daily budget, in percent (u8, 1 ..= 100) (7.7.12)
```

- **Validation (lane B1e; BE-FR1 lists all five bounds; BE-FR2 adds a sixth).**
  `storage_per_slot_bytes > 0`,
  `storage_max_share_pct` in `1 ..= 100`, `blob_orphan_hours >= 1` (0 would reap an upload
  still streaming), `blob_reconcile_grace_minutes >= 1` (0 would judge a row on a stale read;
  B4, #363: B0's reason, "a claim whose message insert is still in flight or not yet on the
  replica", is gone, because the insert and the claim are one transaction, 7.7.5 "Why the
  grace is enough") and `channel_egress_bytes_per_day > 0`
  (0 or less would refuse every fetch while reading as configured); BE-FR2 (#347, lane
  FR2-B): `channel_egress_user_share_pct` in `1 ..= 100` (0 would refuse every fetch, and
  above 100 the member cap caps nothing; no clamp). As built, each is a
  `deserialize_with` on the field: an invalid value fails the configuration at load, so
  every service refuses to start, and no upload, fetch or reconciler arm ever runs against
  it (fails closed).
- **Gates.** The upload and fetch routes: the available gate (`require_protected_available()`)
  AND `attachments` (7.7.3 steps 1 and 1b). Never the growth gate: uploads follow the
  entitlement's `allows_text_traffic()` (D-4), like sends. The send's claim, the reconciler,
  the sweep and the purge read no flag.
- **Size tiers** for S3c live in `[features.e2ee_attachments]`, shared with DMs (D-13,
  7.7.9); S3a and S3b do not read them.
- **Root advert (DECISION (S3-B0)).** `protected_channels` gains `attachments`, so the client
  gate offers files only when the server accepts them (plan 2.7 "Gate": native capability AND
  server advert AND shield AND allowance).
  **As built (BE-FR3, #359; replaces B0's "the configured value, as `history_setting`").**
  `attachments` is the effective value: `e2ee_enabled` AND the configured `attachments` flag,
  which is what the file routes check (7.7.3 steps 1 and 1b). It is never ANDed with the
  growth flag, advertised as `enabled`: with growth off a protected channel still takes sends
  and uploads ("Gates" above), so its files are still offered. Clients MUST NOT AND it with
  `enabled` either. Two limits ride with it: `attachment_max_size` (20,971,520, the plaintext
  bytes of one file, equal to autumn's `MAX_PROTECTED_BLOB_PLAINTEXT`; a test compares the
  two) and `attachments_per_message` (5, D-7). Both are absent while `attachments` is false.

### 7.2 Routes

All bodies are JSON. Unless stated, errors include `NotFound` / `MissingPermission` from the
existing channel resolution.

**Admin grant.** `PUT /channels/:channel_id/protected_entitlement` (**DECISION (W0)** path;
pattern copied from `users/boost_grant.rs`).
Request `DataGrantChannelEntitlement { slot_cap: u32 (1..=100), device_cap: Option<u32> }`.
Response `ChannelEntitlement` (v0). Caller `privileged` (`NotPrivileged`); channel is a server
`TextChannel`; growth gate. Upsert: an existing entitlement's caps are updated; lowering
`slot_cap` below the seats in use is `SeatCapReached { max }`. Logs an `AUDIT` line.

**Protect.** `PUT /channels/:channel_id/protect`. Request
`DataProtectChannel { seat_list: DataSeatList }`. Response: the v0 `Channel` with
`protected: true`. Rules: caller is the server owner (a hard check, not the permission
calculus, because `calculate_channel_permissions` grants all to privileged accounts first);
growth gate; `Active` entitlement (else `InvalidOperation`); channel is a server `TextChannel`
with no `voice` and not an announcement channel (else `InvalidOperation`); channel has no
messages, `last_message_id == None` (**DECISION (W0)**: protecting a channel with history is
S4; else `InvalidOperation`); already protected is `InvalidOperation` (except the
byte-identical retry below); a privileged (staff)
owner is `InvalidOperation` (2.3, **DECISION (W0-fix)**). The seat list is the
genesis list (`version: 1`), validated per 4.3, stored, seats claimed, all atomically with
setting the flag.
**Added in W2 (DECISION (W2), #143 and #151),** all inside the protect transaction: the
channel has no threads (else `InvalidOperation`); the entitlement must be `Active` AND
belong to this channel's server (an entitlement whose `server_id` is another server's is
`InvalidOperation`); the server document is claimed filtered on `owner: signer_user_id`
(matching nothing: `NotOwner`, R16); and every newly claimed user's membership is claimed
(not a member: `FailedValidation`, 2.5 "Race closure").

**Idempotent re-protect (DECISION (W1.5), N3).** A protect on an already-protected channel
whose genesis list is BYTE-IDENTICAL (`body`, which carries `version: 1`, and `signature`)
to the stored list, while the stored list is still at version 1, returns the stored success
(the current v0 `Channel`, `protected: true`). This is the same idempotency as the seat
re-PUT (4.3 step 4, W0-fix8): it runs after the owner hard check (caller == server owner)
and 4.3 steps 1 to 3 (parse, authorization, signature), and BEFORE 4.3 steps 4 to 8, the
staff-owner (privileged) refusal, and every other protect rule (growth gate, entitlement,
channel shape, no messages, already protected), so a retry of a protect that
already landed is not refused because state moved on (messages sent since, flag turned
off). It writes nothing: no seat changes, no second `ChannelUpdate`, no second `AUDIT`
line. (Amended in W2, #134: it still writes nothing to the database, but the route
RE-EMITS `ChannelUpdate`; see below.) A different body or signature on an
already-protected channel stays `InvalidOperation`. Once the stored list has advanced past
version 1 (seat PUTs after protect), the server no longer holds the genesis row (2.4 keeps
the newest list only), so every re-protect is `InvalidOperation`; the bridge resolves that,
like any non-429 4xx on a retry, by read-back (4.9).

**N3 inside the transaction, and the re-emit (DECISION (W2), #134; amends #128).**

- Both idempotent retries run before the growth gate and every validity check: the
  byte-identical seat re-PUT (4.3 step 4) and N3.
- N3 is decided INSIDE the protect transaction. The stored-version-1 byte compare returns
  `unchanged: true` before the protectability checks (`check_channel_protectable`).
- N3 answers only while the list's signer still owns the server: the transaction re-reads
  the server's `owner`. Otherwise the request falls through to the normal protect rules
  and is refused. The N3 path only reads, so it writes nothing (no claim, not even a
  `txn_serial`).
- **Amendment to #128:** on an N3 success the route RE-EMITS `ChannelUpdate { protected:
  Some(true) }`. N3 exists for a protect that landed but answered 5xx, and that protect
  never emitted its event, so a connected client would learn `protected` only on its next
  channel fetch (and a later bonfire reveal of a cached copy could omit it, 7.5). A re-emit is
  idempotent: the 9.4 pin is one-way and a repeated `protected: Some(true)` changes
  nothing.

On success the server emits the existing `ChannelUpdate { id, data: PartialChannel { protected: Some(true), .. }, clear: [] }`
event (**DECISION (W0-fix)**), so every connected client sets its local protected pin (9.4)
immediately rather than on its next channel fetch. **(W2, #149)** Protect and the N3
re-emit publish it on the SERVER topic (`.p(server_id)`, the topic `Channel::update` uses),
not the channel topic.

`DataSeatList { body: String, signature: String, signer_device_id: String, handover: Option<SignedHandover> }`.

**Seats.** `PUT /channels/:channel_id/seats`, request `DataSeatList`, response
`ResponseChannelSeats` (below). Validation 4.3. Errors: `NotOwner`, `FeatureDisabled` (adds
with the flag off), `SeatCapReached { max }`, `FailedValidation` (body, version, cap,
signature), `IsBot`, `InvalidOperation` (staff), `NotAuthenticated` (session not bound to the
signer device), and (W2 audit C1, #179) `SeatListNamesRemovedUsers { users }` (400): the
list still names users the server removed since the stored list (4.3 step 4b). Protect
never answers it.
**Seating eligibility errors (DECISION (W2), #136, #155).** On the seat PUT and on protect's
genesis list, a listed user who does not exist, is not a server member, or (newly claimed
only) lacks ViewChannel is refused with `FailedValidation`, the same answer the driver gives
when its membership claim of a newly claimed user matches nothing (2.5 "Race closure"). Two
eligibility refusals keep their own variants: a bot is `IsBot` and a `privileged` (staff)
user is `InvalidOperation`. `NotSeated` is NOT used here: it stays the answer for an
ineligible MLS Add target (6.1 "Errors", #137).

`GET /channels/:channel_id/seats`, any user with ViewChannel; the available (maintenance)
gate (7.1, #133). Response:

```json
{
  "list": {
    "version": 3,
    "body": "sloga-seat-list-v1\nv:1\n...",
    "signature": "<b64>",
    "signer_user_id": "<ULID>",
    "signer_device_id": "<hex32>",
    "handovers": [{ "body": "sloga-owner-handover-v1\n...", "signature": "<b64>" }]
  },
  "as_of_epoch": 7,
  "as_of_group_id": "<hex64>",
  "entitlement_device_cap": 5,
  "slot_cap": 10,
  "device_cap": 5,
  "seats_used": 4,
  "seats": [
    { "user_id": "<ULID>", "seated_at": "<ISO 8601>", "seated_without_access": false }
  ],
  "cooling": [
    { "user_id": "<ULID>", "released_at": "<ISO 8601>", "cooldown_until": "<ISO 8601>" }
  ]
}
```

`as_of_epoch` (**DECISION (W0-fix3)**) is the open Text group's `current_epoch`, and
`as_of_group_id` (**DECISION (W0-fix4)**) is that group's id. Both are `null` when there is no
open Text group. **Snapshot read (DECISION (W0-fix4)):** the seat-list row and the group
document are read in ONE Mongo transaction with read concern `snapshot` (Reference: under
the 2.5 lock order, holding `channel_seat_lists` and `mls_groups` together). The round-3 rule
"list first, then epoch" read two documents at different moments, so a racing seat PUT
could return a newer epoch with an older list, or the reverse, and produce a false
`SeatListRollback` red.

Devices with group state catch up to `as_of_epoch` in `as_of_group_id` before adopting `list`
(4.4 step 0). If `as_of_group_id` is not the device's group, it is out of date (a successor
exists) and takes the join path instead. Because the in-transaction AD check (3.12.2) ties
every later commit to this list or a newer one, a consistent snapshot makes the catch-up
sufficient. `device_cap` here is the enforced cap (2.5); `entitlement_device_cap` is the
ceiling a newly signed list may use (4.1, W0-fix4).

`list` is `null` only for a channel that is not protected. `seated_without_access` is computed
(ViewChannel for that user; S2: the 6.3 predicate) and present **only when the caller is the
server owner**; omitted otherwise (**DECISION (W0)**: other members' permission state is not
disclosed).
**Nullable caps (DECISION (W2), #152).** `entitlement_device_cap` and `slot_cap` serialize
as `null` when the channel has no entitlement, and `device_cap` as `null` when it has no
seat list. A client MUST treat `null` as "unknown", never as `0` (which means unlimited).

**Text group create.** `POST /mls/groups` with `DataCreateMlsGroup` gaining
`kind: Option<MlsGroupKind>` (absent means `Call`, so existing callers and their request
bodies are unchanged; `#[serde(default, skip_serializing_if = "Option::is_none")]`, aligned
with the shipped DTO in W2, #152) and
`generation: Option<u32>` (required for `Text`, IGNORED for `Call`; **DECISION (W0-fix)**,
corrected in W2c, #159: the W0 text said "refused for `Call`").
Response unchanged (`Created` / 409 `Conflict { open_group_id, channel_id }`). Rules 6.1:
only the current seat-list signer's device may create; `supersedes` must name a Text group of
the same channel and `generation` must be its generation + 1.
**Doc fix (W2c, #159):** a Call create IGNORES `generation` (the Call group is stored with
`generation: None`), so the Call path's answers stay byte-identical (decision 1); the code
is the truth and is kept. The full Text create order and its errors are in 6.1 "Text group
create (W2 lane B5)".

**Text group state.** `GET /mls/channels/:channel_id/text_group` (**DECISION (W0)**: a new
route; the existing `open_group` route becomes Call-scoped). ViewChannel; maintenance gate.
Response:

```json
{
  "group_id": "<hex64>",
  "channel_id": "<ULID>",
  "generation": 0,
  "current_epoch": 7,
  "members": [{ "user_id": "<ULID>", "device_id": "<hex32>" }],
  "pending_removals": [{ "user_id": "<ULID>", "created_at": "<ISO 8601>" }],
  "member_added": [{ "user_id": "<ULID>", "device_id": "<hex32>", "epoch": 5, "at": "<ISO 8601>" }]
}
```

`NotFound` when the channel has no open Text group. `member_added` (**DECISION (W0-fix7)**)
exposes each member device's latest Add epoch and time (2.5). The bridge uses its own
device's entry to suppress join retries once it has been re-Added: if an entry for this
device exists with `epoch` at or after the rejoin it requested, it stops retrying and waits
for the Welcome. This is only a liveness aid; the native eviction-loop guard (6.3) does not
depend on it.
**No Welcome refetch in S1 (W2c, #170).** The W0 text said the bridge "waits for or
refetches the Welcome". There is nothing to refetch from: no route stores or serves
Welcomes. A Welcome reaches its device only as a queued `mls_welcome` envelope (8.1), and
one dropped by the queue budget or never drained is lost (R5). A re-Added device that never
processes its Welcome ends in the loud `welcomeRetriesExhausted` state (9.1 step 6d); a
Welcome store and refetch route is S2.
**S2 replaces this (S2-W0, #203):** the Welcome route below.
**Access (W2 lane B8, #160).** The read needs ViewChannel and the MLS caller checks only, NO
seat: a seated member's device reads it BEFORE it joins (6.3 "Seat a member"), and so can an
UNSEATED viewer. The roster it returns (`members` user and device ids, `pending_removals`,
`member_added`) is therefore visible to every viewer of the protected channel, seated or
not; this is accepted (device ids are not kept from viewers on the Text plane, and
`protected` and the seat list are already visible to them). Order (`text_group.rs`): a
missing channel, any channel read error and a channel the caller cannot view answer the
route's one `NotFound` BEFORE any other check (so a non-viewer learns nothing, not even its
own caller errors); then `require_mls_caller` (`IsBot`, `NotAuthenticated`); then the
available gate (`FeatureDisabled { feature: "e2ee" }`; the media flag plays no part); then
the same `NotFound` when the channel has no open Text group (an unprotected channel never
has one). A stored Text group without a `generation` is corrupt and answers
`InternalError` (500), never a 404 that would invite a fresh create over it.

**Existing MLS routes**, behavior by the stored group's kind: join intent, KeyPackage claim,
commit submit and commit fetch per 6.1; the ctl pipe refuses Text.

**S2 route changes (S2-W0, #203, #205, #206; plan section 6).** S2a unless marked. Every
field S2 adds to a response is OMITTED when it is `None` or empty, never sent as `null` or
`[]` (the S2-W1 wire choice); a client reads an absent S2 field as `null` or empty. The S1
fields keep their S1 shapes (`list`, `as_of_epoch`, `as_of_group_id` and the caps above
still serialize `null`).

| Surface | Change |
|---|---|
| `PUT /channels/:id/seats` | v2 bodies (4.1.1); `DataSeatList.authority: Option<SignedAuthority>` (2.4, 4.3 step 3b); `X-Audit-Log-Reason` (4.3 step 4d); post-claim reconcile, `ProtectedChannelChanged`, `ProtectedSeatsUpdate` (4.3 "S2 additions") |
| `GET /channels/:id/seats` | `list.authority` (`{ body, signature }`, absent when none); `revoked_owner_devices` (owner caller only, absent when empty: the device ids of the stored authority's `owner_devices` that have no registered identity, or whose listed key differs from the directory key, computed at read time; R27, #216, #231); `as_of_generation` (the open group's generation, absent without one, read in the same snapshot; S2-D33); `cooling[].cause` (`release_cause`, owner caller only, like `seated_without_access`); `seated_without_access` from the shared predicate (6.3, 6.4) |
| `PUT /channels/:id/protect` | a v2 genesis while `formats_v2` is on, a v1 genesis while it is off (#218); post-claim reconcile |
| server audit log (`servers/audit_log_fetch.rs`) | `ProtectedSeatsUpdate` and `ProtectedSeatRelease` entries only for readers with ViewChannel on their channel (#221), filtered inside the fetch loop before user collection, with up to 10 refill batches (6.3 "Removal reasons") |
| reconciler hooks: `servers/{member_edit, permissions_set, permissions_set_default, roles_delete, roles_edit_positions}.rs`, `channels/{permissions_set, permissions_set_default, channel_edit}.rs` (`channel_edit` on `remove: DefaultPermissions` only) | `reconcile_*` after the write and its audit entry, before the voice sync; a failed reconcile's error is answered after the sync (6.3 "Hooks") |
| `GET /mls/channels/:id/text_group` | `join_requests` (6.3), `pending_device_removals: [{ user_id, device_id, created_at }]` and `signer_lost: { user_id, device_id, cause, at }`, absent when none (`cause` is `account_unavailable` when the signer user's account is suspended, deleted or banned, derived at read time, else the stored `device_revoked`; #222; for a caller who is the signer USER it is also reported, derived at read time, when the newest list's signer device has no registered identity even though no flag is stored, which covers the authority-less solo owner and a revocation with `formats_v2` off, #228), all three to SEATED callers only: for an unseated viewer all three are absent (R24, #222); [S2b] `member_refreshed` |
| `GET /mls/groups/:id/welcome?device_id=` | NEW (below) |
| commit fetch (`commits_fetch.rs`) | `removed_reasons` with the S2 values; optional `oldest_epoch`; never the stored Welcome |
| commit submit (`commits_submit.rs`) | rule 3a, Add-clears-pending, the added-identity claim, `signer_lost`, stores the Welcome and the reasons (6.1); [S2b] rule 7 |
| join intent (`join_intent.rs`) | `DataMlsJoinIntent` gains `generation` and `issued_at` (3.13); the 24 h Text window; the recovery gate |
| Text group create (`groups_create.rs`) | the signer-or-recovery creator rule, the recovery gate, `generation <= 65535`, the successor rate limit (6.1) |
| KeyPackage claim (`key_packages_claim.rs`) | the recovery gate for a `rejoin_readd` re-Add and a `signer_lost` replacement |
| kick (`member_remove.rs`), ban (`ban_create.rs`) | `RemovalReasonRequired` (6.3; the kick reads the `X-Audit-Log-Reason` header, the ban its body reason) |
| `DELETE /servers/:id` | [S2b] the owner's "Leave and hand over" (S2-D23) |
| `POST /servers/:id/ownership_transfer` | [S2b] NEW (S2-D25) |
| own E2EE device listing (`routes/e2ee/fetch_devices.rs`) | for the caller's OWN devices only, each entry gains `session_id` and `session_name` (S2-D38); both absent on any other user's devices and on a device bound to no session |
| protected send (`channels/message_send.rs`) | `pending_removal` while `pending_device_removals` is non-empty, `owner_device_lost` while `signer_lost` is set (7.3) |
| root advert (`routes/root.rs`) | `protected_channels.formats_v2` (below) |
| crond (`tasks/protected_access_sweep.rs`) | NEW: the sweep and its revocation repair (6.3 "Sweep") |
| events | `ProtectedChannelChanged` (7.5) |

**Welcome fetch (S2-D29; DECISION (S2-W0) for the response shape).**
`GET /mls/groups/:group_id/welcome?device_id=` (NEW `routes/mls/welcome_fetch.rs`,
registered in `routes/mls/mod.rs`). The 6.1 order and its unknown-group invariant apply: an
unknown id, a Call group (this route has no Call path), a missing channel and a channel the
caller cannot view all get the byte-identical unknown-group answer; then the caller checks,
the available gate, seated, and the session bound to `device_id`. It answers
`{ group_id, epoch, welcome }` (the stored b64 Welcome) from the newest Text commit whose
`added` holds `(caller, device_id)`, and only while that device is still a member whose
`member_added.epoch` equals that commit's epoch; otherwise (no such commit, pruned, evicted
or re-added since) the unknown-group answer. Driver:
`fetch_mls_text_welcome(group_id, user_id, device_id) -> Result<Option<MlsCommit>>`, both
drivers, Text-marked rows only.

**Root advert (DECISION (S2-W0), #206).** `protected_channels` gains `formats_v2`: the
configured value the server enforces (protect and the seat PUT read the same key),
advertised as is; unlike `enabled`, it is not combined with `e2ee_enabled` (W2 wave audit
ruling 8). Native cannot read the server's
configuration, so the bridge passes the format to `_seat_list_sign` for a genesis or an
upgrade list (8.3). This is not in the plan; S2-D1's "builders emit v2 while the flag is on"
needs it (#210 OPEN item (h)).

**S4 route changes (S4-W0, #271).** Every field S4 adds to a response is omitted when `None`
(the S2 wire choice).

| Surface | Change |
|---|---|
| `PUT /channels/:id/protect` | `DataProtectChannel` gains `wipe_history: Option<bool>` (absent: take the signed line; present: must agree with it, 4.3 "S4"); a genesis with a boundary on a channel with messages; the in-transaction boundary probe and `ProtectHistoryMoved`; owner-only seating with a boundary; `protected_history` written with the flag; the carried-over actions (7.4 "S4"); the `ChannelProtect` audit entry; the response `Channel` carries `protected_history` |
| `POST /channels/:id/history_wipe` | NEW (below) |
| `PUT /mls/groups/:group_id/history_links/:epoch` | NEW (below, 6.1 "S4", 2.8) |
| `GET /mls/groups/:group_id/history_links?before&limit` | NEW (below, 6.1 "S4", 2.8) |
| history, search, pinned listing, single fetch, safety snapshots | `is_servable(&ProtectedReadView)` and the query-level filter (7.5 "S4") |
| `poll_vote`, `poll_end`, `softres_reserve`, `softres_manage` | `ChannelProtected` on a protected channel (7.4 "S4"). As built (S4-W2): also `poll_unvote` (it shares `resolve_open_poll`) and `softres_unreserve` (it shares `resolve_open_sheet`); `softres_manage` is edit, lock and unlock; `poll_create` refuses since S1 and `softres_create` since W2 (7.4) |
| `poll_fetch`, `poll_voters`, `softres_fetch`, `softres_export` | `NotFound` for a wipe-pending row (7.4 "S4"). As built (S4-W2): for any row whose parent message is not servable, and also `polls_fetch_bulk` and `softres_fetch_bulk` (which drop such rows) and the event lookup `routes/events/softres_lookup.rs` (its own "no sheet" answer) |
| `commits_submit`, `groups_create` | store `history_visible` and `history_visible_at_create` (2.5 "S4"). As built (S4-W2): the minimum text protocol on a v2 list (6.1 "S4"); `commits_submit` stores `added_protocols`; `groups_create` reads `DataCreateMlsGroup.protocol` |
| `join_intent`, `welcome_fetch` (As built, S4-W2) | the minimum text protocol on a v2 list (6.1 "S4"); `join_intent` reads `DataMlsJoinIntent.protocol` and stores it on the intent |
| pushd outbound builders (`apn.rs`, `fcm.rs`, `vapid.rs`, `unifiedpush.rs`, NEW `utils/protected.rs`) and `v0::PushNotification::from_with_hosts` (As built, S4-W2) | the generic protected push (7.5 "S4", plan S8-O4) |
| `util/softres.rs` `publish_sheet_update`, protect's carried-over close, crond `tasks/poll_expiry.rs` (As built, S4-W2 and its fix round) | no broadcast of an unservable poll or sheet (planner ruling R-FANOUT, 7.5 "S4"); `poll_expiry` closes such a poll without a `PollClose` |
| root advert | `protected_channels.history_setting` (7.1 "S4") |
| crond `tasks/history_wipes.rs` | NEW (7.5 "S4") |
| events | `ChannelUpdate { protected_history }` (7.5 "S4") |

**Protect with a boundary (S4-D12, both drivers). S4 replaces** "channel has no messages,
`last_message_id == None`" above: with an EMPTY boundary, no message row at all (S1,
unchanged); with a boundary B, no message row of the channel with `_id > B`
(`find_one({ channel, _id: { $gt: B } })` inside the protect transaction on Mongo; under the
`messages` lock on Reference; else `ProtectHistoryMoved`), and `ulid_time(B) <= now + 2 min`
(4.3 "S4"). The four places that refuse a non-empty channel today change TOGETHER (plan
finding 3): `check_channel_protectable` (`last_message_id: None`), the Mongo in-transaction
message probe, the Mongo flag write's `last_message_id: null` filter (DROPPED: the
in-transaction probe is the authority; keeping the filter would turn a busy-channel protect
into `Retry` until the budget, then a 5xx and an endless same-bytes resend, 4.9), and the
Reference check. The existing send hold makes the probe exact: a racing plaintext send's hold
write-conflicts protect, and when protect commits first the hold deletes the send (R15 "S4").
The protect transaction also writes `protected_history { boundary: B, wipe }` with the flag
(2.1 "S4"). `ProtectHistoryMoved` is returned only AFTER the N3 byte-identical check inside the
transaction, and nothing is written. Threads still refuse (O-11). A genesis with a boundary
seats only the signer (4.3 "S4").
**As built (S4-W2).** Route order: the channel and ViewChannel (one `NotFound`), the
available gate, 4.3 steps 1 to 3 with the owner hard check, then on a first protect only the
staff refusal, the growth gate and the legal hold for a `wiped` genesis (2.9); then the
driver. After the commit, ON THE N3 RETRY TOO: the post-claim reconcile, the carried-over
closes of 7.4 "S4" (a protect that landed but answered 5xx may have stopped before them, and
each only acts on what is still open; under R-FANOUT their `PollClose` and sheet-update
events go out only for servable rows, none after a `wiped` genesis, 7.5 "S4"), and the
`ChannelUpdate` re-read with the stored
`protected_history`. The `AUDIT channel_protect` log line and the `ChannelProtect` entry are
written only by the protect that wrote.

**Who can protect (S4-D19).** Unchanged: the server owner, non-privileged, an `Active`
entitlement; the members of a busy channel become ELIGIBLE and are seated afterwards; the
genesis is capped at `slot_cap` as before. Unseated members and web clients keep reading
pre-boundary history (history reads check `ReadMessageHistory`, `message_query.rs`); web shows
the divider and "Not available on this device" for the composer (O-13).

**History wipe (S4-D20; NEW `routes/channels/history_wipe.rs`, registered in
`routes/channels/mod.rs` and the OpenAPI schema).** `POST /channels/:channel_id/history_wipe`,
body `DataSeatList` (the owner's NEXT v2 list, identical to the stored one except
`pre_history:wiped`). Order: the channel and ViewChannel (refusal placement, 7.4: an
unauthorized caller gets the pre-S4 answer); the hard owner check (the caller is the server
owner; a privileged caller is `InvalidOperation`, as protect); the available gate and
`history_setting`; the channel is protected with a non-empty boundary (else
`InvalidOperation`); no legal hold in `server_legal_holds` (2.9; else `InvalidOperation`);
then the seat-list write as
`SeatListWriteKind::Wipe` (4.3 "S4"). Answer: `ResponseChannelSeats`, as the seat PUT.
Idempotent: a byte-identical re-POST returns the stored success (N3), and once `Requested` or
`Done` nothing more is written. A non-owner, a ManageMessages member and a privileged caller
are refused. `seats_put` refuses `kept -> wiped` (S2's rule).
**As built (S4-W2).** The order above is kept (the hold after the boundary check). Answers:
a viewer who is not the server owner, a ManageMessages member included, `NotOwner`; a
privileged owner `InvalidOperation`; the flag off `FeatureDisabled { feature:
"protected_history" }` (E2EE off: `FeatureDisabled { feature: "e2ee" }` first); no boundary
`InvalidOperation`; a hold `InvalidOperation`. Every one of these runs before the driver's N3
check, so they apply to a retry too. What the write checks and emits, and the steps that do
not apply to a wipe, are in 4.3 "S4" ("The wipe write"). The job is 7.5 "S4".

**History links (S4-D6).** `PUT /mls/groups/:group_id/history_links/:epoch`, body
`HistoryLinkWire` (3.14.5); the path's `:epoch` is the holder e'; the answer is 204, an
identical re-PUT included. The decoded ciphertext is at most 40960 bytes (2.8, #300). An
optional `?contest=true` query parameter (fix F9) marks a contest (3.14.6); it is not part of
the body. `GET /mls/groups/:group_id/history_links?before=<i64>&limit=<5..=200>`
answers `{ links: [HistoryLinkWire], next_before: Option<i64> }` (**DECISION (S4-W0)**:
`next_before` is the lowest holder epoch on the page while more may exist, absent at the end).
NEW `routes/mls/history_links.rs`, registered in `routes/mls/mod.rs` and the OpenAPI schema
(one lane). Access and order: 6.1 "S4".
**As built (S4-W2), replacing the S4-W0 `next_before` rule.** The server cannot tell "more
may exist" from one page: the driver never splits a holder epoch, so a page can be shorter
than `limit` without being the last (2.8). So `next_before` is the lowest holder epoch of
EVERY non-empty page, the last one included, and is absent only on an empty page; a client
pages with `before = next_before` until it gets an empty page, and never infers the end from
a short page. An absent `limit` is 200; any `limit` is clamped to `5 ..= 200`.

### 7.3 Protected-channel send (`POST /channels/:id/messages`)

**Allowlist: only `nonce`, `encrypted` and `flags` (silent only).**

```json
{ "nonce": "01JA0000000000000000000MSG", "encrypted": { ...EncryptedPayload... }, "flags": 1 }
```

- `nonce`: REQUIRED, ULID (the `cid`).
- `encrypted`: REQUIRED.
- `flags`: absent, `0` or `1` (SuppressNotifications). Any other bit is refused.
  **Flags encoding (DECISION (W1.5), rewritten in W2: DECISION (W2), #138):**
  `MessageFlags::SuppressNotifications = 1` (v0 `messages.rs`), and
  `Message::has_suppressed_notifications` tests the STORED value `flags & 1`. When W1.5 was
  written, `MessageFlagsValue::has/set` treated the enum value as a bit INDEX, so the
  plaintext path (`create_from_api_with_id`) stored a request's suppress bit as `2`, which
  push never treated as silent. That fix has LANDED upstream (`1f3b8067`, merged as
  `d41d5dc6`, both in the W2 base): `has/set` now route `SuppressNotifications` through
  `SUPPRESS_NOTIFICATIONS_MASK = 1` (`messages/model.rs`), so `create_from_api_with_id`
  stores a request's `1` as `1`. The protected send therefore needs no special store path
  (the W1.5 "store AS-IS, never via `has/set`" rule is withdrawn), and a stored `1` = silent
  is what `has_suppressed_notifications` and pushd honor. The protected allowlist
  (`is_allowed_protected_flags`, ONE `pub` list in the data layer) is tied to the mask:
  absent, `0` or `SUPPRESS_NOTIFICATIONS_MASK`, not `MessageFlags::SuppressNotifications as
  u32`, which upstream documents as a bit index.
  **Cross-dependency (resolved in W2):** the upstream fix KEPT "stored value `1` = suppress",
  so the stored encoding and this allowlist did not change. W2 test T5 ties the allowlist to
  `has_suppressed_notifications`: a protected `create_from_api` with `flags: 1` stores
  `Some(1)` and is silent; `2` and `4` are refused with
  `ProtectedFieldRefused { field: "flags" }` (the `2` case matters: the plaintext path
  silently stores it as `0`) (11).
- Any other `DataMessageSend` field that is present and non-null (even an empty string or
  empty array) is refused with `ProtectedFieldRefused { field }`: `content`, `attachments`,
  `replies`, `embeds`, `masquerade`, `interactions`, `components`, `sticker_ids`. Server-side
  mention parsing never runs.
- Conversely, `encrypted` on a non-protected channel is refused
  (`ProtectedFieldRefused { field: "encrypted" }`, **DECISION (W0)**).

The request MUST NOT carry an `Idempotency-Key` header (3.10, **DECISION (W0-fix)**); the
server refuses one on a protected send (`ProtectedFieldRefused { field: "idempotency-key" }`)
so a client that still sends it fails loudly instead of intermittently.
**W2 note (DECISION (W0-fix2)):** the refusal MUST test the RAW request header, e.g. a small
request guard or a `&Request` read that records whether `Idempotency-Key` was present.
`IdempotencyKey::from_request` (`util/idempotency.rs`) mints a ULID key when the header is
absent, so its `key` cannot tell "absent" from "present". The existing guard also runs first:
a header whose value is already in its cache is refused by the guard with `DuplicateNonce`
(409) before the route body runs (9.2).

Server checks, in this one order (the same order 7.1 states):

- (before the handler) authentication and the request guards, including the
  `Idempotency-Key` guard and Rocket's `Json` body parsing;
- (handler) the existing channel permission checks (ViewChannel, SendMessage);
0. `e2ee_enabled` is on, else `FeatureDisabled { feature: "e2ee" }` (7.1). This is the first
   protected-send check inside the handler (W0-fix3 wording). The body has been parsed as
   JSON by the guard but not yet validated.
1. Raw `Idempotency-Key` header absent; allowlist and structural validation (2.6).
2. Caller seated (`NotSeated`).
3. Session bound to `encrypted.sender_device_id` (`NotAuthenticated`).
4. The channel's open Text group exists and `group_id` matches, else
   `ProtectedChannelResecuring { reason: "stale_group" }`.
5. `pending_removals` empty, else `ProtectedChannelResecuring { reason: "pending_removal" }`.
6. `epoch == current_epoch`, else `ProtectedChannelResecuring { reason: "stale_epoch" }`.
7. `(caller, sender_device_id)` is a current member, else
   `ProtectedChannelResecuring { reason: "not_member" }`.
8. (W2) The existing slowmode check, then `create_from_api`.

**S2 (S2-W0, #196, #197):** step 5 also refuses while `pending_device_removals` is non-empty
(`pending_removal`), and while the group carries `signer_lost` the send is refused at step 5
with `owner_device_lost` (6.1).

**Placement in `message_send.rs` (DECISION (W2), #138; the doc's order wins).**

- The handler takes `session: Option<Session>`, because bots have none; a bot still sends
  to ordinary channels unchanged.
- The protected branch runs after the existing `SendMessage` check and BEFORE the thread,
  masquerade and file-permission checks and slowmode. Slowmode then runs as step 8.
- The step-1 allowlist is ONE `pub` list in the data layer (`is_allowed_protected_flags`,
  `validate_protected_send`, re-exported from the crate root), shared by the route and the
  `create_from_api_with_id` defense in depth (2.6).
- A send into a thread whose parent is protected is refused. No such thread can exist
  (2.5 "Race closure", #143), so this is defense in depth. **(#182)** Exactly: one can exist
  only when `create_thread`'s clean-up delete fails twice (2.5 "Clean-up retry"); the
  database floor then judges its inserts by the parent (2.6).

The server never verifies `sig` (it cannot rebuild the payload: `ts` and `replies` are inside
the ciphertext).

**S3 (S3-B0, #327, #331; plan 2.2, S3-PA M-1). S3 extends the allowlist and step 8.**

- The allowlist becomes `nonce`, `encrypted`, `flags` (silent only) and `blob_ids` (2.6 "S3";
  a malformed list is `ProtectedBlobInvalid` at step 1). `attachments` stays refused with
  `ProtectedFieldRefused { field: "attachments" }`. No flag is read: the send never looks at
  `[features.protected_channels] attachments` (7.1 "S3", #330).
- **As built (B3, #352).** A send with `blob_ids` needs `UploadFiles`
  (`MissingPermission { permission: "UploadFiles" }`, 403), checked after steps 0 to 7 and
  before slowmode. A send without files does not need it.
- **As built (B3, #353; replaces "the route switches to `create_from_api_with_id`").** The
  route still calls `create_from_api`, which mints the message id inside. The claim does not
  need the route to hold the id: the driver reads it, the author and the sending device from
  the message it stores.
- Step 8 becomes, in this order: slowmode; the `cid` replay check (`consume_nonce`), so a
  retried send answers `DuplicateNonce` (409) and never "blob invalid" (BE-FR4, #376: unless
  the cache no longer holds the `cid` AND its message was deleted, 3.10); then the insert and
  the claim of every id in `blob_ids` INSIDE the driver's `insert_message`, as one unit
  (7.7.4); a failed claim is `ProtectedBlobInvalid` (400) and nothing is inserted or claimed.
  The `cid` is used up by then, also when the claim fails (7.7.14).
- The uploader the claim matches is the caller and `encrypted.sender_device_id`, which step 3
  bound to the session.

### 7.4 Routes that refuse on protected channels (`ChannelProtected`)

**A thread is judged by its parent (W2 audit B1 (b), #182).** Every route in this list that
can be reached in a thread judges the PERMISSION TARGET's flag (`channel.is_protected() ||
permission_channel.is_protected()`, where `permission_channel` is the thread's parent), so
a thread left under a protected parent (2.5 "Clean-up retry") takes no plaintext and leaks
none. This covers the forward source and destination, the four interaction paths (slash
create, autocomplete, `message_interact`, interaction responses, through
`ensure_interactions_allowed_in(&channel, &permission_channel)`), the two modal routes
(below), pin and unpin system messages, events import and calendar events, scheduled
messages, roll, poll and softres, and the read paths of 7.5.

- Message edit (all edits, S1).
- Forward from a protected channel, and forward into one.
- Crosspost from or to a protected channel. **Follows are not reaped (W2 audit B4,
  #184):** a crosspost from an announcement channel SKIPS a follower channel that is
  protected (logged with ids only) and delivers to the others; the follow and its webhook
  are KEPT, unlike a dead target's, which is reaped. A follow created before the target was
  protected therefore stays listed and is skipped on every crosspost; `follow_create`
  refuses a new one (below). Accepted: the follow carries no plaintext, and reaping it
  would be a silent change to the follower's settings.
- Scheduled messages (create). **Placement (W2 audit B9, #184):** the refusal runs after
  the route's permission checks, `SendMessage` and then the payload-specific ones
  (`Masquerade`, `ManageRole` for a colour, `SendEmbeds`, `UploadFiles`, the interactions
  validation), and before the nonce and attachment claims and the insert. Those checks
  depend only on the caller's permissions and the payload, never on the `protected` flag,
  so their answers leak nothing about protection (decision 18 holds).
  **Delivery fails closed too (W2 lane B30, #175).** A row scheduled BEFORE the channel was
  protected (or into a thread whose parent was protected since) carries a plaintext
  payload. crond's `scheduled_messages` delivery refuses it: after the author's
  suspension, membership and SendMessage re-checks (so an author who left or lost access
  gets the same reason as on any channel and learns nothing about protection, decision
  18), and BEFORE any attachment hand-over, embed work or insert, a protected target
  channel OR a protected permission parent (a thread's parent) fails the row with the
  reason "the channel is now end-to-end encrypted" (ids-only log). The row ends `Failed`
  and its attachments are released; nothing is inserted or broadcast. The database floor
  would refuse the insert anyway, but only after the attachments were repointed, and it
  reads only the thread, never its parent (open W2 audit item: the floor's thread gap).
  **(#182)** The floor's thread gap is closed: the floor now judges a thread by its parent
  (2.6, W2 audit B1).
- Webhooks: create on, and execute into, a protected channel (including the GitHub
  execute route); (W2) editing a webhook's message in one (`webhook_edit_message.rs`): a
  webhook created before protect survives it, and its edit would otherwise broadcast
  plaintext and fetch URLs server-side.
- (W2) Interactions, so plaintext never reaches a bot: slash-command create and
  autocomplete, `message_interact.rs`, and interaction responses (including the ephemeral
  path); and `softres_create.rs`.
- `message_roll.rs`, `poll_create.rs`.
- System messages: none are written into a protected channel (join/leave/pin/rename notices
  are suppressed, not errors). **DECISION (W0):** pin and unpin themselves stay allowed; only
  their system message is suppressed. **DECISION (W2), #146:** pin and unpin on a protected
  channel suppress the system message and never fail on its account. **Strays stay
  pinnable (W2 audit B7, #184):** pin and unpin read the row through the driver, which does
  not filter, so a stray plaintext row (R15) can be pinned or unpinned; no system message
  is written (the channel, or a thread's parent, is protected, or the row carries
  `encrypted`), and the pinned listing still drops the stray (it reads through
  `fetch_with_users`, 7.5). Accepted: pinning a stray reveals nothing and the row stays
  deletable.
- `thread_create.rs`, `follow_create.rs`.
- (The W0 line "Forum posts (if the target is protected)" is removed in W2, #147: only a
  server `TextChannel` can be protected (2.1), so a forum is never protected, and a thread
  can never exist under a protected parent (2.5 "Race closure").) **(#182)** Except after a
  twice-failed clean-up delete (2.5 "Clean-up retry"); every route then judges it by its
  parent (above).
- (W2 audit B2, #183) Calendar events: creating an event attached to a protected channel
  (or to a thread under one), and moving an event to one, are refused `ChannelProtected`,
  after `require_event_channel_view` (decision 18: a caller who cannot view the channel
  gets the pre-W2 answer). An event's name and description are plaintext the server would
  show in the channel. Events import refuses a protected target the same way.
- Voice join, and any edit adding `voice` or the announcement flag. **Voice join's answers
  (W2 audit B6, #184):** the route now checks `Connect` BEFORE it reads the voice shape,
  then refuses a protected channel by name (`ChannelProtected`), then answers
  `NotAVoiceChannel` for any other channel without voice. Upstream answered
  `NotAVoiceChannel` before `Connect`, so two answers changed: a protected channel (which
  never carries voice) answers `ChannelProtected` instead of `NotAVoiceChannel` to a caller
  with `Connect`; and a caller WITHOUT `Connect` on any non-voice channel now gets
  `MissingPermission` instead of `NotAVoiceChannel`, so a caller who cannot connect learns
  nothing of the channel's shape. Both refuse before any tear-down, mint or record.
- `Channel::update` with `protected: Some(false)`.
- **Server ownership transfer** (**DECISION (W0-fix)**): every path that changes
  `Server.owner` (`DataEditServer.owner` in `server_edit.rs`, and the privileged/staff
  transfer path; W2 must enumerate every writer of `Server.owner`) is refused with
  `ChannelProtected` while the server has ANY protected channel. Pinned choice: reuse
  `ChannelProtected` (no new variant, no field); the client knows the context is a transfer
  and shows "Ownership can't be transferred while this server has protected channels."
  Deleting the protected channels first lifts the refusal. Succession is S2.
  **DECISION (W2), #144:** `server_edit` refuses a CHANGED `owner` with `ChannelProtected`
  while any channel of the server is protected. It checks each of the server's channel ids
  and tolerates a dangling id (a missing channel is not protected). Its race with protect
  is residual R16. **(W2 audit C4, #180)** The ids checked are the UNION of
  `server.channels` and the channel ids of the server's entitlements, so a protected
  channel missing from `server.channels` still blocks the transfer; a failure to list the
  entitlements is returned (never "none protected"). **(W2 audit B5, #184)** The
  `X-MFA-Ticket` request guard claims (burns) the ticket before the route body runs, so a
  transfer refused with `ChannelProtected` costs the caller that ticket, exactly as a
  `NotOwner` refusal always has. Accepted: the ticket is single-use by design.
- Search: protected messages are never indexed; a search scoped to a protected channel
  returns no results.

Allowed: fetch, delete, bulk delete, reactions (plaintext emoji metadata, residual R6),
pins, typing indicators, acks.

**Refusal placement (DECISION (W2), #148).** Upstream `a37d2dc9` stopped announcing hidden
channels to members who cannot see them. So every W2 `ChannelProtected` refusal runs AFTER
the route's first authorization on that resource: an unauthorized caller gets exactly the
pre-W2 error and learns nothing about a hidden channel's protected status.

- Session routes: after the first channel-permission check that can fail. A route that
  checks only `SendMessage` qualifies, because `calculate_channel_permissions` revokes
  everything without ViewChannel.
- Token routes (`webhook_execute*`, `webhook_edit_message`): after `assert_token`.
- `server_edit`: after the owner/permission check. crond: not applicable.
- **Accepted exemption (user decision, 2026-10-04):** `interactions/modal.rs` and
  `interactions/modal_submit.rs` call `ensure_interactions_allowed` BEFORE their permission
  calculation. Reaching them requires a valid interaction id from that channel, a
  capability only a current or former viewer holds, so their order is left as is.
  **(#182)** Both now ALSO call `ensure_interactions_allowed_in(&channel,
  &permission_channel)` right after their `SendMessage` check, so a thread under a
  protected parent is refused too; that second check follows the permission check, as
  decision 18 asks.

The kind-dispatch leak of 6.1 (#131) is accepted for authorized viewers only. Since #155
and #156 the MLS routes enforce that too: for any caller (member, bot, unbound session), a
Text group whose channel is missing or that the caller cannot view gets exactly the
unknown-group answer (6.1 invariant).

**S4: state carried over when an EXISTING channel is protected (S4-W0, S4-D18, S4-PA-14,
S4-PA-19, #272).** Every refusal below runs after the route's first authorization (the
refusal placement above):

| State | S4 |
|---|---|
| Threads | keep refusing protect; the preflight lists them ("Delete N threads first") (O-11) |
| Pins | kept; the pinned listing serves pre-boundary rows (7.5 "S4") |
| Webhooks | kept; execute and edit already refused (above); the preflight shows them inactive |
| Follows (as target) | kept (crosspost already skips a protected follower, above) |
| Scheduled messages pending | after the protect commit, `ScheduledMessage::cancel_all_for_channel`, best effort (the B30 delivery refusal above is the backstop) |
| Polls | after the commit, open polls are closed (`Poll::close`); `resolve_open_poll` in `poll_vote.rs` refuses `ChannelProtected`, and so does `poll_end.rs`. **As built (S4-W2):** `Poll::close_open_for_channel`, then one `PollClose` per closed poll (servable rows only under R-FANOUT, "Carried-over closes" below); `resolve_open_poll` serves `poll_vote` and `poll_unvote`; both refusals run right after ViewChannel and before the poll is read, so ending an already-closed poll on a protected channel is now `ChannelProtected` too; `poll_create.rs` refuses since S1 |
| Softres | confirmed unchecked at `8c263217` (S4-PA-14): `softres_reserve.rs` and `softres_manage.rs` refuse `ChannelProtected`; open sheets are closed after the commit, like polls. **As built (S4-W2):** open sheets are LOCKED (`SoftResSheet::close_open_for_channel`, then one sheet update each, servable rows only under R-FANOUT); the refusal covers reserve and unreserve (`resolve_open_sheet`) and edit, lock and unlock (`resolve_managed_sheet`: an unlock would reopen a sheet), right after ViewChannel and before the sheet read. Answers that change: a reserve on a sheet protect locked was 410 `SoftResLocked` and is now 400 `ChannelProtected`; a non-manager's edit, lock or unlock is now `ChannelProtected` (it precedes the manage check). `softres_create.rs` refuses since W2 |
| Reads during a pending wipe | `poll_fetch.rs`, `poll_voters.rs`, `softres_fetch.rs` and `softres_export.rs` answer `NotFound` for a wipe-pending row (S4-PA-14). **As built (S4-W2; planner ruling: the rule covers EVERY serving route):** a poll or sheet is served only while its parent message is servable under the read target's view (`ProtectedReadView::of_read_target`, a thread judged by its parent), which also refuses a stray and a missing parent. The single routes (`poll_fetch`, `poll_voters`, `softres_fetch`, `softres_export`) answer `NotFound` as for a poll or sheet of another channel; the bulk routes (`polls_fetch_bulk`, `softres_fetch_bulk`) drop it; the event lookup `GET /events/event/<id>/softres` (`routes/events/softres_lookup.rs`) answers a non-servable sheet with the same `NotFound` as "the event has no sheet", byte-identical (the error's `location` never serializes, #158), after its existing event-view and sheet-channel ViewChannel checks. Each runs after the route's ViewChannel check; `softres_export` now answers `NotFound` before its manage check (`MissingPermission`). Broadcasts follow the same rule (7.5 "S4", R-FANOUT) |
| Carried-over closes (As built, S4-W2) | the three closes above run after every successful protect, the N3 retry included, best effort: each failure is reported to Sentry and the protect stays answered; the routes' refusals are the backstop. **Planner ruling R-FANOUT (As built, S4-W2):** the polls are still closed and the sheets still locked, but `PollClose` goes out only for polls whose parent message is servable after the protect, and the sheet update only through `publish_sheet_update`'s servability gate (7.5 "S4"); so a protect with a `wiped` genesis publishes none of them (clients purge on the `ChannelUpdate`), and a kept-history protect still publishes both |
| Server system-message channel | the preflight lists it; the owner unsets it first (S4-PA-19; 6.3 "S4") |
| Reactions, unread and ack state, embeds | kept |
| Attachments | kept and served pre-boundary; `Draft.ts` refuses plaintext uploads, and encrypted channel files follow S3 (S3 plan 2.8 asks S4 to say so) |
| Voice, announcement | still refused |

### 7.5 Other server behavior

- **pushd**: a protected message produces a generic notification (body "New message", no
  content, no preview); `SuppressNotifications` is honored (a stored `flags` of `1`, via
  `has_suppressed_notifications`; 7.3).
  **DECISION (W2), #140:** in S1 a protected message produces no push at all, because the
  stored shape forbids mentions (2.6). `PushNotification::from` and pushd still redact as
  defense in depth. The v0 builder treats a message as protected when it carries
  `encrypted` OR its channel is a protected `TextChannel` (so a stray plaintext row is
  redacted too); it then uses the body `PROTECTED_PUSH_BODY` ("New message") and no image.
  **(W2a audit, #155)** The message it embeds is built from an ALLOWLIST, not a denylist:
  only `id`, `nonce`, `channel`, `author` and `flags` are copied, and nothing else is.
  W2a stripped a named set (`encrypted`, `content`, `attachments`, `embeds`, `forwarded`),
  which would silently pass any field added to `Message` later. pushd's two content
  consumers (`inbound/message.rs`,
  `inbound/mass_mention.rs`) both render through `render_notification_content`
  (`pushd/src/utils/renderer.rs`), which applies the same redaction.
- **History reads drop strays (R15 backstop; DECISION (W2), #139).** #124's "drop or flag"
  is DROP. `Message::is_servable(channel_protected)` is false for a row without `encrypted`
  in a protected channel.
  - `Message::fetch_with_users` takes a required `channel_protected: bool` and drops
    non-servable rows right after `fetch_messages` and BEFORE `referenced_user_ids`, so a
    dropped stray's author is not returned in `users` / `members`. Each drop is reported
    to Sentry (ids only).
  - The safety-snapshot builder (`SnapshotContent::generate_from_message`, reached from
    `report_content.rs`) filters its context the same way and yields nothing for a
    non-servable REPORTED message; a failed channel read fails closed.
    **(W2 audit B3 and C10, #183)** A channel (or a thread's parent) that no longer
    exists (`NotFound`) now gives NO server-side copy, like a stray, and the user's report
    is still filed without it; before, such a report failed (404). Any other read error
    still fails closed. A thread is judged by its parent here too (#182).
    `create_system`'s matching missing-channel skip now has its test.
  - **A thread is judged by its parent (W2 audit B1 (b), #182):** the single fetch, the
    history query and the search (pinned listing included) pass `channel.is_protected() ||
    permission_channel.is_protected()` as `channel_protected`, so a stray in a thread
    under a protected parent is dropped too.
  - A single fetch of a stray is `NotFound`. A search with a query on a protected channel
    returns nothing; the pinned listing keeps working.
  - The drivers' fetch paths are untouched, so `message_delete` can still find and remove
    a stray.
  - A dropped row shortens the oldest history page (R19).
- **Delete cascades**: `channel_delete.rs` and the bulk server delete remove the channel's
  entitlement, seats and seat list, close the open Text group and delete its commits.
  **DECISION (W2), #142:** `Channel::delete` calls `delete_protected_channel_data` for EVERY
  `TextChannel`, unconditionally (an unprotected channel can still hold an entitlement), as
  the last cascade step before the delete event and the row delete. `Server::delete` loops
  over the server's channel ids.
  **Amended by the W2 audit C7 and C4 (#180).** `delete_protected_channel_data` now
  DELETES every Text group row of the channel, open or closed (successors included), with
  their commits and join intents, instead of closing the open one: the channel goes with
  the cascade and its Text group ids derive from its id, so nothing would ever read them
  again. The typed read of those groups is kept on purpose: a Text group that does not
  decode fails the cascade (and the delete) closed. `Server::delete` loops over the union
  of `server.channels` and the channel ids of the server's entitlements (R20). A server
  delete that fails part way is repaired by retrying it (R20, C8). Sweeping expired and
  released seat rows is a followup (S2/S5 retention).
  **S3 (BE-FR3, #356; B4, #371).** The cascade also covers the channel's files: after its
  transaction has committed, `delete_protected_channel_data` marks every live, unheld blob of
  the channel `Deleted { ChannelDeleted }`, and a failed mark is an error, so the channel row
  stays and the delete can be retried. A message delete (`Message::delete`,
  `Message::bulk_delete`) marks the blobs of its messages `MessageGone` before it deletes the
  rows. The objects are removed by the sweep, no sooner than 15 minutes after the mark (BE-FR4,
  #372). Details: 7.7.5. The ban prune and account deletion mark as well (#383).
- **Events**: **DECISION (W0):** S1 adds no new websocket events. Clients refresh
  `GET .../seats` and `GET .../text_group` on channel open, on every processed commit, on every
  `ProtectedChannelResecuring` error and every 60 s while the channel is open. S2 adds push
  events.
- **S2 replaces "no new events" (S2-W0, #205; S2-D18).**
  `EventV1::ProtectedChannelChanged { id: String, scope: Vec<String> }`, `scope` items
  `seats` or `text_group`, published on the CHANNEL topic `.p(channel_id)` (viewers only; no
  user ids in the event). Emitters, with their scopes (as built in S2-W2 and the W2 wave
  audit fixes, MAJOR-1):
  - a seat PUT or protect that changed the list (this also covers `signer_lost` being
    cleared, 4.3 step 7): `seats`;
  - the reconciler: ONE `seats` event per channel that released someone (6.3), even when
    the release also queued a pending removal on the open Text group;
  - every server-forced release (`Member::create`, both releases of
    `Member::remove_with_outcome`, both of `User::delete`, the ban's own release):
    `["seats", "text_group"]` for each channel the release returned, right after each
    release that succeeded and never after a failed one (6.3 "Server-forced removal");
  - a device revocation (including `signer_lost` being set) and the sweep's repair:
    `text_group`;
  - a won Text commit whose pending lists shrank: `text_group`. The route decides from its
    own group read; a read that raced another commit counts any commit with Removes as
    clearing, so the event may be needless. It can be missing in one narrow race: a pending
    entry added after the route's read and cleared by this commit is not seen, and the
    members keep a stale "pending" view until their polling refresh (fails closed; a
    followup returns the cleared lists from the transaction).

  Clients refetch (debounced) and run the removal duty (6.3) on the event, whatever its
  scope. No
  push notification in S2. stoat.js types it in `events/v1.ts` and routes it to
  `client.e2ee.onEvent` (S2-D44). The polling above stays as the backstop.
- **Audit (S2-W0, #205, #221).**
  `ProtectedSeatsUpdate { channel, released, seated, reason }` and
  `ProtectedSeatRelease { channel, user, cause }` (6.3), served by the audit-log fetch only
  to readers with ViewChannel on the entry's channel, filtered inside the fetch loop before
  the page's users are collected (6.3 "Removal reasons" names the refill and its residuals).
  Entries of a deleted channel are hidden from every reader, the owner included (W2 wave
  audit ruling 9). Only the reconciler records `ProtectedSeatRelease`; its `cause` is the
  reason released for (`access_lost`), never `device_never_joined` (ruling 12). Kick, ban,
  leave and account deletion record no `ProtectedSeatRelease`; a kick or a ban records only
  its `MemberKick` or `MemberBanAdd` entry.
- **Reveal carries `protected` (DECISION (W2), #149).** bonfire caches hidden server
  channels, and on a hidden-to-visible `ChannelUpdate` it emits the CACHED copy as a
  `ChannelCreate`. A socket that missed the protect `ChannelUpdate` (an N3 landed-but-5xx
  protect never emitted one) would then see the channel without `protected` and never set
  its 9.4 pin. It fails closed (the server refuses plaintext sends), but the pin is lost.
  So when the revealed copy came FROM THE CACHE (uncached channels are already fetched
  fresh), bonfire routes the id through `reveal_channels`, which re-reads the channel,
  recomputes visibility on the fresh row, caches it, and emits nothing if the fresh row is
  hidden again or the read fails. Protect and the N3 re-emit publish on the server topic
  (7.2). No new event TYPE is added.
  **W3/W4 note:** a visibility loss reaches the client as a synthetic `ChannelDelete { id }`.
  The client MUST NOT wipe protected group state (native text tables, owner pin, the 9.4
  pin) on it: permission loss keeps the seat in S1 (6.4), and the channel may be revealed
  again.
- **S4 additions (S4-W0, #273).**
  - **Read rule (S4-D15). S4 replaces `is_servable(channel_protected)`** of "History reads
    drop strays" above with `ProtectedReadView { protected: bool, boundary: Option<String>,
    wiped: bool }` and `Message::is_servable(&ProtectedReadView) -> bool` (pinned names): an
    `encrypted` row always passes; a plaintext row passes only when `!protected`, or when
    `boundary == Some(B)`, its id is at or below B, and `!wiped`. `wiped` is true from the
    moment the wipe is `Requested` (S4-D21), not only once it is `Done`. A thread is judged by
    its parent (#182): its view is the parent's. Every call site changes in ONE atomic lane
    (S4-PA-13): `fetch_with_users` and its callers `message_query.rs` and
    `message_search.rs`, `message_fetch.rs` (single fetch, `NotFound`),
    `safety_snapshots/model.rs` (both sites and the source-text needle its W2 test pins),
    `report_content.rs`, and the test callers (`message_search.rs`, `util/test.rs`).
  - **Filter in the query (S4-PA-15).** Both drivers' history and search queries add the
    servable predicate on a protected channel: `encrypted` present OR (`_id <= B` AND not
    wiped); on Mongo `{ encrypted: { $ne: null } }` OR `{ _id: { $lte: B } }` (the latter
    only while not wiped), the exact complement of the job's `encrypted: null`. Pages are full
    and no empty page appears mid-history. The post-filter stays as a backstop and reports to
    Sentry only a TRUE stray (a plaintext row above B, or on a channel without a boundary),
    never a wipe-pending drop. Content search on a protected channel still returns nothing
    (O-12).
  - **`history_wipes` crond job (S4-D22, S4-PA-9, S4-PA-21).** NEW
    `crates/daemons/crond/src/tasks/history_wipes.rs`, registered in `tasks/mod.rs` and
    `main.rs` (one atomic lane). Each run finds channels whose `protected_history.wipe` is
    `Requested` and, per channel: (1) claims an atomic per-channel lease (the
    `scheduled_messages.rs` precedent; an expired lease lets another replica resume); (2)
    re-reads the legal hold (`server_legal_holds`, 2.9) before EACH batch and, while one is set, releases the lease and
    stops (the wipe stays `Requested`, never `Done`); (3) reads up to `history_wipe_batch`
    ids from `{ channel, _id: { $lte: B }, encrypted: null }` (the Rust view: plaintext =
    `encrypted.is_none()`, so an encrypted row is NEVER touched, whatever its id; B is the
    STORED `protected_history.boundary`, never a client value, planner ruling F3); (4) per
    batch, collects the
    file ids of `attachments` AND `forwarded.attachments` and marks those files deleted (the
    Reference driver marks them too; its `reference.rs` TODO is closed here), closes and
    deletes the polls and softres sheets of those rows with their votes and reservations, then
    `delete_many` by those ids (pins and reactions go with the rows, O-14); (5) when a batch is
    empty, sets `wipe = Done { at, count }` (`count`: rows deleted over every run;
    **DECISION (S4-W0)**: the lease document carries the running count), writes the audit
    entry, recomputes `last_message_id` from the newest remaining row (or `None`), clears
    `channel_unreads.mentions` entries that name deleted ids, and emits the
    `ChannelUpdate`. Idempotent and resumable after a crash at any point; both drivers. Scope
    (O-14): everything in the channel at or below B (threads are already refused).
    **As built (S4-W2; planner ruling R-WIPEJOB as amended, F3, #312, #314; verified final,
    `history_wipes.rs` `1b2fe193`, then the fix round's FX-A at `1c14a0a6`).** Registered in
    crond's `main.rs` and `tasks/mod.rs`.
    Every tick (60 s) pages the ids of channels whose stored `protected_history.wipe.state` is
    `requested` (`fetch_channel_ids_with_requested_wipe`, 100 per page in `_id` order; an
    `_id` that is not a string fails the page closed; the scan has NO index, so it scans
    `channels` every tick, and a partial index on `protected_history.wipe.state` is a
    follow-up for the next migration bump, audit F7, with no S4 migration change, 2.7) and,
    per channel:
    1. claims the lease (2.10; holder `crond-<ULID>`, one per task run; 5-minute TTL, renewed
       by every batch); another replica's live lease: skip the channel;
    2. re-reads the channel: unless it is a protected `TextChannel` whose wipe is `Requested`
       with a non-empty stored boundary B, DELETES the lease row (no run will resume it) and
       stops. B is read from the channel row on every run, never taken from a client (F3);
    3. per batch of `history_wipe_batch_size()` rows (7.1 "S4"), in this order:
       1. reads the legal hold (held: releases the lease, keeping its count, and stops; the
          wipe stays `Requested`). A hold set during a batch lets that one batch finish,
          which is what "before EACH batch" means;
       2. `fetch_history_wipe_batch(channel, B, n)` (`_id <= B`, `encrypted` null, `_id`
          ascending; Mongo fails closed on an undecodable row). **(Fix round, audit F1.)**
          The driver reports NOTHING to Sentry: an undecodable row returns a plain database
          error and the decode error itself is dropped, neither reported nor logged (it
          could carry message text); the job's report (step 5) is the only one;
       3. marks the files of the rows' `attachments` and `forwarded.attachments` deleted.
          **(Fix round, audit F4.)** The Reference `mark_attachments_as_deleted` skips an
          unknown file id, as Mongo's update does;
       4. deletes the rows' polls, then their softres sheets (`Poll::delete_for_messages`,
          `SoftResSheet::delete_for_messages`): deleted only, never closed first, and no
          events (the rows are already unservable); this replaces (4)'s "closes and deletes";
       5. removes those ids from the channel's `channel_unreads.mentions`
          (`remove_mentions_of_messages`, PER BATCH: by `Done` the ids are gone and the
          lease keeps only a count; this replaces (5)'s clearing). **(Fix round, audit F3.)**
          It runs BEFORE the delete, so a crash between the two can never leave a mention of
          a deleted row; this supersedes the R-WIPEJOB amendment's "right after
          `delete_messages_by_ids`" (a crash may instead leave rows whose mentions are gone,
          which the next run deletes);
       6. `delete_messages_by_ids(channel, B, ids)`, itself bounded by B and by `encrypted`
          null (F3), so nothing above B and no encrypted row is ever deleted (plaintext =
          `encrypted.is_none()`);
       7. advances the lease by the deleted count; `false` (the lease lapsed and another
          replica took it): stop WITHOUT releasing, the new holder carries on;
    4. on an empty batch: `complete_history_wipe(channel, at, count)` writes `Done { at, count
       }` ONLY over a stored `requested` (`at` in whole milliseconds), so it is written once.
       `false` (another replica finished, or the channel went): delete the lease row and
       nothing else. `true`, in this order: the `ChannelHistoryWipe` entry with the count (no
       actor); `last_message_id` set to `fetch_newest_message_id` (encrypted rows count)
       through `reset_last_message_id_after_wipe`, which writes only while the stored id is
       absent or at or below B, so a send above B is never moved back; `ChannelUpdate {
       protected_history }` on the server topic; the lease row deleted;
    5. a failing channel stays `Requested` with its remaining rows: the batch read fails
       closed on a poisoned (undecodable) row, and any database error stops it the same way.
       Its lease is released with its count, the error is logged on every tick, and the pass
       goes on to the next channel. **(Fix round, audit F1.)** This is the ONE Sentry report
       of a failing channel, once per process per channel (the `reported` set): a fixed text
       with the channel id and the source location the error was raised at, NEVER the error
       itself, e.g. "history wipe of channel <id> failed and stays requested (raised at
       <file:line:col>)".

    `count` is a lower bound (2.10): a crash between a batch's delete and its lease advance
    undercounts by at most one batch.
    **Departures from R-WIPEJOB, ruled ACCEPTED by the planner:** (a) a channel that is gone
    or no longer `Requested` after the claim has its lease row DELETED, not released (step
    2); (b) the steps after `Done` are best effort: each failure is logged and sent to Sentry
    and the remaining steps still run, and `Done` is never revisited (step 4); (c) a batch
    that reads rows but deletes none is an error (`HISTORY_WIPE_STUCK`, it would otherwise
    loop) and is handled as a poisoned row (step 5); since F3 such a batch has already removed
    its rows' mentions, which is accepted, because those rows are unservable anyway.
    **Coverage (fix round):** the lease-lost stop, the STUCK batch, a hold before the first
    batch and the job running with `history_setting` off have tests.
  - **Wipe reads and purge (S4-D21).** Pre-boundary plaintext is unservable from the moment
    the wipe is `Requested`. The server emits `ChannelUpdate { protected_history }` on the
    SERVER topic (as protect, #149) when the wipe is requested and when it is done; stoat.js
    purges cached PLAINTEXT rows with an id at or below B on it (the `UserPlatformWipe`
    precedent), never encrypted rows.
  - **Broadcasts follow the read rule (planner ruling R-FANOUT, #315).** S4-D21's
    "unservable from the moment the wipe is `Requested`" covers BROADCASTS too: no event may
    carry the state of a poll or a softres sheet whose carrying message is not servable
    (`Message::is_servable` under the read target's view, as the read routes of 7.4 "S4").
    **As built (S4-W2):**
    - `publish_sheet_update` (`delta/src/util/softres.rs`) reads the sheet's channel,
      resolves its permission target (a thread is judged by its parent) and returns WITHOUT
      sending when the carrying message is not servable; the sheet stays as written (a lock
      still lands). That gates every caller: the manage routes, the event-cancel hook
      `lock_linked_softres_sheet` (unchanged; it already called the util) and protect's
      carried-over close. On an unprotected channel its only extra read is the channel
      fetch. **(S4-W2 fix round, audit F5.)** The gate (`sheet_may_be_published`) reads the
      sheet's channel, its permission target and the carrying message. A failed read is
      reported to Sentry and answers `Ok` with nothing sent, so the gate fails CLOSED and
      never turns a landed edit, lock or unlock into an error. A `fetch_reserves_for_sheet`
      error after the gate still returns as before, so in that one case a manage route can
      still answer an error after its write. The gate's thread path is tested.
    - Protect's carried-over close still closes the polls and locks the sheets (7.4 "S4"),
      but publishes `PollClose` only for polls whose parent message is servable after the
      protect (`poll_is_servable`), and the sheet updates through the gate above. So a
      protect with a `wiped` genesis publishes no `PollClose` and no sheet update (clients
      purge on the `ChannelUpdate` above), while a kept-history protect still publishes both.
    - **crond `poll_expiry` (fix round, audit F2).** An expired poll is still closed, but
      WITHOUT a `PollClose` when its parent row is not servable, judged by
      `ProtectedReadView::of_read_target` and `Message::is_servable` (crond's own
      `poll_is_servable`, the rule of delta's). A missing channel, thread parent or parent
      message counts as not servable, so a missing channel's poll now closes quietly. On an
      unprotected channel the parent message is not read, but the channel is read once per
      expired poll. Known window: a wipe requested between the check and the close still
      publishes that one `PollClose`; the delta routes have the same window.
    - The sheet servability check lives in ONE helper,
      `crate::util::softres::sheet_is_servable`, used by the fetch, export and lookup routes
      and by `publish_sheet_update`; polls use `poll_is_servable` (`poll_fetch.rs`).
  - **Audit (S4-D19, S4-D22).** New `AuditLogAction::ChannelProtect { channel, boundary:
    Option<String>, wiped: bool }` (protect today only writes `log::info!`) and
    `ChannelHistoryWipe { channel, count: Option<u64> }`. **DECISION (S4-W0):** the wipe route
    writes `count: None` (requested; the plan's "the audit entry" of the route) and the job
    writes `Some(count)` at `Done`. Both name a protected channel, so the #221 ViewChannel
    filter of the audit-log fetch covers them; the `#[serde(other)] Unknown` catch-all stays.
    **As built (S4-W2).** Both are unit variants of `AuditLogAction` (database and v0), and
    their data rides on the entry, as `ProtectedSeatsUpdate`'s does: `channel` is the
    channel; `ChannelProtect` has `changes` `[{ key: "boundary", new: String(B) }, { key:
    "wiped", new: Bool }]` (no `new` for `boundary` without one); `ChannelHistoryWipe` has
    `[{ key: "count", new: Int(rows) }]` from the job at `Done` and no change from the route
    (the design's `count: None`). Protect writes its entry only when it wrote (not on N3),
    the wipe route only when its list landed, the job only when its `Done` write landed.
  - **Delete cascades.** `delete_protected_channel_data` also deletes the channel's history
    links (2.8), both drivers. **As built (S4-W2):** inline, not through
    `delete_mls_history_links_for_group` (2.8); and the channel's `history_wipe_leases` row
    (2.10), both drivers: on Mongo inside the cascade's transaction (a missing row or
    collection is not an error); on Reference under the lease lock alone, after the other
    removals, so not atomic with them (an orphan lease is inert).
  - **Events (fix F9, #293).** `ProtectedChannelChanged` gains the scope `history`, emitted
    on a PUT with `?contest=true` at most once per group per 5 minutes (a per-group timestamp;
    a suppressed contest still writes its AUDIT line). Clients treat it as a hint: the owner's
    notice needs its own native signed-mismatch check (3.14.6). **As built (S4-W2):** the
    timestamp is kept per delta process, so each replica may emit one (6.1 "S4").
  - **Generic protected push (plan S8-O4; As built, S4-W2, #316).** Defense in depth: no
    protected message reaches pushd today (#140). pushd learns protection from the
    notification itself, with no new field: `encrypted` present OR the channel copy is a
    protected `TextChannel` (`pushd/src/utils/protected.rs`, `is_protected`).
    - **Source (`v0::PushNotification::from_with_hosts`, `models/src/v0/messages.rs`;
      amends #140).** For a protected message the queued notification carries a `TextChannel`
      copy FLAGGED `protected: true` (so a stale unflagged copy still marks it once
      `encrypted` is stripped), the app logo as `icon` (never the author's avatar) and no
      `image`; other channel kinds pass unchanged (a protected DM or group cannot exist).
    - **Builders (`apn.rs`, `fcm.rs`, `vapid.rs`, `unifiedpush.rs`).** The title is
      `PROTECTED_PUSH_TITLE` ("New message") and the body `PROTECTED_PUSH_BODY`; no author
      name, no `#channel` name, no avatar URL. Routing ids only, the channel id and the message
      id: APNs `thread_id` (the channel id) and the app `url`; FCM, and UnifiedPush through
      FCM's `notification_data`, `ProtectedMessage { message, channel, title, body }`; web push
      `{ title, body, tag: <channel id>, url }`.
      `render_notification_content` answers the generic body unparsed.
    - **Amends #155 (S4-W2 fix round, audit F6).** The queued notification itself names
      neither the author nor the channel. For a protected message, `author` is the generic
      title "New message" (the same literal as pushd's `PROTECTED_PUSH_TITLE`; the models
      crate cannot reach pushd's constant). The `TextChannel` copy carries `name: ""`, no
      `description` and no `icon`, alongside the flag, the logo `icon` and no `image`. The
      copy keeps `id`, `server` and `protected: true`; its other fields pass unchanged. The
      #155 allowlist keeps the message's `author` id, because pushd's mass-mention fan-out
      (`inbound/mass_mention.rs`) uses it to skip the author, and `Message.author` is a
      non-optional `String`. pushd still forwards only the message id and the channel id.

### 7.6 New errors (`revolt_result`, all status-mapping files)

| Variant | Fields | HTTP |
|---|---|---|
| `ProtectedChannelResecuring` | `reason: String` (`pending_removal` on a send, and from W0-fix3 also on an Add commit while removals are pending, 6.1; `stale_epoch`, `stale_group`, `not_member`; and from W0-fix2 `stale_seat_list` on a Text commit, 3.12.2) | 409 |
| `NotSeated` | none | 403 |
| `SeatCapReached` | `max: usize` | 400 |
| `ChannelProtected` | none | 400 |
| `ProtectedFieldRefused` | `field: String` | 400 |
| `DeviceCapReached` (W2, #137) | `max: usize` | 400 |
| `SeatListNamesRemovedUsers` (W2 audit C1, #179) | `users: Vec<String>` (sorted user ids) | 400 |
| `RemovalReasonRequired` (S2, #205) | none | 400 |
| `ProtectedHandoverRequired` ([S2b], S2-D25) | `channel_ids: Vec<String>` | 400 |
| `ProtectHistoryMoved` (S4, #274) | none | 409 |
| `HistoryLinkExists` (S4, #274) | none | 409 |
| `ProtectedClientOutdated` (S4, the minimum text protocol; As built, S4-W2, #313) | `min: u32` (`2` today, `MIN_TEXT_PROTOCOL_V2`) | 400 |
| `ProtectedStorageFull` (S3, #337) | `used: i64` (the channel's `used + reserved`), `allowance: i64` | 409 |
| `ProtectedBlobInvalid` (S3, #337) | none | 400 |
| `ProtectedStorageShareFull` (S3 BE-FR1, #340) | `used: i64` (the uploader's live bytes in the channel, before this upload), `max_share: i64` | 409 |

`DuplicateNonce` (409, existing, `util/idempotency.rs`) is reused for a protected `cid`
replay (3.10, #153). `MlsCallFull { max }` (existing) is reused for the Text 100-leaf cap
(6.1, #137).

**S2 (S2-W0, #197, #204).** `ProtectedChannelResecuring.reason` gains `owner_device_lost` (a
send, or an Add other than the signer user's, while `signer_lost` is set, 6.1), and its
`pending_removal` now also covers `pending_device_removals`. A successor create over the
rate limit reuses `InSlowmode` (seconds in `retry_after`, 4.9). Native gains
`CatchUpLeafUnresolvable` (8.4). stoat.js adds the new error types to its lists (S2-D44).

**DECISION (W0):** the `reason` and `field` / `max` fields. The frontend needs the usual cast
for new `ErrorType`s (the `stoat-api` types are upstream).

**S4 (S4-W0, #274).** `ProtectHistoryMoved` (409): a protect genesis whose boundary is
older than a stored message (7.2 "S4"); returned only after the N3 check, nothing written; the
bridge re-signs with a newer boundary (4.9 "S4"). `HistoryLinkExists` (409): the same writer
user already stored different bytes for that holder epoch, or five distinct writer users
already did (2.8). Both join stoat.js's error lists and need the frontend `ErrorType` cast.
`HistoryLinkInvalid` is native only (8.4), never a server error. No other new server variant:
the history-link and wipe refusals reuse `FeatureDisabled { feature: "protected_history" }`,
`FailedValidation`, `InvalidOperation` and `ProtectedChannelResecuring { reason: "not_member" }`
(6.1 "S4", 7.2 "S4").
**As built (S4-W2).** One more S4 variant, from the plan's 2026-11-11 appendix (the doc named
it only in 8.3 "As built" and 9.2 until now): `ProtectedClientOutdated { min }` (400, a typed
body), the refusal of the minimum text protocol by `join_intent`, Text `groups_create`, an
Add in `commits_submit` and `welcome_fetch` on a v2 list (6.1 "S4"). It joins stoat.js's
error lists and needs the frontend `ErrorType` cast; the client maps it to "Update Sloga"
(9.2, S2-W4). The wipe route's `NotOwner` and the link PUT's `NotAuthenticated` are the
existing variants (7.2 "S4", 6.1 "S4").

**S3 (S3-B0, #337; addendum "Pinned names", lane B1d).** Two variants, appended after the
last existing one. `ProtectedStorageFull { used, allowance }` (409, a state refusal; not 413,
which proxies read as a body limit): a reservation that would take the channel past its
allowance (7.7.7; BE-FR1: no longer the share, which has its own variant, below).
`ProtectedBlobInvalid` (400): a
malformed `blob_ids` (2.6 "S3") or a failed claim (7.7.4: an id that is not this caller's
device's `Uploaded`, unbound blob in this channel, i.e. another user's or device's, another
channel's, already attached or deleted). Reused, not new: `ProtTankFrozen` (403, S5b) for
Frozen, Settling, Deleted and Terminated; `FeatureDisabled`, `NotAuthenticated`, `NotFound`,
`FileTooLarge { max }`, `FileTooSmall`, `ProtectedChannelResecuring`, `ProtectedFieldRefused`
and `DuplicateNonce`. The `status` tables in `rocket.rs` and `axum.rs` pin both new
statuses; their tests compile only under `--all-features`. Both join stoat.js's error lists and
need the frontend `ErrorType` cast (plan lane F1l).
**BE-FR1 (#340, lane FB).** A third variant, appended after `ProtectedBlobInvalid`:
`ProtectedStorageShareFull { used, max_share }` (409, a state refusal like
`ProtectedStorageFull`), a reservation that would take the uploader past their share
(7.7.7); `used` is the uploader's live bytes (`Reserved | Uploaded | Attached`) in the
channel before this upload. `ProtectedStorageFull` now answers only the channel allowance.
The share refusal names the
uploader's own bytes, never another member's, and comes only after the seat checks (7.7.3
step 8), so it is no oracle. It too pins its status in both tables, joins stoat.js's error
lists and needs the frontend `ErrorType` cast. The egress refusal (7.7.12) is no new
variant.
**B2 and BE-FR2 (#344, #345, #347).** No new variant. `ProtectedBlobInvalid` (400) gains a
third use: an upload whose length header is missing or malformed, or whose body is not
exactly the declared ciphertext, in length or in time (7.7.3 steps 7 and 9). The upload
route also reuses `MissingPermission { permission: "SendMessage" }` (403, step 5b) and
`ProtectedChannelResecuring { reason: "owner_device_lost" }` (409, step 6b). The fetch
route answers the one `InSlowmode { retry_after }` (429) for the member's share and for
the channel's budget (7.7.12). The client-facing table is 7.7.14.

### 7.7 S3 channel files (S3-B0, #326 to #338)

The server half of encrypted channel files: plan 2.2 (the blob, its routes, the claim, the
reconciler), 2.5 (the allowance), 2.6 (stages) and D-13 (size tiers), with the names pinned
by the addendum. Locked rules, every slice: no plaintext fallback (a refused file is never
sent as an Autumn upload); a fresh key per file, generated natively and carried only inside
the envelope (3.6.2), so channel files never dedupe; the server stores and serves ciphertext
and nothing more (no mime check, no extension check, no head sniff, no re-encryption); no
existence or permission oracle (every pre-entitlement refusal of 7.7.3 is the same 404).

#### 7.7.1 Data (lanes B1a, B1b)

**`protected_channel_blobs`** (both drivers), Rust `ProtectedChannelBlob`:

| Field | Type | Notes |
|---|---|---|
| `_id` (`id`) | String | ULID minted by the upload route |
| `channel_id` | String | the protected channel that owns the blob |
| `server_id` | String | BE-FR1 (#342): the channel's server, set at reservation and never changed; `insert_protected_blob_reserved` refuses an empty one. The sweep reads the legal hold of this id, so a hold outlives a channel delete (7.7.6, R36) |
| `uploader_user_id`, `uploader_device_id` | String | the caller and its session-bound device |
| `size` | i64 | ciphertext bytes |
| `bucket_id`, `path` | String | `path = ProtectedChannelBlob::object_path(channel_id, blob_id)` = `format!("e2ee_pc/{channel_id}/{blob_id}")`; stored on the row, and EVERY S3 access (write, read, delete, the S3c reaper) uses the stored `path`, never a recomputed one (Phase 4 F2) |
| `chunked` | bool | serde default `false`; `true` only for S3c sessions |
| `reserved_until` | `Option<Timestamp>` | Phase 4 slice 2: set on chunked rows only; `None` on one-shot rows and on old rows. A reservation whose `chunked` and `reserved_until.is_some()` differ is refused. Create, part and complete move it; the idle pass reads it (7.7.17) |
| `state` | `ProtectedBlobState` | `Reserved`, `Uploaded`, `Attached`, `Deleted` |
| `message_id` | `Option<String>` | set by the claim; skip if `None` |
| `deleted_reason` | `Option<ProtectedBlobDeletedReason>` | `Orphan`, `MessageGone`, `ChannelDeleted`, `Purged`, `StorageLimit`, `Aborted`, `Reconciled` (BE-FR4, #372); skip if `None` |
| `held` | bool | serde default `false`; S9's legal hold (below) |
| `created_at`, `updated_at` | Timestamp | `updated_at` moves on every state change |

Indexes (2.7 "S3 migration block"): `{channel_id, state}`, `{message_id}` sparse,
`{state, updated_at, _id}`, `{channel_id, uploader_user_id, state}`. Revision 88 (Phase 4
slice 2) adds `protected_channel_blobs_chunked_reserved_until`, `{state, reserved_until, _id}`,
partial on `chunked: true`, for the idle pass (7.7.17).

**B4 (#366): the third one, `protected_channel_blobs_state_updated_id`, ends in `_id`.** The
sweep and the orphan listing read it in `(updated_at, _id)` order. A bulk mark gives many rows
one `updated_at`; without the id a page could not tell where the last one ended inside such a
run, and every page would need a sort. A Mongo test explains both listings, first page and
later ones, and the storage page: no collection scan and no blocking sort.

**`protected_channel_storage`** (both drivers), Rust `ProtectedChannelStorage { id (=
channel_id), used: i64, reserved: i64, extra_bytes: i64, version: i64 }`: a cache of the
live rows, kept apart from the entitlement doc (`upsert_entitlement_attempt` replaces the
whole entitlement, and S5 adds writers). A missing doc reads as zeros. Every reserve, commit
and release bumps `version`.

**State machine.** `Reserved` (quota held, bytes in flight) -> `Uploaded` (object complete,
unbound) -> `Attached { message_id }` (claimed by exactly one message) -> `Deleted { reason }`
(object queued for the sweep) -> row removed. `Reserved` and `Uploaded` may also go straight
to `Deleted` (`Aborted`, `Orphan`, `ChannelDeleted`, `Purged`). Live states are
`Reserved | Uploaded | Attached`; they count toward the allowance and the share cap.

**Deleted reasons.** `Aborted`: the upload route failed after the reservation (stream error,
length mismatch, a wrong field, a body that stalled or ran past its deadline; 7.7.3).
`Orphan`: reconciler arm (a). Phase 4 slice 2 (7.7.17): a chunked upload writes `Aborted`
when it is given up, refused mid-way, expired, cut off by lost access or released by the
owner, and `Orphan` when it sits idle past `reserved_until`. `MessageGone`: a message delete
fast path.
`ChannelDeleted`: the channel and server delete, after its cascade (7.7.5).
`Purged`: the S5 purge,
Terminated included. `StorageLimit`: reserved for the spec's prune-on-quota, which D-2
rejected; nothing writes it while D-2 stands (7.7.7). **`Reconciled` (BE-FR4, #372):**
reconciler arm (b), whatever the cause; B4 had it write `MessageGone`, `ChannelDeleted` or
`Purged` by cause. The reason is stored by name. A name a build does not know does not decode,
so that build's listings read past the row and its object is kept (7.7.5); every build older
than `Reconciled` is such a build (7.7.15).

**`held` (S3-PA M-5).** Reserved now for S9, which owns setting it (S9 puts the blobs of a
reported message under hold before messages are deleted). A held row is skipped by every
delete method (`mark_protected_blobs_deleted_for_messages`, `..._for_channel`,
`mark_protected_blob_deleted`), every
reconciler arm, the sweep and the purge: it stays in its state, keeps its object and keeps
counting toward the allowance. The claim is the one move `held` does not stop (#354, 7.7.4).
Member access is unchanged by `held`; a held row that is not
`Attached` (or the uploader's `Uploaded`) answers 404 like any other (staff access to held
evidence is S9's own path). Test: a held blob survives a message delete, a channel delete
and the S5 purge, on both drivers.

**Driver trait `AbstractProtectedChannelBlobs`** (both drivers; the addendum's signatures are
normative): `insert_protected_blob_reserved`, `mark_protected_blob_uploaded`,
`fetch_protected_blob`, `claim_protected_blobs`, `mark_protected_blobs_deleted_for_messages`
(BE-FR3: a list of message ids; B1 had one id, `..._for_message`),
`mark_protected_blobs_deleted_for_channel`, `mark_protected_blob_deleted` (added 11-27 from
B0's gap note, 7.7.3), `fetch_protected_blobs_to_sweep`, `delete_protected_blob_row`,
`fetch_stale_protected_blobs`, `fetch_attached_protected_blobs_page`,
`recount_protected_storage`, `fetch_protected_storage`, from BE-FR1 (#341)
`add_protected_channel_egress`, from BE-FR2 (#347)
`add_protected_channel_egress_for_user` (7.7.12) and, from B4 (#366),
`fetch_protected_storage_channels_page`. The pre-flag round (#383) adds
`protected_channel_egress_fits_for_user` (7.7.12) and the reconciler's five reads,
`fetch_protected_blob_majority`, `fetch_message_majority`, `fetch_channel_majority`,
`fetch_channel_entitlement_majority` and `fetch_server_legal_hold_majority` (7.7.5 "Why the
grace is enough"), and `recount_protected_storage` now answers what it did
(`ProtectedRecount`: `Unchanged`, `Healed`, `GaveUp`; 7.7.7).
Mongo uses one transaction where a method moves a
row and the storage doc together; Reference does it under its lock. The two bulk marks
(`..._for_messages`, `..._for_channel`) are that per page on Mongo (7.7.5 "Pages", #357) and
return how many rows they moved.

**The reconciler's listings (B4, #366).**

- `fetch_protected_blobs_to_sweep(after: Option<(Timestamp, String)>, limit: i64)`: `Deleted`;
  `fetch_stale_protected_blobs(older_than: Timestamp, after: Option<(Timestamp, String)>,
  limit: i64)`: `Reserved | Uploaded` with `updated_at` before `older_than`. Both are unheld
  rows in `(updated_at, _id)` order, strictly after `after`, which is the `updated_at` and the
  id of the last row of the page before (`None` starts). B1 had no cursor: rows that stay (a
  legal hold, an object that cannot be deleted) would have filled every page for ever.
- `fetch_attached_protected_blobs_page(after_id: Option<String>, older_than: Timestamp,
  limit: i64)`: unheld `Attached` rows with `updated_at` before `older_than`, by ascending id
  after `after_id`. Same signature; it now names its index, `hint({ _id: 1 })`: the find has no
  limit (7.7.5 "Rows that cannot be decoded"), and without the hint Mongo may pick a plan that
  sorts every attached row for each page. **BE-FR4 (#378):** the test above explains this
  listing too, from the two finds the driver really sent (hint included).
- `fetch_protected_storage_channels_page(after_id: Option<String>, limit: i64) ->
  Vec<String>`: the ids of the channels that have a storage document, ascending, after
  `after_id`.
- A page holds at most `limit` rows, and none for a `limit` of zero or less. A page shorter
  than `limit` is the end of the listing.
- Both drivers order and compare timestamps in whole milliseconds, the precision Mongo stores;
  Reference keeps the full value and cuts it for the comparison, so one cursor means the same
  place in both.

**Reference lock order (BE-FR1, #343).** The three S3 maps come LAST, after every map of
the 2.5 (d) order and the Prot maps: `... -> e2ee_queue -> ... -> prot_store_cursors ->
protected_channel_blobs -> protected_channel_storage -> protected_channel_egress`. The two
order lists in code (`models/protected_channels/ops/reference.rs` and `models/prot/mod.rs`)
carry the same tail. B1a's methods take `protected_channel_blobs` then
`protected_channel_storage`; a path that adds the egress map takes it after both. **BE-FR3
(#353, #356) replaces "the S3 cascade and purge of 7.7.5" as the paths that hold an S3 map
with an earlier one.** Only the claim does: `insert_message` holds `channels`, then
`messages`, then `protected_channel_blobs`, and not `protected_channel_storage` (a claim
moves no bytes). The channel cascade and the S5 purge call the mark while they hold no map;
it takes its own two.

**Stored raw.** No server-key wrap and no `key_id` (Phase 4 5.3), under the `e2ee_` prefix.
`rekey_files` keeps every `e2ee_` key (`orphan_verdict`), so `e2ee_pc/*` objects are never
deleted as orphans. This is a regression TEST, not a code change (lane B2f; S3-PA
MINOR-1).
**B2 (#349) corrects B0's reason for "never re-keyed"** (B0: the tool's `distinct` over
`key_id` cannot find a raw row, "and the tool knows the collection"). The tool's `migrate`
pass selects legacy rows by `{ key_id: null, iv != "" }`, and a raw row, which has neither
field, WOULD match that filter. Channel blobs are safe only because the tool never reads
`protected_channel_blobs`: it reads `attachment_hashes`, `e2ee_blobs` and `upload_sessions`
(and its own journal). **Rule, for every later slice (S3c and Phase 4 included): never
store a protected row in a collection the re-key tool reads.** Two tests pin it
(`protected_channel_blobs_are_kept`, `raw_protected_rows_are_never_selected_for_rekeying`;
the second also scans the tool's source for the collection name).
**Amended by OD-R5-1 (Phase 4 slice 2; 7.7.10).** A `ProtectedChannel` upload SESSION lives in
`upload_sessions`, which the tool reads. The rule is now: a protected row may sit in a
collection the tool reads only when every selection of the tool filters it out by kind, and a
test pins that. The tool selects work from `Attachment` sessions only. A session holds ids,
sizes and part hashes, never a key. Blob rows stay in `protected_channel_blobs`.

#### 7.7.2 Threat model (plan 2.1)

| Actor | Can | Cannot |
|---|---|---|
| Hostile server | Withhold a file; drop it from quota or delete bookkeeping; see the R35 metadata | Read a file; substitute bytes (`digest` in the ref, AE2A tags); make a file show in another channel or a DM (scoped native rows and URLs, plan 2.4 B2) |
| Removed or kicked member | Keep files already fetched; decrypt a blob of an epoch they held if they still obtain it (R3) | Fetch from Sloga after removal (live access, 7.7.3) |
| Malicious seated member | Upload junk up to their share; reference only their own unbound blobs | Claim another member's blob (7.7.4); erase others' files (no prune on quota, D-2) |
| Unseated user, web client, bot, staff | nothing | Fetch or upload anything: the same 404 as "no such blob" |

#### 7.7.3 Routes and check order (lanes B2a to B2e)

Two autumn routes, kept apart from the evidence routes (`autumn/src/api/evidence.rs`):

- `POST /protected/{channel_id}/blobs` (S3a and S3b; one-shot). Multipart field `file`,
  constant filename `blob`, content type `application/octet-stream` (nothing about the file
  leaves the envelope; the server reads only the field NAME). Its own `DefaultBodyLimit`
  (`PROTECTED_BLOB_BODY_LIMIT`: the slice cap plus 64 KiB of multipart slack; the `api.rs`
  pattern). Streams to the store; never reads the whole body into memory (the raw streaming
  helper `upload_raw_stream_to_s3` in the `files` crate, lane B2d, since `upload_to_s3`
  wraps and takes `&[u8]`).
  **As built (B2, #344; replaces B0's `201 { id, size }`).** The request MUST carry the
  header `x-blob-length`: the exact ciphertext length in bytes, decimal digits only. The
  quota is reserved from it before the body is read, and the body must be exactly that
  long. Success answers `201 { "id" }` and nothing else (the client already knows the
  size).
- `GET /protected/{channel_id}/blobs/{blob_id}`, and `HEAD` on the same path (B2). Optional
  single `Range`; `200` or `206` with the raw ciphertext, `416` for a `Range` the route does
  not take ("Range", below). The channel id is in the path so the seat and view checks run
  before the row lookup (no blob-id timing oracle).

**DECISION (S3-B0), #330: upload check order and exact answers (plan 2.2, S3-PA MINOR-5
and M-6).** In this one order:

| Step | Check | Refusal |
|---|---|---|
| 1 | `require_protected_available()` (`e2ee_enabled`) | `FeatureDisabled { feature: "e2ee" }` |
| 1b | `[features.protected_channels] attachments` | `FeatureDisabled { feature: "protected_attachments" }` |
| 2 | a session bound to an E2EE device (a bot or an unbound session fails; as `autumn/src/e2ee.rs`) | `NotAuthenticated` |
| 3 | the channel exists, is a protected server `TextChannel`, and its server row exists (as built: ViewChannel is not read here, it is part of step 4) | `NotFound` |
| 4 | the caller is a member of the server, `seat_holder_lacks_access(db, Some(&user), Some(&member), &channel, &server)` is false (S2's predicate, `crates/core/database/src/util/protected_access.rs`: not a bot, not `privileged`, has ViewChannel on the channel), AND the caller holds an active seat | `NotFound` |
| 5 | the caller's device is a current member of the channel's open Text group (as the 7.3 step 7 check) | `NotFound` |
| 5b | BE-FR2 (#345), #383: the caller has `SendMessage` and then `UploadFiles` on the channel, by the permission calculus the send route uses (`calculate_channel_permissions`) | `MissingPermission { permission: "SendMessage" }`, then `MissingPermission { permission: "UploadFiles" }` (403) |
| 6 | the entitlement exists and `allows_text_traffic()` (Active or Grace, D-4); a missing entitlement fails closed | `ProtTankFrozen` (403) |
| 6b | the open Text group's `signer_lost` is unset (BE-FR2, #345), then `pending_removals` and `pending_device_removals` are empty (the send would be refused anyway; the send gate's order) | `ProtectedChannelResecuring { reason: "owner_device_lost" }`, then `ProtectedChannelResecuring { reason: "pending_removal" }` (409) |
| 7 | B2 (#344): the header `x-blob-length` is present and all decimal digits; the declared ciphertext length is `>= 1` and at most the slice cap's ciphertext length (AE2A formula over the scope's `max_plaintext()`; S3a as built: 20 MiB plaintext = 20,971,852 bytes, `MAX_PROTECTED_BLOB_SIZE`; 90 MB plaintext in S3b) | missing, empty or not all digits: `ProtectedBlobInvalid` (400); `0`: `FileTooSmall`; over the cap, or a digit string past u64: `FileTooLarge { max }` (422, `max` = the cap) |
| 8 | `insert_protected_blob_reserved(blob, allowance, max_share_pct)` (7.7.7; BE-FR1 signature, #349): `allowance` = `storage_per_slot_bytes * slot_cap` (checked; the driver adds `extra_bytes`), `max_share_pct` = `storage_max_share_pct`. The pool AND the uploader's share, atomically, then the row is inserted `Reserved` (with the channel's `server_id`, 7.7.1) | the pool: `ProtectedStorageFull { used, allowance }` (409); the share (BE-FR1, #340): `ProtectedStorageShareFull { used, max_share }` (409, `max_share` in bytes); both broken: the pool refusal answers |
| 9 | read the one multipart field, which must be named `file`, and stream it to the row's `path`; exactly `size` bytes -> `mark_protected_blob_uploaded(id)` | B2 (#344; replaces B0's `FailedValidation`): another field or none, a broken multipart body, a body shorter or longer than the declared length, or one that stalls or runs past its deadline (below): the row goes `Deleted { Aborted }` (releasing the reservation) and the answer is `ProtectedBlobInvalid` (400). A store failure or a failed commit: the same release, answered `InternalError` |

- Steps 3 to 5 answer the SAME `NotFound` body, and nothing before step 6 reads the blob
  collection or the storage doc, so an outsider learns nothing. Bots, staff (`privileged`) and
  users without ViewChannel fail step 4 inside S2's predicate. S3 writes no access helper of
  its own.
- **BE-FR2 (#345) corrects B0's "the same predicate the send uses, so the file routes can
  never diverge from sends".** The send route does not call `seat_holder_lacks_access`; the
  seat reconciler, the seat validation and `GET .../seats` do. The send has its own gate
  (7.3). So the file routes and the send are two gates, kept in step by repeating the
  send's refusals in steps 5b, 6 and 6b and by test (7.7.11), not by sharing one predicate
  (S3-PA M-6 stays an obligation).
- **Step 5b (BE-FR2, #345; B2 audit MINOR 1).** A file is part of a send, so an upload needs
  `SendMessage`. It is a typed 403, not the 404: it runs only after steps 3 to 5, so only a
  seated member with access ever sees it. It answers BEFORE Frozen (step 6), as the send
  route checks the permission before the tank. Fetch has no step 5b: reading needs no
  `SendMessage`. **#383:** an upload needs `UploadFiles` too, as the send does for a message
  with `blob_ids` (7.3), with the same typed 403 and after `SendMessage`, which answers first
  when both are missing. Until then a member denied `UploadFiles` could still upload, and
  hold ciphertext up to their share for the hours an orphan lasts.
- **Step 6b (BE-FR2, #345; B2 audit MINOR 2).** A lost list signer answers first, as in the
  send gate: `owner_device_lost` before `pending_removal`. B2 did not read `signer_lost`,
  so an upload could succeed in a channel where no send could claim it.
- **Closed (B2, #344): how the length is declared.** B0 left this open for lane B2a. The
  client sends `x-blob-length` (step 7); step 8 reserves exactly that many bytes, and step
  9 refuses a body of any other length. The header is read only at step 7, so a caller
  without access gets the same 404 with or without it.
- **The reservation runs in a spawned task (B2, #346).** Steps 8 and 9 run in a task of
  their own, not in the request future. A client that goes away cannot leave a reservation
  unreleased or a store upload half done: the task sees the broken body, the store upload
  is aborted and the row is released. If the task itself fails (a panic), the handler
  releases the row and answers `InternalError`.
- **Upload deadlines (BE-FR2, #346; B2 audit M2).** `UPLOAD_IDLE_TIMEOUT` = 30 s: the
  longest wait for the next piece of the body, and for the field header before it. Only
  the wait on the client counts, not the time the store takes between two reads.
  `UPLOAD_TOTAL_TIMEOUT` = 10 min: from just before the reservation to the last byte of the
  body (the store's completion call and the commit after it are under neither clock). A
  body that breaks either is a broken body: `ProtectedBlobInvalid`, the row `Deleted {
  Aborted }`, nothing left in the store. The deadlines work by making the body stream
  yield an error; nothing times out the store helper. Before BE-FR2 a trickled upload held
  its reservation until arm (a), hours later.
- **The store helper (lanes B2d and FR2-D).** `upload_raw_stream_to_s3(bucket_id, path,
  stream, declared_len, max_len)` writes a multipart upload, so the object exists only
  once every byte has arrived, and it aborts the upload itself on any failure. BE-FR2: it
  opens nothing on the store until the stream yields its first non-empty chunk, so a
  request that declares a length and sends nothing never reaches the store. Its future
  MUST be driven to completion: never drop it, cancel it or wrap it in a timeout, because
  the abort runs inside it (a dropped future leaves its parts on the store, 7.7.13). Its
  size errors (`FileTooSmall`, `FileTooLarge`) are remapped to `ProtectedBlobInvalid` at
  step 9; only step 7 answers those two to the client.
- **A driver `InvalidOperation` at step 8 is a server bug (BE-FR1, #349).** The driver
  answers it for a row that is not a fresh reservation and for a `max_share_pct` outside
  `1 ..= 100` (which the configuration already refuses at load). The route answers
  `InternalError`, never a quota refusal.
- **Gap closed (BE-FR1, #343).** B0 noted that the pinned trait had no per-row move of a
  `Reserved` or `Uploaded` row to `Deleted` (step 9's `Aborted`, arm (a)'s `Orphan`). B1a
  added it (addendum 11-27): `mark_protected_blob_deleted(id, reason)`, a CAS on one
  unheld `Reserved | Uploaded` row -> `Deleted { reason }` that releases `reserved` or
  `used` and bumps `version`; an already `Deleted` row is an `Ok` no-op, an `Attached` or
  `held` row is `ProtectedBlobInvalid` with nothing changed (a claim that landed first
  wins), an unknown id `NotFound`. Step 9 and arm (a) use it. It is unscoped by channel, so
  only ids from the same request (step 9) or the reconciler's own reads reach it.
- No mime sniff, no blocklist, no head sniff: the name and the mime ride inside the envelope.

**DECISION (S3-B0), #330: fetch check order.** Steps 1, 1b, 2, 3, 4 and 5 as above (the
plan's "steps 1-5"; with `attachments` off the fetch is refused too, so the flag is a full
kill switch for the file plane, and turning it off deletes nothing), then:

| Step | Check | Refusal |
|---|---|---|
| 6 | the entitlement exists and `allows_text_traffic()`; checked only AFTER steps 1 to 5, so only seated members, who already see the stage, learn it | `ProtTankFrozen` (403) |
| 7 | `fetch_protected_blob(channel_id, blob_id)`: the row's `channel_id` equals the path's; its state is `Attached`, or `Uploaded` with the caller as the uploader user AND device | `NotFound` (another channel's row, `Reserved`, `Deleted`, another device's `Uploaded`, no row) |
| 7a | B2 (#344): the `Range` header, if there is one, is a single `bytes=` range inside the blob ("Range", below). A `HEAD` answers here, with headers only | `416` with `Content-Range: bytes */<size>`; nothing charged, the store not read |
| 7b, check | #383: `protected_channel_egress_fits_for_user` for the bytes this response will serve: a read of the two counters, nothing written (7.7.12) | over the member's share or over the channel's daily budget: the `InSlowmode { retry_after }` (429) of the charge; the store is not asked |
| 8 | BE-FR2 (#348): the object exists at the row's `path` (`object_exists_in_s3`), then it is opened, whole or the range | no object: `NotFound`, the same 404 as step 7, nothing charged; a store failure: `InternalError`, nothing charged |
| 7b | BE-FR1 (#341), BE-FR2 (#347): `add_protected_channel_egress_for_user` for the bytes this response will serve (7.7.12) | over the member's share or over the channel's daily budget: the same `InSlowmode { retry_after }` (429); nothing served, nothing deleted |
| 8, cont. | stream the opened object to the client | |

- **Order (BE-FR2, #348; B2 audit MINOR 3): probe, open, charge, stream.** The step labels
  7b and 8 are BE-FR1's and the code's; the order is this table's. B2 charged before it
  opened, so a row whose object was missing charged the member and the channel for bytes
  never served and then failed. Now the probe and the open come first: a row without an
  object is the single 404 and charges nothing, and a store failure is a 500 that charges
  nothing. The cost: a fetch refused at 7b has already opened one store GET, which is
  dropped unread (7.7.13). **#383: check, probe, open, charge, stream.** The budget is now
  asked first, by a read that writes nothing, so a member who is over it costs no store
  call. The charge is unchanged and still decides: it is the one atomic add, after the open,
  so two fetches that both passed the check cannot both pass a budget that holds only one. A
  `HEAD` and a 416 answer before the check, as before, free and uncharged.
- **Range (B2, #344).** Strict, because served bytes are charged: exactly one of
  `bytes=a-b`, `bytes=a-` and `bytes=-n`, digits only. `a-b` needs `a <= b` and `a` inside
  the blob, and `b` is cut to the last byte; `-n` needs `n > 0` and serves the final `n`
  bytes (the whole blob when `n` is larger). Everything else is `416`: another unit,
  several ranges, a sign or a space, a start at or past the end, a header that is not
  text. It never falls back to the whole blob, as the plain download route does.
- **`HEAD` (B2).** The same steps 1 to 7 and the same `Range` parse; it answers the headers
  of the `200`, `206` or `416` with no body. It is charged no bytes and never reads the
  store. So a `HEAD` for a row whose object is missing still answers `200` where the `GET`
  answers 404: a `HEAD` is not proof that the bytes exist. It does count in the
  `protected_fetch` request bucket.
- **Serve.** Range-capable streaming built in autumn's `download.rs` style (`serve_v2`
  minus the decrypt) on the raw `fetch_stream` / `fetch_range` helpers of the `files` crate
  (S3-PA MINOR-2); `Content-Type: application/octet-stream`, `Content-Disposition:
  attachment`, `Cache-Control: private, no-store`, `Accept-Ranges: bytes` and, from BE-FR2,
  `X-Content-Type-Options: nosniff`, on every blob response, the `416` included. No
  mark-on-GET, no TTL while funded, never deleted on fetch.
- **No pending-removal check on fetch:** a fetch adds nothing to the channel. Removal still
  revokes at once, because steps 4 and 5 are live.
- **Rate limits (lane B2c; BE-FR2, #347).** An explicit resolver arm for each route in
  `ratelimits.rs` (an unmatched path falls to the unmetered `("any", u32::MAX)` arm, and
  `[_, "upload", ..]` matches any prefix). As built: bucket `protected_upload`, 10 requests
  per 10 s, for the `POST`; bucket `protected_fetch`, 100 requests per 10 s, for `GET` and
  `HEAD`. Both are per user, mirror `e2ee_upload` and `e2ee_fetch`, and share no accounting
  with them; each arm pins the literal segments and the exact segment count. Each S3c route
  of 4 or 6 segments needs its own arm. **Built in Phase 4 slice 2:** the chunked routes have
  arms of their own that resolve to the plaintext chunked buckets (7.7.17).
  **BE-FR2 replaces "a per-user fetch-bytes budget per hour" (B0) "in the autumn rate
  limiter" (BE-FR1).** It was never built: the limiter counts requests, not bytes. What
  bounds one member's bytes is that member's share of the channel's daily egress budget,
  a database counter like the channel's (7.7.12).
- **OpenAPI (lane B2e).** Both routes in autumn `main.rs`'s utoipa `paths(...)` and
  components.

#### 7.7.4 The claim (lanes B3a, B3c; S3-PA M-1)

**DECISION (S3-B0), #331.** A protected send with `blob_ids` binds its blobs atomically with
its own insert:

1. The 7.3 checks run first, then slowmode, then `consume_nonce` (`DuplicateNonce` on a
   replay; a retried send never reaches the claim while the cache holds its `cid`; step 3 and
   3.10 for one it no longer holds).
2. The route calls `create_from_api`, which mints the message id inside (B3, #353; B0 had
   `create_from_api_with_id`).
3. The driver's `insert_message` inserts first and claims second, as one unit (B3, #353; B0
   had the claim first). Mongo: one transaction (rs0 is already required by S1's Text-commit
   transaction) writes the message row, then the claim; a claim miss aborts it and takes the
   row back. Reference: with `channels`, `messages` and `protected_channel_blobs` held, the id
   and nonce checks, then the claim, then the row. So a replayed nonce that the cache of step
   1 no longer holds is still `DuplicateNonce` (3.10) before any claim is tried, and the
   stored message keeps its blobs. The
   claim is ALL or nothing, for every id: `state = Uploaded` AND `message_id` unset AND
   `channel_id` = this channel AND `uploader_user_id` = the caller AND `uploader_device_id` =
   `encrypted.sender_device_id` (so never `Deleted`) -> `Attached { message_id }`. The caller
   is the stored message's `author` and the device is read from the stored message's own
   `encrypted.sender_device_id`, which 7.3 step 3 bound to the session; neither is a separate
   argument of the insert. Any miss
   is `ProtectedBlobInvalid`; nothing is claimed and nothing is inserted.
4. `claim_protected_blobs(channel_id, uploader_user_id, uploader_device_id, message_id, ids)`
   is the standalone transactional form (lane B1a); B3c runs the same predicate inside
   `insert_message`.

- **DECISION (B3 audit ruling), #354: a `held` blob is claimable.** The predicate does not
  read `held`. A claim destroys nothing: the row moves to `Attached`, keeps its object, its
  hold and its place in the allowance. Refusing it would tell the uploader that the file is
  under a hold. Every move to `Deleted` still skips it.
- One blob, one message. A forward re-uploads; edits stay refused, so a bound list never
  changes. A blob uploaded but never sent is an orphan (arm (a)).
- The S1 "protect-vs-send compensation" (plaintext rows in a newly protected channel, R15) is
  not relied on: protected sends never reach it.
- Tests (both drivers): another user's blob, another device's, another channel's, an already
  attached one, a `Deleted` one, six ids, a duplicate id, a replayed `cid` (answers
  `DuplicateNonce` and claims nothing).

#### 7.7.5 Delete paths and the reconciler (lanes B3b, B3d, B4-1, B4-2)

Message delete paths are not uniform today (`Message::delete` marks `File`s, `bulk_delete`
marks nothing, then `bulk_delete_by_author_since` and `delete_messages_by_user`, whose
Reference arm is a TODO), so S3 has fast paths plus one reconciler that is the backstop for
every path. **DECISION (S3-B0), #332.**

- **Message deletes mark BEFORE the row delete (B3, BE-FR3; audit ruling 2026-12-01, #355;
  replaces B0's "right after the message delete (best effort)").** `Message::delete` and
  `Message::bulk_delete` call `mark_protected_blobs_deleted_for_messages(&[String],
  MessageGone)` and only then delete the rows. `bulk_delete` makes one call for the whole
  batch. A failed mark fails the delete: the rows stay and the delete can be retried. A crash
  between the two leaves a message whose files are gone (the retried delete removes it, the
  mark being idempotent), never a live, unheld blob whose message is gone. Messages without
  `blob_ids` make no call.
- **Channel and server delete mark AFTER the cascade commits (BE-FR3, #356; replaces B0's
  "inside its transaction on Mongo and under its locks on Reference").**
  `delete_protected_channel_data` (the one cascade for channel and server delete) first
  commits its transaction, then calls `mark_protected_blobs_deleted_for_channel(channel,
  ChannelDeleted)`, outside any transaction on Mongo and with no map held on Reference. Its
  callers remove the channel row only after it returns. Why not before or inside:
  - the cascade can fail (a Text group that does not decode, 7.5, or a spent retry budget)
    while the channel lives on, and a mark cannot be undone: the sweep would destroy the
    files of a live channel;
  - from the commit on the channel has no entitlement, so a new upload is refused (7.7.3) and
    the mark sees every blob but those of a request already past its checks (7.7.13);
  - a failed mark is returned as an error, so the channel stays, unannounced. The retried
    delete re-runs the cascade, by then a no-op, and then the mark, which moves the rest;
  - a channel can hold more rows than one transaction should ("Pages" below).
- **Ban, prune and account deletion mark too (#383; audit L1; replaces "mark nothing").**
  `delete_messages_by_author_since` (the message prune of a ban, under
  `Message::bulk_delete_by_author_since`) and `delete_messages_by_user` (account deletion)
  mark the files of the messages they delete `MessageGone`, AFTER the rows are gone, in both
  drivers. The ids of the messages that carry `blob_ids` are read before the delete (a
  failed read fails the call with nothing deleted) and go to
  `mark_protected_blobs_deleted_for_messages` 1,000 at a time once the delete has returned.
  The order is the reverse of `Message::delete`'s on purpose: these deletes are not atomic
  and nothing runs a failed ban prune again, so a mark made first, which is final, could
  destroy the files of messages that a failed delete left in place. A mark that fails is
  reported and does not fail the call; its rows stay attached to a message that is gone,
  which is arm (b)'s. A held file is passed over and stays attached. Until this round both
  paths deleted the rows without a mark, so the files of a banned or deleted author waited
  for arm (b) and then for the 24 hours of a `Reconciled` row. A message sent between the
  read and the delete is still arm (b)'s.
- **Pages (BE-FR3, #357).** On Mongo each bulk mark moves at most 500 rows (`MARK_PAGE`) per
  transaction and goes on until a short page. A conflict retries its own page only. An error
  part way leaves the earlier pages committed, and calling again moves the rest: a moved row
  is never selected again, so every mark is safe to re-run. Each page selects from the start,
  with no sort and no resume key. Why: as one unbounded transaction, a channel with very many
  very small files could make the purge's mark fail forever. Reference marks under one hold
  of its two maps.
- **crond task `prune_protected_blobs` (B4, #361, as built; replaces B0's sketch).** A tick
  runs arms (a) to (d) in that order, at crond start and then 10 minutes after the last tick
  ended. A row, a page or a whole arm that fails is logged and counted and never stops the
  next arm; nothing leaves the loop. Each arm reads pages of 200 and looks at no more than
  5,000 rows (channels, for (d)) per tick; the sweep counts differently (BE-FR4, "Caps" below).
  At that cap it goes on next tick from its cursor,
  so rows that cannot be deleted never pin the ones behind them; at the end of its listing it
  starts over next tick, and so it does after a failed page read. The cursors are in memory
  only: a restart starts over. All ages are measured from ONE clock read, taken when the tick
  starts (BE-FR4, #372). Every replica of crond runs the task, with no lock: the marks
  are idempotent transactions, deleting a missing object is a success, a row is removed only
  while it is `Deleted` and unheld, blob ids are never reused and the recount is a
  compare-and-set. No arm touches a `held` row (7.7.1). Of the configuration it reads only the
  two ages, on every tick.
  - (a) **orphans:** `Reserved | Uploaded` rows with `updated_at` older than
    `blob_orphan_hours` -> `mark_protected_blob_deleted(id, Orphan)`. `ProtectedBlobInvalid`
    (a claim or a hold landed first) and `NotFound` are skipped quietly. An upload's body
    takes at most 10 minutes (7.7.3); that bounds the body only, and the store call behind it
    can end later. The limit is an hour at least, and a row marked here waits 15 minutes more
    before its object goes (BE-FR4, #372). **Phase 4 slice 2:** the listing leaves out
    `Reserved` chunked rows, which a live upload holds for days. A second pass takes the ones
    idle past `reserved_until`, only through `mark_idle_protected_reservation`, never through
    `mark_protected_blob_deleted` (7.7.17).
  - (b) **anti-join:** `Attached` rows with `updated_at` older than
    `blob_reconcile_grace_minutes`. A row is judged in this order, and the first answer
    stands:
    1. it has no `message_id`: a mismatch;
    2. its message does not exist: gone;
    3. its message does not list it in `blob_ids`, or is in another channel: a mismatch;
    4. its channel does not exist: gone;
    5. its channel has no entitlement: gone, with a `warn` log naming the
       channel (it should not happen, "Why the grace is enough" below);
    6. its channel's entitlement is Deleted: gone;
    7. otherwise it is kept.

    2, 4, 5 and 6 are #358's four causes. **Each marks the row with the one reason
    `Reconciled` (BE-FR4, #372; replaces B4's `MessageGone`, `ChannelDeleted` and `Purged`):**
    nobody asked for these files to go, so they wait a day ((c) below). The cause is not
    stored; the log names it with the message, channel and blob
    (`PROTECTED_BLOB_RECONCILED`). **A mismatch is never gone
    (BE-FR3 re-review ruling, #362):** the message is read first and a mismatch wins, whatever
    the state of the channel. The row is left as it is, logged as an error with both ids, and
    counted (a sibling on another page is the one exception, 7.7.13). **A read that fails is
    never gone:** the row waits for the next walk.
    Messages and channels are read one at a time, because the `$in` reads drop a row that does
    not decode, which here would look like a missing one.
    **Marking.** A page is judged whole; then the candidates are taken in batches of 20, and
    each batch is judged again, from fresh reads, right before its mark. The mark is always
    `mark_protected_blobs_deleted_for_messages`, one call per batch (BE-FR4; B4: per cause) and
    so at most 20 message ids, never the channel mark. It works by message id, so within a page
    and within a batch a row that was not judged gone keeps every other row of its message too
    (the sibling veto; its limit is in 7.7.13).
    **When a mark fails.** Until #383 a mark read its rows strictly, so one row that did not
    decode failed the call for all its messages; it no longer does ("Rows that cannot be
    decoded" below), and what is left to fail a mark is the database. A failed call for
    several message ids is still
    made again one id at a time, each judged once more first, and no id is tried twice that
    way. So that a database that is down does not multiply the work, the one-by-one pass
    stops after 5 failed marks in a row (`MARK_FAILURES`; a mark that lands starts the count
    again), and while the count stands a failed batch is not tried id by id at all. What was not
    marked waits for the next walk. **BE-FR4 (#373; audit ruling 3):** the 5 are counted per
    PAGE (B4: over the tick), and every completed walk starts one row further into the
    candidates of each page, so ids that can never be marked do not use up the tries of the
    ones behind them (residual: 7.7.13).
    **The mass alert (BE-FR4, #372).** When one run judges at least 100 rows gone, and these are
    at least a tenth of the rows it judged, it raises ONE alert (`PROTECTED_BLOB_MASS_GONE`, an
    error log and a report) with the numbers per cause, and goes on. There is no hard brake: a
    ban or an account deletion can legitimately empty a page, and a brake there would stop the
    removal users are owed (both mark their own files since #383, and reach arm (b) only for
    what a mark missed; the alert is as it was). The day's wait is what gives somebody time to
    look and, if the
    database is wrong, to stop crond. A tenth and not a half, because rows come in id order and
    a restore that lost its newest messages shows up as one piece at the end of a run.
  - (c) **sweep:** `Deleted` rows, oldest first. For each, in this order: the row must be old
    enough ("The age" below); its `path` must be exactly `object_path` of its own ids and start
    with `e2ee_pc/` (else an error log, and nothing is deleted); then the legal hold of its
    `server_id` (7.7.6): a hold, a failed read or an EMPTY `server_id` (no hold can be read)
    keeps the object and the row; then the row is read again and must still be exactly the row
    that was listed (S9 may have held it since, another replica may have swept it) and old
    enough, and a failed read keeps it; then, last, the hold once more (BE-FR4, #374). Then the
    store object at the row's `path` is deleted FIRST, then the row,
    `delete_protected_blob_row(id)`. A crash between the two leaves a row whose next sweep
    succeeds. A failed object delete keeps its row and the sweep goes on; 25 such failures
    with no swept row between them pause the arm for the tick, and the next tick goes on after
    the rows it tried.
    **The age (BE-FR4, #372; audit M3).** B4 marked and destroyed in one tick. Now an object is
    destroyed only when its row has been `Deleted` for at least 15 minutes, whatever the reason
    (`SWEEP_MIN_AGE`: it outlasts a mark an election rolls back and a store call that ends after
    the mark), and for at least 24 hours when the reason is `Reconciled` or missing
    (`RECONCILED_SWEEP_AGE`: time to notice a partial restore, an operator's slip or a cloned
    database). A chunked row (Phase 4 slice 2) waits the 24 hours whatever its reason: an
    assembly that began before its release can land after the mark, and its object must still
    find the row (7.7.17). The age runs from the row's `updated_at`, which the mark set and
    nothing changes after it, to the clock read at the start of the tick, so no row is
    destroyed in the tick
    that marked it, however long the tick takes; an `updated_at` in the future reads as young.
    A reason this build does not know does not decode: the row is never listed and its object is
    kept. The wait opens nothing to a reader, since a marked row is already the one 404 (7.7.3).
    A longer wait for the deletes users ask for was not taken: the mark releases the quota at
    once, so a long one would let an uploader churn bytes through it (7.7.13). **The owner
    confirmed the 24 hours (2026-12-01, #381);** the 15 minutes stay as BE-FR4 set them. Both are
    constants, not configuration.
    **Caps (BE-FR4, #373; audit L1).** A tick acts on at most 5,000 rows. Rows it passes over,
    held or too young, take nothing from that, so a large held server cannot use up the cap of
    the others; how many it lists is capped apart, at 50,000 per tick. The listing ends at the
    first row younger than 15 minutes, as every row behind it is younger still.
    **Timeout (BE-FR4, #375; audit M2).** The object delete, and no other call, may take 30
    seconds; past that it counts as a failed one, toward the 25. B4 had no limit, so one hung
    delete stopped every arm for good. Dropping the call is safe: it is one idempotent request
    with nothing to finish or undo (no lock, no session, no multipart upload), on a client of
    its own; the row is still `Deleted`, so a later sweep asks again; and should the store carry
    it out after all, it removes an object nobody may read any more, because `Deleted` is
    terminal and a blob id, so a path, is never used twice. A hold set in between comes too late
    for it, as for any delete already on its way. At worst, 25 timeouts make a tick some 12
    minutes longer.
  - (d) **recount:** `recount_protected_storage(channel_id)` for every channel that has a
    storage document (B0: "the channels touched"), authoritative over the cache (7.7.7). A
    channel without a document is not recounted (7.7.13). **#383 (audit L4):** the recount
    says what it did. A channel whose recount gave up (it lost its compare-and-set three
    times to uploads and deletes) is no longer counted as done: it is counted apart
    (`busy`), logged (`PROTECTED_STORAGE_RECOUNT_BUSY`), and when the same channel gives up
    on two walks in a row an alert is raised, once per walk, until a recount lands. Which
    channels gave up last is kept in memory, like the cursors.
  - **The database breaker (BE-FR4, #373; audit L2).** Arms (a), (b) and (c) each stop for the
    tick after 10 failed database calls in a row (`DB_FAILURES`), reads and writes counted
    apart, logged as `PROTECTED_BLOB_DATABASE_PAUSED`; an answer of any kind starts the count
    again. A call to a database that is down can take 30 seconds, so this is some 5 minutes of
    waiting per kind. Arm (d) has none. The cursor is past the row at which an arm stopped, so a
    run of rows that always fail slows a walk down and does not pin it; rows of arm (b) behind a
    failed read are not judged, so they keep every other row of their message (the sibling
    veto).
- **Why the grace is enough (B4, #363; replaces "the claim-to-insert window and replica
  lag").** The message insert and the claim are ONE transaction (7.7.4), and the claim sets
  `updated_at`, so there is no moment when a row is `Attached` and its message is not stored.
  What remains is an old read, one served by a primary that has just lost an election and
  does not know it yet, and the clocks: the claim stamps `updated_at` by the clock of delta
  and arm (b) computes the cutoff by crond's, so a skew between them eats into the grace. The
  default of 10 minutes is far above both. **#383 (audit ruling 4):** the reads a delete is
  decided on are pinned in the code: the three of the judge (message, channel, entitlement)
  and the sweep's two (the row read again, the legal hold) go through the `*_majority`
  methods (7.7.1), which on Mongo name the primary as read preference and `majority` as
  read concern on the command itself, whatever the connection string says. The listings
  stay plain reads: a listed row only becomes a candidate, and nothing is marked or
  destroyed without one of the five. A majority read can be a moment behind the primary,
  and here that only ever keeps a file: the marks and the send are majority writes long
  past the grace and the sweep's age, and a row that reads differently from the one listed
  is left for the next walk. Reference has one copy of everything; its five methods are
  the plain reads. Until this round they took the client's read preference, which
  is primary unless the connection string says otherwise (7.7.15). An entitlement is written
  before its channel can be protected, is replaced in place by a new grant, and goes away only
  with its channel or while the channel is not protected, so protecting a channel leaves no
  `Attached` row without one; `Deleted` is terminal.
- **Rows that cannot be decoded (B4, #365, lane B4-1).** On Mongo a listing reads past a
  stored row that does not decode, logs its id (`PROTECTED_ROW_UNDECODABLE`), sends one
  capture per call and never writes the row; it takes no place in the page, so a run of such
  rows neither ends a walk nor hides the rows behind it. The storage page does the same. A
  row whose `updated_at` is not stored as an Int64 counts as one, because a cursor taken from
  it would go back. The reconciler never takes such a row and
  never deletes its object; an operator does, by hand. Before B4 one such row failed its whole
  page. **The bulk marks take such a row too (#383; audit ruling 2; replaces "fail if one of
  those does not decode").** On Mongo `mark_protected_blobs_deleted_for_messages` and
  `..._for_channel` read each selected row as a plain document and field by field: the id as
  stored, and the channel, state and size where they can be read. Every selected row is
  marked `Deleted`. A row that says what it holds (a channel id, a live state, an integer
  size of zero or more) releases those bytes as before. One that does not is marked all the
  same, logged (`PROTECTED_BLOB_MARKED_UNREAD`) and releases nothing: the counters keep its
  bytes until arm (d) recounts the channel, which no longer counts the row. So one bad row
  cannot fail a user's message delete, a channel delete or a purge. The single mark
  (`mark_protected_blob_deleted`, an aborted upload and arm (a)) still reads its one row
  typed. Reference holds decoded rows only and is unchanged.
- Every arm runs with any flag in any state (7.1 "S3"), like pruning.
- **S5 purge (S5b amendment, lane B3d).** `purge_protected_channel_content` (`models/prot/
  tanks/{mongodb,reference}.rs`) also calls `mark_protected_blobs_deleted_for_channel(channel,
  Purged)`, in pages like every mark (#357), and touches the storage doc no other way.
  **BE-FR1 (#339) replaces B0's "and
  zeroes the channel's `protected_channel_storage` doc"** (the wave audit overturned it):
  the mark already releases exactly the bytes of every row it moves, so a zero adds nothing
  but harm. A `held` row stays live through the purge and keeps counting; a zeroed doc
  would forget it, and the release that later moves it out of a live state (once the hold
  clears), or any release racing the zero, subtracts from a counter that no longer holds
  it and drives `used` or `reserved` below zero. A negative counter makes the check
  `used + reserved + size <= allowance` admit more than the allowance until a recount
  (fails open). The zero would also be a write outside the `version` compare-and-set every
  other writer keeps (7.7.7). The counters move only by reserve, commit, release and
  recount. Mark the blobs BEFORE the message delete, so a purge cut short has already
  queued its objects; the purge is idempotent, and
  its next pass re-marks nothing. It runs only behind the Deleted tombstone (as built: it
  refuses without one) and covers Terminated the same way. The sweep removes the objects.
  `ProtPurgeCounts` carries the blob count (`blobs`, B3d). On Reference the mark runs before
  the purge takes its own locks.
- **S4's opt-in wipe** deletes only `{ encrypted: null }` rows (pre-protect plaintext `File`s),
  so it never touches a channel blob; correct, and unchanged. The plaintext gap of
  `bulk_delete` / `delete_bulk_messages` (they do not mark plaintext files consistently) is
  S4's, not S3's.
- **Verification:** every delete path (single, bulk, by author since, by user, channel,
  server, S5 purge, Terminated) ends with the store object gone (the orphan check reads the
  store, MinIO in the gates). Written in BE-FR4 (#378): one test per path, through the real
  sweep to the store (`prune_protected_blobs_e2e.rs`, 7.7.11).

#### 7.7.6 Legal holds pause the sweep (S3-B0, #333)

The S4 legal-hold stub (2.9, `server_legal_holds`) pauses the blob sweep the way it pauses the
`history_wipes` job (7.5 "S4"). **DECISION (S3-B0):**

- Before arm (c) deletes the object of a row, it reads `fetch_server_legal_hold(server_id)`
  (since #383 through `fetch_server_legal_hold_majority`: on the primary, read concern
  `majority`, 7.7.5 "Why the grace is enough")
  for the row's own `server_id` (BE-FR1, #342; B0 had it
  resolve the row's channel to its server, which a channel delete defeats). While a hold
  is set, it deletes nothing of that server's rows: no object, no row. A failed read
  counts as held (fails closed).
- **How old an answer may be (BE-FR4, #374; audit M1; replaces "at most once per server per
  tick").** The answers of a page are forgotten before the next one. Within a page the hold is
  checked twice for each row: before the row is read again, and again last, right before the
  object delete. An answer that is 30 seconds old is not used, it is read again. So a hold
  stops the next page at the latest, and within a page every delete begun more than 30 seconds
  after it was set. What it cannot stop is a delete already on its way (7.7.5 "Timeout").
- Only the destructive arm reads the hold. Arms (a), (b) and (d), the fast paths and the
  purge's marking still run: marking `Deleted` destroys no byte, and the objects wait for the
  hold to clear. (Until BE-FR4 a hold set during a tick let that tick finish: B0's "lets that
  batch finish", B4's one answer per tick.) The rows it keeps do not stop the sweep of other
  servers: the cursor moves past them, and they take nothing from its cap (7.7.5).
- **BE-FR1 (#342) replaces B0's "a row whose channel no longer exists has no server to read,
  so no server hold applies and it is swept".** The sweep never reads the channel: a row of
  a deleted channel is held while its `server_id` is, so a hold survives a channel delete.
  A server delete deletes the hold row (2.9), so those rows are then swept (residual R36).
  Evidence that must outlive a server delete is S9's per-row `held`, which every arm skips.
- **A server delete under a hold, in plain words (BE-FR4, #374; R36).** The hold does not
  refuse it. The delete marks the unheld files of every protected channel of the server
  `ChannelDeleted` and clears the hold. From then on nothing holds these rows: what is marked
  now is destroyed 15 minutes later, and what the hold had kept past its age is destroyed by
  the next sweep. Only rows with S9's per-row `held` survive. (Should clearing the hold fail,
  the server is already gone and its rows stay held until an operator clears it.) No test
  covers it. **Whether a held server may be deleted, or its hold must outlive it, is an owner /
  S9 decision owed before the files flag goes on (7.7.15).**
- Test (both drivers): with a hold on the server, a `Deleted` row keeps its object and its row
  across a tick; after the hold is cleared, the next tick removes both.
- Test (both drivers, BE-FR1): the same for the `Deleted` rows of a DELETED channel of that
  server: kept across a tick while the hold is set, removed by the next tick after it clears.

#### 7.7.7 Storage allowance (plan 2.5; D-2, D-3, D-5, D-6)

**DECISION (S3-B0), #334** where the plan leaves arithmetic open:

- **Allowance** = `storage_per_slot_bytes * slot_cap + extra_bytes`. `slot_cap` is the
  entitlement's paid capacity (2.2), not the seated count (which includes cooling seats);
  `extra_bytes` is the storage doc's (0 until the add-on exists). i64 arithmetic with
  checked operations; an overflow refuses the upload (`InternalError`), never wraps.
- **Share cap** (D-5) = `allowance * storage_max_share_pct / 100`, rounded down: one
  uploader's live bytes in the channel (`Reserved | Uploaded | Attached`, summed over the
  `{channel_id, uploader_user_id, state}` index) plus the new `size` must not exceed it.
  As built (BE-FR1, #349): the route passes the PERCENTAGE, `insert_protected_blob_reserved(
  blob, allowance, max_share_pct)`, with `allowance` = `storage_per_slot_bytes * slot_cap`;
  the driver adds `extra_bytes` and takes the share of that total. A percentage outside
  `1 ..= 100` is `InvalidOperation` (the driver does not trust the configuration's check).
  When one upload would break both limits, the channel refusal (`ProtectedStorageFull`)
  wins: the pool is checked first.
- **Reserve, commit, release.** `insert_protected_blob_reserved` checks
  `used + reserved + size <= allowance` AND the share, then `reserved += size`, `version += 1`
  and inserts the row, atomically (Mongo: one transaction; Reference: under its lock); racing
  reservations never exceed the allowance. `mark_protected_blob_uploaded` moves `size` from
  `reserved` to `used`. Every move out of a live state releases what it held.
- **Recount** (arm (d)): sums the live rows and writes `used` / `reserved` only with a CAS on
  the `version` read at the start, retried at most 3 times, then left for the next tick, so a
  recount never erases a reservation in flight (S3-PA MINOR-7). The rows are the truth; the
  doc is a cache. **#383:** it answers `Unchanged`, `Healed` or `GaveUp`, and a change is
  logged with the counters before and after (`PROTECTED_STORAGE_RECOUNT_HEALED`). On Mongo
  it reads the storage document as stored, not through the typed struct, so a document with
  a counter that is not an integer, which fails every typed read (and with it every
  reservation of the channel), is rewritten in the same transaction: `used` and `reserved`
  from the rows, `version` and `extra_bytes` kept where they are integers, else 1 and 0
  (`PROTECTED_STORAGE_DOCUMENT_REPAIRED`). A document without a `version` is healed too.
- **A negative counter is corruption (BE-FR1, #339, lane FA).** A reservation that reads
  `used < 0` or `reserved < 0` does not trust the doc: it recounts the channel from its rows
  inside the same transaction (Reference: under the same locks) and decides on the
  recounted totals, on both drivers. A sum that overflows refuses the reservation
  (`checked_add`), never wraps. The driver adds the in-transaction `extra_bytes` to the
  allowance its caller passes (`storage_per_slot_bytes * slot_cap`), so an add-on write
  racing the route is never missed.
- **Over the allowance: refuse, never prune (D-2, spec change).** A new upload past the
  allowance is `ProtectedStorageFull { used: used + reserved, allowance }`; past the share it
  is `ProtectedStorageShareFull { used: <the uploader's live bytes>, max_share }` (BE-FR1,
  #340; B0 answered both with `ProtectedStorageFull`). If the
  allowance shrinks (fewer paid slots, extra storage lapses), the channel is over quota and
  refuses uploads; nothing is deleted. `Deleted { StorageLimit }` stays unwritten unless the
  owner reverses D-2.
- **Developers get no bypass** (D-13 item 7): a 100 GB developer file still counts against the
  pool and the share.
- **Extra storage** (D-6) is a Prot daily add-on that lapses with the tank, priced into
  `daily_cost`; it lives in S5's engine files as an S5b follow-up and is the only writer of
  `extra_bytes`.

#### 7.7.8 S5 stages (plan 2.6, D-4, D-8)

| Stage | Upload | Download | Client copy |
|---|---|---|---|
| Launching (S5 tank) | no (the channel is not live yet) | none | none |
| Active | yes | yes | none |
| Grace | yes (D-4) | yes | the S5 Grace banner |
| Frozen | refused, `ProtTankFrozen` | refused by the server, `ProtTankFrozen`; files already on a device still open (D-8) | "Downloads are paused while this channel is frozen." |
| Settling, Deleted, Terminated | refused, `ProtTankFrozen` | none: every blob is purged (7.7.5) | "Files were deleted from Sloga's servers." |

- The gate is the entitlement's `allows_text_traffic()` (S5b), the predicate the send gate
  `refuse_if_tank_frozen` uses. That helper answers Ok when a protected channel has NO
  entitlement row; the file routes must not inherit that: a missing row refuses (7.7.3
  step 6).
- Remove and Update commits stay ungated in every stage; the purge never blocks them.

#### 7.7.9 File-size limits (D-13)

- **S3a (<= 20 MB) and S3b (<= 90 MB) use the one-shot route** of 7.7.3 with an exact cap per
  slice: the channel scope's `max_plaintext()` (native) and the route's ciphertext cap and body
  limit move together. DM caps stay 20 MiB in every S3 slice (S3-PA B-1).
- **S3c (chunked) reads server-config tiers**, shared with DMs, in `[features.e2ee_attachments]`:
  `default_max_bytes` (5 GB at launch; raisable by config up to 100 GB),
  `developer_max_bytes` (100 GB) and `developer_user_ids` (a config list of ids; NOT the
  `privileged` flag and NOT the Developer badge). **Phase 4 slice 2 replaces "start-up refuses a
  tier above the compiled ceiling and `default_max_bytes > developer_max_bytes`": start-up
  refuses nothing.** Those two and every other fault of the block turn the feature off, and
  autumn logs it at ERROR (7.7.17).
- **Ceiling:** apps carry `MAX_STREAMED_PLAINTEXT_CEILING = 256_000_000_000` (256 GB, chunked
  files only; the most 32 MiB parts allow under the 10,000-part limit). Every app must carry
  it before any account is allowed past 5 GB. The 90 MB render cap does not move.
- **Autumn enforces the caller's tier** on the declared ciphertext length at chunked-session
  create and again on the real length at complete; clients learn their limit from an
  authenticated `GET /e2ee/upload/limits` -> `{ max_bytes }` (never naming the tier). **As built
  (Phase 4 slice 2):** the tier is read again at create, at every part and at complete (m2).
  The assembled length is the declared one, because every part has an exact size.
- A channel file of any tier still needs room in the pool and the share (7.7.7). Channel blobs
  have no TTL; the per-tier session TTL and in-flight budget are Phase 4's.

#### 7.7.10 Seams with other slices (S3-B0, #338)

- **S2.** Fetch and upload are authorised by LIVE state (steps 3 to 5 of 7.7.3), never by an
  upload-time recipient list, so a removal, an unseat, a lost ViewChannel or a removed device
  revokes fetch at once, and "seated without access" means files unavailable. The predicate
  is S2's `seat_holder_lacks_access`; S3 adds no copy. N0 (the v2 decoder and the grey
  "update" marker) landed in S2 native (3.6.1).
- **S4.** File keys need no history mechanism of their own: a reader who can decrypt the
  message (own epoch keys, S4 history links carrying epoch keys, 3.14, or the key-backup text
  section, 8.5) recovers the refs and fetches through live access, so new members and new
  devices read old files under the owner's history setting. The native channel attachment
  table is a cache rebuilt by re-decryption and is EXCLUDED from key backup. The wipe touches
  only `{ encrypted: null }` rows (7.7.5); `server_legal_holds` pauses the blob sweep as it
  pauses `history_wipes` (7.7.6).
- **S5b.** Stages (7.7.8); the purge amendment (7.7.5); Frozen refusals reuse
  `ProtTankFrozen` (no new error); the storage add-on (7.7.7).
- **S9.** `held` on every row (7.7.1); `FileRef.sha256` (the plaintext SHA-256) is reserved for
  franking and S9 asks S3 to check it before display (3.6.2); `fk` is reserved in the v2
  envelope (3.6.1). A report discloses the envelope, and with it every file key of that
  message; S9 designs `files[]` disclosure against that, and until then refuses file
  disclosures and the `attachments` plus franking start-up combination (S9-D14a).
- **S3c.** Phase 4 slice 2 adds the `ProtectedChannel` session kind (the same 7.7.3 order at
  create and again at complete), the assembled path `e2ee_pc/{channel_id}/{blob_id}` from
  `object_path()`, device-scoped ownership, the shared 5-session cap and the reaper's "does a
  `ProtectedChannelBlob` row own this object" probe. Production storage is Cloudflare R2, so
  the reaper must not rely on a lifecycle backstop (Cloudflare R2 rejects autumn's
  abort-incomplete-multipart call; gates still run on local MinIO).
  **Closed by OD-R5-1 (Phase 4 slice 2; owner-approved 2026-12-11; was open from B2, #349).**
  Both E2EE session kinds stay in `upload_sessions`: one session store, one reaper, one
  5-session cap. `rekey_files` selects work only from `Attachment` sessions (`kind` absent or
  `"Attachment"`), keeps every `e2ee_` path (`e2ee_chunked/` and `e2ee_pc/` included) and never
  selects a chunked `E2EEBlob` row. Its tests pin each kind
  (`m3_skips_e2ee_and_protected_sessions`, `m3_chunked_e2ee_blob_rows_never_selected`,
  `keeps_e2ee_chunked_and_e2ee_pc_objects`). The rule of 7.7.1 "Stored raw" is amended to
  match. As built: 7.7.17.

#### 7.7.11 Verification obligations (S3)

Both drivers (`TEST_DB=REFERENCE` and `TEST_DB=MONGODB`), in addition to the plan's list:
every upload and fetch refusal before step 6 is the same 404; Frozen upload and fetch are
refused only after the seat checks; an unseated, removed-device or lost-ViewChannel caller
gets 404; the claim CAS cases of 7.7.4; racing reservations never exceed the allowance; the
share cap; a recount heals a corrupted counter and loses to a concurrent reservation; a
missing storage doc reads as zeros; held rows survive every delete path and the sweep; a
legal hold pauses the sweep (7.7.6); every delete path ends with the object gone; the rekey
tool keeps `e2ee_pc/*`; the non-protected floor refuses `blob_ids`; pushd excludes `blob_ids`;
a rate arm exists for every new route. BE-FR1 adds: the share refusal is
`ProtectedStorageShareFull` and the pool refusal `ProtectedStorageFull`; a negative counter
is recounted inside the reservation; the S5 purge leaves a held row counted (no zero); a
legal hold keeps the rows of a deleted channel (7.7.6); the egress cases of 7.7.12.
B2 and BE-FR2 add, in autumn (`protected_blobs.rs`): the length header cases; a wrong
field and a short, long, silent or late body leave no object and no reservation;
`SendMessage` is refused after the 404 steps and before Frozen; a lost signer refuses the
upload, not the fetch; the strict `Range`; each member is held to their share and one
member cannot drain the channel's egress; a row without an object is the same 404 and
charges nothing. **B4 (lane B4-3) pays what the B2
audit owed before READY (MINOR 4):** the seeded router-level tests in `api.rs`, the
upload-then-fetch smoke that also runs on MONGODB, and the store-outage 500s (listed below).
**BE-FR4 (#378) pays the rest:** the total deadline end to end through the upload (B4 had it one
level lower, on `store_reserved_blob`) and the bounded memory of concurrent fetches. It adds to
the obligations: no object goes before its row's age (7.7.5); a hold set in the middle of a
sweep stops it; a hung object delete ends; a failing database stops an arm; held rows do not
starve the others.
**The pre-flag round (#383) adds**, each failing without its change. `revolt-autumn`,
`protected_blobs.rs`: `upload_needs_upload_files`,
`over_budget_fetch_is_refused_before_the_store`. `revolt-database`, `protected_blobs/tests.rs`:
`a_bulk_mark_moves_rows_that_do_not_decode`,
`recount_repairs_a_storage_document_that_does_not_decode`,
`the_reconcilers_reads_are_sent_with_read_concern_majority` (these three on MONGODB only; the
last reads the commands back from the profiler, which shows the read concern and not the
read preference), `the_reconcilers_reads_answer_as_the_plain_reads`,
`the_egress_fit_check_answers_as_the_add_and_writes_nothing`, and the outcome asserted in
`recount_heals_the_counters` and `recount_loses_to_a_concurrent_reservation`;
`messages/model.rs`: `delete_by_author_since_marks_the_blobs_of_the_deleted_messages`,
`delete_by_user_marks_the_blobs_of_the_deleted_messages`. `revolt-crond`,
`prune_protected_blobs.rs`: `a_recount_that_gives_up_is_counted_and_then_alerts`;
`prune_protected_blobs_e2e.rs`: `a_delete_by_author_destroys_its_files` and
`a_delete_by_user_destroys_its_files` now expect the mark and the 15 minutes, and
`a_message_gone_without_a_mark_loses_its_files` keeps the anti-join's path end to end (a
message row removed with no delete path).

**Tests that exist for B3, BE-FR3, B4 (#371) and BE-FR4 (#378).** Database tests run on the
driver `TEST_DB` names unless a line says otherwise.

- **Shape and refusals.** `revolt-database`, `messages/model.rs`:
  `blob_ids_shape_accepts_one_to_five_and_refuses_six`,
  `blob_ids_shape_refuses_empty_duplicate_and_malformed_lists`,
  `message_without_blob_ids_omits_the_key`,
  `protected_shape_takes_blob_ids_only_on_a_protected_row`,
  `protected_send_takes_well_formed_blob_ids_beside_ciphertext`,
  `protected_send_path_ignores_the_attachments_flag`,
  `blob_ids_outside_a_protected_channel_are_refused`,
  `insert_message_refuses_misplaced_or_malformed_blob_ids`,
  `an_update_never_carries_blob_ids`, `update_refuses_blob_ids_and_leaves_the_row_untouched`,
  `blob_ids_round_trip_through_bson`. `revolt-delta`:
  `execute_with_blob_ids_is_refused_without_side_effects` (webhook),
  `create_post_refuses_blob_ids` (forum), `schedule_refuses_blob_ids_on_any_channel`,
  `schedule_refuses_blob_ids_with_attachments_on`, `forward_never_carries_blob_ids`,
  `crosspost_never_carries_blob_ids`. `revolt-crond`:
  `scheduled_row_carrying_blob_ids_is_not_delivered`,
  `scheduled_row_carrying_blob_ids_for_a_protected_channel_fails_as_protected`. Push:
  `protected_notification_carries_no_blob_ids` (`revolt-models`),
  `protected_notification_is_queued_without_blob_ids` (`revolt-pushd`). No test names the
  interaction and import bodies, whose types have no such field (2.6).
- **The send.** `revolt-delta`, `message_send.rs`: `protected_send_blob_ids_pass_the_gate`,
  `protected_send_with_an_uploaded_blob_is_stored`,
  `protected_send_with_an_uploaded_blob_and_attachments_off_is_stored`,
  `protected_send_claim_miss_is_refused_and_stores_nothing`,
  `protected_send_claim_miss_uses_up_the_cid`, `protected_send_blob_ids_need_upload_files`,
  `blob_ids_refused_on_an_unprotected_channel`,
  `blob_ids_refused_on_an_unprotected_channel_with_attachments_on`. The advert, `root.rs`:
  `protected_channels_advert_attachments_off`, `protected_channels_advert_attachments_on`,
  `protected_channels_advert_attachments_on_with_growth_off`,
  `protected_channels_advert_attachments_off_with_growth_off`,
  `protected_channels_advert_attachments_on_with_e2ee_off`,
  `protected_attachment_max_size_equals_autumns_cap`.
- **The claim.** `revolt-database`: `insert_message_claims_its_blobs`,
  `insert_message_with_a_claim_miss_stores_nothing`,
  `insert_message_refuses_a_blob_of_another_device`,
  `insert_message_without_blob_ids_leaves_blobs_alone`,
  `a_replayed_nonce_with_blob_ids_is_a_duplicate_and_claims_nothing`,
  `two_sends_race_for_one_blob`, `two_sends_race_under_one_nonce`,
  `a_send_races_an_aborted_delete`.
- **The delete paths.** `revolt-database`: `delete_marks_the_blobs_of_the_message_deleted`,
  `bulk_delete_marks_the_blobs_of_the_deleted_messages`,
  `delete_leaves_a_held_blob_attached`, `bulk_delete_leaves_a_held_blob_attached`,
  `a_bulk_mark_moves_500_rows_per_transaction`,
  `channel_mark_moves_every_page_and_counts_the_rows`,
  `held_rows_neither_stop_nor_spin_a_paged_mark`,
  `messages_mark_covers_every_listed_message`,
  `a_reported_driver_error_carries_no_key_values`,
  `s3_the_delete_cascade_marks_the_channels_blobs_channel_deleted`,
  `s3_channel_delete_and_server_delete_mark_the_channels_blobs`,
  `s3_a_failed_delete_cascade_marks_no_blob` (its Reference half asserts nothing),
  `purge_marks_the_channels_live_blobs_purged_and_counts_them`,
  `refused_purge_marks_no_blobs`,
  `purge_leaves_a_held_blob_attached_and_counts_only_moved_rows`.
- **The listings (B4).** `revolt-database`, `protected_blobs/tests.rs`:
  `sweep_cursor_walks_every_row_once`, `stale_cursor_walks_every_row_once`,
  `listings_of_no_rows_are_empty`, `rows_that_change_mid_walk_do_not_break_the_cursor`,
  `storage_channels_page_walks_every_channel_once`, and on Mongo only
  `undecodable_rows_are_read_past_and_left_alone` and `listings_are_served_in_index_order`
  (BE-FR4: the attached page too, from the finds the profiler recorded).
  `init_creates_the_s3_collections_and_indexes` pins the index. BE-FR4:
  `a_reconciled_mark_round_trips_and_is_listed_for_the_sweep`.
- **The reconciler (B4, BE-FR4).** `revolt-crond`, `prune_protected_blobs.rs`, 54 tests; the
  object store is a fake that records. (a): `orphans_go_only_past_the_limit`,
  `an_orphan_claimed_first_survives`, `an_orphan_gone_first_is_skipped`. (b):
  `each_gone_cause_marks_as_reconciled`, `a_listed_blob_is_kept_in_every_live_state`,
  `a_blob_its_message_does_not_list_is_kept`,
  `a_blob_of_another_channel_than_its_message_is_kept`,
  `a_failed_message_read_is_not_gone`,
  `a_failed_channel_or_entitlement_read_is_not_gone`,
  `an_unread_row_keeps_the_others_of_its_message`,
  `a_row_is_judged_again_before_the_mark`, `a_bad_message_does_not_block_its_batch`,
  `marks_that_all_fail_are_not_multiplied`, `a_row_is_judged_again_after_its_batch_failed`,
  `the_grace_is_respected`. (c):
  `the_object_goes_before_its_row`, `a_legal_hold_pauses_the_sweep_of_its_server`,
  `a_legal_hold_does_not_stop_the_marks`,
  `an_unreadable_hold_deletes_nothing_of_its_server`,
  `a_failing_object_keeps_its_row_and_the_sweep_goes_on`,
  `a_row_held_since_it_was_listed_is_not_swept`,
  `a_row_swept_by_another_replica_is_skipped`,
  `a_row_that_cannot_be_read_again_is_not_swept`, `a_corrupt_path_is_never_deleted`,
  `a_failing_store_pauses_the_sweep`. (d): `recount_heals_every_channel_it_can`. All arms:
  `held_rows_are_untouched_by_every_arm`, `two_ticks_back_to_back_are_idempotent`,
  `a_failing_arm_does_not_stop_the_next`, `a_capped_sweep_goes_on_where_it_stopped`,
  `a_capped_anti_join_goes_on_where_it_stopped`. `main.rs`:
  `prune_protected_blobs_is_registered_once`. Added by BE-FR4: the numbers,
  `the_production_bounds`; the age, `a_young_row_is_kept_and_an_old_one_is_swept`,
  `a_reconciled_row_waits_a_day`, `a_row_with_no_reason_waits_a_day`,
  `a_marked_row_is_not_swept_in_its_tick` and `a_row_with_an_unreadable_reason_is_never_swept`
  (asserts on MONGODB only); the hold, `a_hold_set_mid_sweep_is_seen_at_the_next_page`,
  `an_old_hold_answer_is_read_again_before_the_delete`,
  `a_hold_set_while_the_row_is_read_again_stops_the_delete`; the timeout,
  `a_hung_object_delete_times_out`; the alert, `an_unusual_run_is_a_number_and_a_share`,
  `a_mass_of_gone_rows_alerts_once_and_is_marked`; the caps,
  `held_and_young_rows_do_not_starve_the_others`, `the_listing_of_a_tick_is_bounded`; the
  breaker, `a_breaker_counts_failures_in_a_row`, `arm_a_stops_on_a_failing_database`,
  `arm_b_stops_on_failing_reads`, `arm_b_stops_on_failing_marks`,
  `a_row_behind_the_stop_keeps_its_message`, `the_sweep_stops_on_failing_reads`,
  `the_sweep_stops_on_failing_row_deletes`; the rotation,
  `bad_ids_first_do_not_starve_the_good_ones`,
  `a_page_of_bad_ids_does_not_starve_the_next_page`.
- **The delete paths, end to end (BE-FR4).** `revolt-crond`, `prune_protected_blobs_e2e.rs`:
  the real delete, then the production reconciler (`Live`, `LIMITS`), then a look into the
  scratch bucket of the dev MinIO, and at the rows, the counters and the bytes of files that
  must stay. The paths that mark: `a_message_delete_destroys_its_files`,
  `a_bulk_delete_destroys_its_files`, `a_channel_delete_destroys_its_files`,
  `a_server_delete_destroys_its_files`, `a_purge_destroys_the_channels_files`,
  `a_termination_destroys_the_channels_files`; each must be through 20 minutes later, so a lost
  mark is not made up for by arm (b). Since #383 these include
  `a_delete_by_author_destroys_its_files` and `a_delete_by_user_destroys_its_files` (BE-FR4:
  they marked nothing, and their objects had to outlast the day). What no path marked is
  `a_message_gone_without_a_mark_loses_its_files`: its objects
  must outlast the day. And `orphan_uploads_are_destroyed`, `a_held_row_keeps_its_object`,
  `a_server_under_legal_hold_keeps_its_objects`, `a_missing_object_still_loses_its_row`. They
  call the model and engine methods, not the routes. `only_the_dev_store_is_written` guards the
  harness, which refuses any other store before it writes a byte.
- **autumn (B4).** Over HTTP on the router (`api.rs`):
  `protected_blob_round_trip_over_http`, `protected_blob_routes_follow_the_files_flag`,
  `protected_blob_outsider_gets_the_one_404`,
  `protected_blob_upload_needs_the_exact_length_header`,
  `protected_blob_upload_has_its_own_body_limit`, and the smoke
  `protected_blob_upload_attach_fetch_smoke` (REFERENCE and MONGODB: upload, attach through
  `insert_message`, fetch as another member). Store outage (`protected_blobs.rs`):
  `store_failure_is_a_500_and_charges_nothing`,
  `object_that_does_not_open_is_a_500_and_charges_nothing`. Settings:
  `settings_come_from_the_config`. BE-FR4, over HTTP, on REFERENCE:
  `trickled_upload_is_ended_by_the_total_deadline` (the row is `Aborted`, the reservation
  released, no object left; the deadline is shortened for the test) and
  `concurrent_fetches_do_not_read_ahead_of_stalled_clients` (8 clients that do not read, a file
  of the largest size each: no fetch takes more than 4 MiB from the store ahead of its client).
- **Not tested:** a server delete under a legal hold, through the sweep (R36, 7.7.6).

#### 7.7.12 Egress budget (S3 BE-FR1, #341; audit M2, D-13 re-check; BE-FR2, #347)

Channel blobs are fetched by every member, any number of times, with no ack cap, so one
seated member (or a few colluding accounts) could make a 5 GB file cost terabytes of
egress. Two byte budgets bound that. Both are database counters in one collection, charged
by one call. **BE-FR2 (#347) replaces BE-FR1's "two independent budgets"**: its per-user
half, an hourly fetch-bytes budget in autumn's rate limiter, was never built (the limiter
counts requests, 7.7.3 "Rate limits"), and without it one member could spend the whole
channel's day.

- **Per channel, per UTC day: a database counter** (both drivers), collection
  `protected_channel_egress`, Rust `ProtectedChannelEgress { id: "<channel_id>:<yyyymmdd>",
  channel_id, day: i32, bytes: i64, expires_at: Timestamp }`. `day` is the UTC date as
  `yyyymmdd`; `expires_at` is the end of that UTC day plus 2 days, and the TTL index
  `protected_channel_egress_expires` (`expireAfterSeconds: 0`, 2.7 "BE-FR1") removes old
  days. Reference: a map locked after `protected_channel_storage` (7.7.1). The budget is
  `channel_egress_bytes_per_day` (7.1; default 50 GB, `> 0`).
- **Per member, per channel, per UTC day (BE-FR2, #347; B2 audit M1).** One member's share
  of the channel's budget: `user_budget = channel_egress_bytes_per_day *
  channel_egress_user_share_pct / 100`, rounded down (computed in i128). The key is
  `channel_egress_user_share_pct` (7.1): u8, default 25, valid `1 ..= 100`; any other value
  fails the configuration at load (no clamp). No minimum is applied, so 0 is allowed as a
  result: a budget of a few bytes rounds to a share of 0, and such a channel serves no
  file. What it closes: a seated member could fetch their own `Uploaded` blob, drop the
  connection and repeat, and spend the default 50 GB in about 250 s at the request limit,
  pausing the channel's files for everyone until the next UTC day.
- **The per-member document.** A document of its own in `protected_channel_egress`, with
  the same `expires_at` and under the same TTL index; no migration change. Mongo: `_id` is
  the embedded document `{ channel_id, user_id, day }` (a channel's doc has a string
  `_id`), with the fields `channel_id`, `user_id`, `day`, `bytes` and `expires_at` (a BSON
  date). Reference: the same map, under the key `u:<len>:<channel_id>:<len>:<user_id>:<day>#`
  (`ProtectedChannelEgress::user_key`); it ends in `#` where a channel's key ends in a
  digit, and both ids carry their length, so no two counters share a key. Mongo MUST NOT
  read this collection through a typed struct (`expires_at` is a BSON date, and a
  per-member `_id` is not a string); no fetch method exists, and B4 must keep to that.
  **#383:** one read exists now, `protected_channel_egress_fits_for_user(channel_id,
  user_id, day, bytes, user_budget, channel_budget) -> Result<bool>`: whether the add below
  would add right now. It validates as the add does, answers `false` for bytes that can
  never fit, then reads the `bytes` of the member's counter and of the channel's (a missing
  one is zero) as plain documents, never typed, and writes nothing. Its answer can be old
  by the time of the add, which alone decides.
- **The methods**, on `AbstractProtectedChannelBlobs`. BE-FR1's
  `add_protected_channel_egress(channel_id, day, bytes, budget, expires_at) -> Result<bool>`
  is unchanged: atomically, if the day's `bytes` so far plus `bytes` is at most `budget`,
  add them (upserting the day doc) and return `true`; otherwise change nothing and return
  `false`. BE-FR2 adds `add_protected_channel_egress_for_user(channel_id, user_id, day,
  bytes, user_budget, channel_budget, expires_at) -> Result<bool>`, which the fetch route
  calls instead. In this exact order:
  1. validate: non-positive `bytes`, or a `day` that is not a `yyyymmdd`, is
     `InvalidOperation` (the same cases as the first method);
  2. `bytes` alone is over `user_budget` or over `channel_budget`: `false`, nothing
     written (an oversized request can never fit, so it charges no one);
  3. the member's counter: add if the total stays within `user_budget`; otherwise `false`,
     and the channel's counter is not touched;
  4. the channel's counter, as the first method: add if the total stays within
     `channel_budget` and return `true`; otherwise `false`, and the member's counter KEEPS
     the bytes charged at step 3. There is no refund: the two are separate atomic writes
     on Mongo (one lock on Reference, same result). It can only over-count the member,
     never under-count the channel, and the document expires with the others.
- **DECISION (BE-FR1), #341, amended by BE-FR2 (#347, #348): where it runs and what it
  answers.** Fetch step 7b (7.7.3): after every access check, the row lookup, the `Range`
  parse and the open of the object (and, since #383, after the read-only check that runs
  before the store is asked and answers the same 429), before the first byte is served, so
  only a seated
  member with a fetchable blob that exists ever sees it (no oracle for outsiders). It
  charges the bytes this response will serve: the row's `size` for a `200`, the range
  length for a `206`. A `HEAD` and a `416` are charged nothing. Charged up front and never
  refunded: a stream cut short still counts (fails closed, never over budget). `day`,
  `retry_after` and `expires_at` come from one clock read. Over either budget, the fetch
  answers `InSlowmode { retry_after }` (429, the existing variant S2's successor limit
  already reuses, 7.6 "S2"), with `retry_after` the seconds until the next UTC midnight; no
  new error variant. **The member's refusal and the channel's are the same answer**: same
  status, same type, same `retry_after`, and a client cannot tell them apart (both end at
  the same midnight, so the client rule is one). A request larger than what is left of
  the day is refused whole, never served in part; clients fetch big files by `Range`, so a
  later, smaller range can still fit. An `InvalidOperation` from the method is a server
  bug and answers `InternalError`, never 429.
- **Nothing is deleted.** Over budget is a pause, never a prune: no blob and no row is
  touched, uploads are unaffected, and the next UTC day starts new documents. What a
  refusal writes: an oversized request and a member refusal write nothing; a channel
  refusal leaves the member's counter charged (step 4).
- **What it does not do.** The channel's counter is shared, so members together can still
  exhaust it and pause the channel's downloads for everyone until the next UTC day; the
  share only stops one member doing it alone (at the default 25 it takes four). A member
  who keeps fetching in an exhausted channel spends their own share on refusals. The
  upload route never reads either counter. The reconciler and the sweep never read them. A
  file larger than a member's share (at the defaults 12.5 GB a day; an S3c tier above
  that, 7.7.9) cannot reach one member in full within one UTC day; the S3c tier review
  weighs that against the two keys.
- **Verification (both drivers):** racing adds never exceed the budget; an add over budget
  returns `false` and writes nothing; a new `day` starts from zero; the fetch answers 429
  with `retry_after` up to the next UTC midnight and serves no byte; a `206` is charged its
  range length; with the budget exhausted the blob, its row and the storage doc are
  unchanged; the TTL index exists with the pinned name. BE-FR2 adds: racing adds never
  exceed a member's share; a member refusal leaves the channel's counter as it was; a
  channel refusal leaves the member's counter charged; an oversized request writes
  neither; one member at their share does not stop a second member; a share of 0 serves
  nothing.

#### 7.7.13 Accepted residuals (S3 B2 and BE-FR2, #350; B3, #358)

Known and accepted in this round, not fixed. Each names what would close it.

- **Multipart uploads left dangling by a restart or a task panic (B2 audit MINOR 5).** The
  store helper aborts its own upload on every failure it sees (7.7.3). An autumn restart,
  or a panic inside the upload task, ends it mid-flight with parts already on the store.
  No object exists, because the upload never completed, and the row is released (by the
  handler after a panic; by arm (a) after a restart, once `blob_orphan_hours` have passed).
  The parts stay, and the reconciler cannot see them: it works from rows and objects, and
  an unfinished multipart upload is neither. The backstop is the store's own stale-upload
  expiry. **DECISION (B4), #367 (closes B2's "B4 decides"): no app-side sweep of unfinished
  multipart uploads.** At start autumn's `ensure_bucket_lifecycle` asks the store for ONE
  bucket-wide rule (empty prefix, so `e2ee_pc/` too): abort an incomplete multipart upload 3
  days after it began. Only a store that takes the rule has it. MinIO rejects it, which
  autumn logs and treats as success; MinIO's own `stale_uploads_expiry` (72 h) applies
  instead. Cloudflare R2, which is production, rejects it too (7.7.10), and autumn starts
  anyway. So in production only R2's own expiry of incomplete uploads is left, and that it is
  on and covers `e2ee_pc/` must be confirmed before the flag goes on (7.7.15). Until the
  store expires them the parts cost storage and nothing else: they are no object, count
  toward no allowance and nobody can fetch them.
  **Phase 4 slice 2 adds an app-side sweep for two prefixes (amends #367).** Crond's
  upload-session task aborts a multipart upload under `e2ee_chunked/` or `e2ee_pc/` that began
  more than 2 h ago and that no session names (7.7.17). That covers a one-shot upload left by
  a restart too; the 2 h age keeps clear of one in flight (10 minutes at most). It never lists
  `chunked/`. No test store proves the prefix listing (dev MinIO lists by exact key only), so
  an operator check on R2 is owed before Phase 4 slice 6. R2's own expiry (7.7.15 item 3)
  stays the backstop.
- **Response timing can tell a non-member that an id is a protected channel (B2 audit
  NIT).** The refusals of steps 3 to 5 have identical bodies (7.7.3) but not identical
  work: an unknown id ends after one read, a protected channel goes on to the server, the
  membership, the permissions and the seats. With enough requests a caller without access
  can tell "this id is a protected channel" from "no such channel". It learns nothing
  about any blob (nothing before step 6 reads the blob collection), and the request bucket
  slows the measurement. What would close it: the same reads on every miss, or a response
  delayed to a fixed floor. Not planned.
- **An over-budget fetch opens one store GET that is dropped (BE-FR2, #348). Closed
  (#383).** The order was probe, open, charge (7.7.3), so a fetch refused at step 7b had
  already opened the object. The read-only check now runs before the store is asked
  (7.7.12), so a member who is over the budget costs no store call. What is left: two
  fetches that pass the check at the same moment, with room for one, both open the object,
  and the charge refuses one of them, whose handle is dropped unread.
- **A send can commit after the marks (B3 audit m5, #358).** A send past its 7.3 checks can
  commit its insert and claim after the purge's passes, or after a channel delete, and leave
  an `Attached` blob. After a mark but before the purge's message delete, the blob outlives
  its message; after both, blob and message stay, the message under a Deleted entitlement or
  in a channel that is gone. A later purge pass, if one is left, marks it. What closes it:
  reconciler arm (b) (7.7.5; built in B4, #362), which treats as gone a missing message, a
  missing channel, a Deleted entitlement, AND an existing channel with no entitlement. Testing
  the message alone would keep such a blob forever. An upload in the same position leaves a
  `Reserved` or `Uploaded` row, which arm (a) takes.
- **`protected_channel_storage` of a deleted channel stays (B3, #358).** No delete path
  removes it. It is one small document per deleted channel; the marks take out every byte
  they release, so it ends up counting only held bytes (and, until the reconciler has run, a
  late send's).
- **Held blobs stay live and counted after a purge or a channel delete (B3, #358).** The
  marks skip them (7.7.1), so they keep their state, their object and their bytes in that
  document until S9 clears the hold. By design: that is what the hold is for.
- **A row that does not decode stays, with its object (B4, #365; a reason this build does not
  know included, BE-FR4, #372).** The listings read past it
  (7.7.5), so no arm takes it, and it keeps counting toward the allowance while its state is
  live. A delete path still marks it (#383, 7.7.5: the bulk marks take every row they
  select, and a row that does not say what it holds releases nothing until the recount), and
  then it is never swept: the row and its object stay until an operator removes them. No
  code writes a row its own build cannot read
  (an older build is another matter, 7.7.15). What closes it: repairing or removing it by hand,
  found by the `PROTECTED_ROW_UNDECODABLE` and `PROTECTED_BLOB_MARKED_UNREAD` logs. The
  second half, a bad row that failed a user's delete, is closed (#383; audit ruling 2).
- **Bad message ids slow arm (b) down (B4, #362; BE-FR4, #373).** The one-by-one pass after a
  failed mark stops after 5 failures in a row (7.7.5), so good ids behind five bad ones wait.
  B4 could meet the same list in the same order on every walk and never reach them; BE-FR4
  counts per page and starts one row further on every completed walk, so each is reached after
  at most as many walks as its page has candidates (the turn is in memory: a restart starts it
  over). Ten failures in a row also stop the arm for the tick, which then goes on behind that
  page. Files stay, none is lost. What closes it: repairing the rows, named by the
  `PROTECTED_BLOB_MARK_FAILED` log.
- **The sibling veto is per page (B4, #362).** Arm (b) marks by message id and vetoes from the
  rows it has read. A row on another page, or one that does not decode, has no say: if it is a
  mismatch while a sibling is gone because the channel or its entitlement is gone, the mark
  of the sibling takes it too. Only files of a channel that is itself deleted or purged are
  reached this way. What would close it: reading every row of a candidate's message before
  the mark.
- **The quota is released at the mark, the bytes later (BE-FR4, #378; audit L3).** A mark
  releases a row's bytes at once and its object stays for 15 minutes, for a day when the row is
  `Reconciled`, and as long as a legal hold lasts. A member can upload, delete and upload again,
  and the store then holds more than the allowance and the share cap say; only the
  `protected_upload` bucket (10 per 10 s, 7.7.3) slows it. This is why the ordinary wait is 15
  minutes and not longer. What would close it: releasing at the sweep, or a cap on a channel's
  bytes that wait for it. **Looked at again (#383): left as built, for the owner to rule.**
  Releasing at the sweep makes a deleted file hold its uploader's allowance for 15 minutes,
  for a day when the row is `Reconciled` and for as long as a legal hold lasts, and changes
  what `used` means for the reservation, the share cap, the recount and the meter (7.7.16)
  at once; a cap on the waiting bytes needs a new refusal and a new limit. Both are design
  changes, not fixes. A chunked row (7.7.17) waits a day whatever its reason, so a member who
  uploads, deletes and uploads chunked files again can leave up to a day of their upload
  bandwidth waiting in the store beyond the allowance (wave-3 audit; not closed here). The
  bound today for one-shot files: one member, 10 uploads per 10 s of at most 20 MiB
  each, so at most some 18 GiB of deleted files waiting per member per 15 minutes, each
  upload still held to the allowance and the share when it is made.
- **What the recount does not see (BE-FR4, #378; audit L4; looked at again, #383).** It sums
  live rows, so it knows
  nothing of objects without a row or of the bytes of `Deleted` rows. It does not visit a
  channel without a storage document, so live rows there are counted only once a reservation or
  a mark makes one. On Mongo a live row whose `size` is not a number counts as zero, and a row
  whose state is not one of the three live ones does not count. It removes no file: a wrong
  counter admits or refuses uploads, no more. **Closed in #383 (7.7.5 (d), 7.7.7):** a
  storage document that does not decode is repaired instead of failing every walk; a recount
  that gave up is no longer reported as done, it is counted apart and alerts the second
  time in a row; a healed channel gets a log line with the counters before and after.
  **Left:** the listing is still driven from the storage documents. No delete path removes
  one and every reservation and mark writes it, so a channel has live rows and no document
  only after a document was removed by hand; a listing from the blob rows would be a second
  walk over every row for that one case.

#### 7.7.14 Client-facing answers of the file routes and the send (S3 B2 and BE-FR2, #351; BE-FR3, #360)

What a client sees and what it must do. Every body is the usual `{ "type": ... }` error
body, except the `416`. The request buckets of 7.7.3 answer the rate limiter's own 429,
whose `retry_after` is in milliseconds; `InSlowmode` is in seconds (4.9).

| Route | Case | Status | `type` | Client rule |
|---|---|---|---|---|
| upload | the body stalled (30 s), was incomplete or late (10 min), was not exactly `x-blob-length` bytes, or the field was not `file` | 400 | `ProtectedBlobInvalid` | re-send the SAME encrypted bytes; never encrypt the file again (one key, one artifact) |
| upload | `x-blob-length` missing, empty or not all digits | 400 | `ProtectedBlobInvalid` | a client bug; a blind retry cannot help |
| upload | no `SendMessage` in the channel | 403 | `MissingPermission { permission: "SendMessage" }` | not allowed to send here; do not retry |
| upload | no `UploadFiles` in the channel (#383) | 403 | `MissingPermission { permission: "UploadFiles" }` | not allowed to send files here; do not retry. The same answer the send gives for files |
| upload | the list signer's device is lost | 409 | `ProtectedChannelResecuring { reason: "owner_device_lost" }` | as the send's refusal (6.1) |
| upload | a removal is pending | 409 | `ProtectedChannelResecuring { reason: "pending_removal" }` | as the send's refusal (6.1) |
| upload | declared length 0 | 422 | `FileTooSmall` | do not retry |
| upload | declared length over the cap, or a digit string past u64 | 422 | `FileTooLarge { max }` | do not retry; `max` is the ciphertext cap (S3a: 20971852) |
| upload | the channel is over its allowance | 409 | `ProtectedStorageFull { used, allowance }` | 7.7.7; nothing is pruned |
| upload | the uploader is over their share | 409 | `ProtectedStorageShareFull { used, max_share }` | 7.7.7 |
| fetch | over the member's share OR over the channel's daily budget (the two cannot be told apart) | 429 | `InSlowmode { retry_after }` | wait `retry_after` seconds, which run to the next UTC midnight; do not retry sooner |
| fetch | no row, a row the caller may not see, or a row whose object is missing | 404 | `NotFound` | show the file as unavailable |
| fetch | a `Range` the route does not take | 416 | none (`Content-Range: bytes */<size>`) | a client bug; send one `bytes=` range |
| send | a malformed `blob_ids`, or a claim miss (an id that is not this device's own unsent upload in this channel) | 400 | `ProtectedBlobInvalid` | on the FIRST attempt under that `cid`, its answer received: nothing was stored. Do NOT re-send with the same `cid`: re-upload the missing files if needed and send with a NEW `cid` (below). After an earlier attempt under that `cid` whose answer was lost: "possibly delivered", refetch, never post again automatically (BE-FR4, #376) |
| send | files without `UploadFiles` in the channel | 403 | `MissingPermission { permission: "UploadFiles" }` | not allowed to send files here; do not retry. Text alone does not need it |
| send | `blob_ids` off protected channels, malformed or not | 400 | `ProtectedFieldRefused { field: "blob_ids" }` | a client bug; never retried, never downgraded to plaintext (9.2) |
| both file routes | any access miss (steps 3 to 5) | 404 | `NotFound` | the same 404 as above |
| both file routes | Frozen, Settling, Deleted, Terminated, or no entitlement | 403 | `ProtTankFrozen` | 7.7.8 |
| both file routes | `e2ee_enabled` or `attachments` off | 400 | `FeatureDisabled { feature }` | hide the file plane (7.1 "S3") |
| both file routes | a bot, or a session bound to no E2EE device | 401 | `NotAuthenticated` | |
| both file routes | a store or server failure | 500 | `InternalError` | retry later; an upload re-sends the same bytes |
| chunked (7.7.17), every route but abort | `[features.e2ee_attachments]` off or invalid (step 1c) | 404 | `NotFound` | use the one-shot route (up to 90 MB) |
| chunked create | declared length at or under 90001388 (the ciphertext of 90 MB), or negative | 422 | `FileTooSmall` | use the one-shot route |
| chunked create, part, complete | declared length over the caller's tier. At part and complete the tier was lowered mid-upload: the session is aborted and the row released | 422 | `FileTooLarge { max }` | do not retry; `max` is the tier's CIPHERTEXT cap (5000076316 at the default 5 GB), not a plaintext size |
| chunked create | the caller's chunked uploads released in this channel today reached the daily cap (OD-R5-12) | 409 | `ProtectedStorageShareFull { used, max_share }` | `used` is the bytes released today, `max_share` the cap; wait for the next UTC day |
| chunked create | five upload sessions open, of any kind | 429 | `TooManyUploadSessions { max: 5 }` | finish or abort one |
| chunked part, status, complete, abort | no such session, or one of another user, device, kind or channel | 404 | `NotFound` | the same 404 as an access miss |
| chunked part, complete | the session is aborted or expired, not open for parts, inside the last `complete_budget` before expiry, or lost its reservation (idle 2 h, lost access, the owner's release) | 404 | `NotFound` | start again with a new create and the SAME encrypted file; never encrypt it again |
| chunked part | a part number or a size the session cannot hold | 400 | `InvalidOperation` | a client bug |
| chunked part | other bytes for a recorded part, or another PUT of that part in flight | 409 | `UploadSessionConflict` | other bytes are never accepted (one key, one artifact); re-send the identical part after the other PUT ends |
| chunked complete | a part is missing | 400 | `UploadIncomplete` | read the status and upload the missing parts |
| chunked complete | a part is still in flight | 409 | `UploadSessionConflict` | retry when the PUTs end |
| chunked abort | the session is completing or complete | 409 | `UploadSessionConflict` | nothing to abort; a complete file that is never sent is an orphan (arm (a)) |
| owner release (delta, 7.7.17) | not the owner, or any access miss | 404 | `NotFound` | |

- A plaintext fallback is never a client rule: a refused upload is never sent as an Autumn
  upload (7.7).
- The first row is the one retry that matters. A retried upload gets a new blob id; the
  failed one was released (`Deleted { Aborted }`) and counts against nothing.
- **A refused send needs a new `cid` (BE-FR3, #360).** The claim runs after `consume_nonce`
  (7.3 step 8), so a claim miss has already used the `cid` up: a re-send under it answers
  `DuplicateNonce`, even with a good list. A client reads that as "possibly delivered" (3.10)
  although nothing was stored, so the message would be lost. A malformed list is refused
  before that and leaves its `cid` free, but the answer is the same, so the rule is always a
  new `cid`. This does not break 3.10's "never re-encrypt under a new `cid` blindly":
  `ProtectedBlobInvalid` says that this send stored nothing. **BE-FR4 (#376; audit L5): and it
  says no more, so the rule is for the first attempt under a `cid`, its answer received.** After
  a lost answer ANY later refusal under that `cid`, this one included, is "possibly delivered":
  the client refetches and never posts the message again on its own, under any `cid` (3.10,
  9.2). A new `cid` is a new envelope; the files are not encrypted again. Uploads the refused
  send named that are still good stay `Uploaded` and may be named again by the same device; a
  missing one is uploaded again (the same encrypted bytes) and gets a new blob id.
- **Never retry a 429 before `retry_after` (BE-FR3, #360)**, on any of these routes, the send
  included. Mind the unit: milliseconds from the request buckets, seconds in `InSlowmode`
  (above).

#### 7.7.15 Flag-on checklist (S3 B4, #368; BE-FR4, #377; B5-FR, #382)

Before `[features.protected_channels] attachments` goes on anywhere, in addition to the
rollout rules of 1.1 (N0 on every protected device, S9's franking guard, the HOLDs), each
confirmed on that deployment and not read from this document:

1. **B4 and BE-FR4 are deployed:** the crond that runs `prune_protected_blobs`, and the
   migration block of 2.7 with its indexes. It is the backstop of every delete path, and the
   only one that destroys an object (7.7.5). The pre-flag round (#383) adds no migration.
2. **crond's object store credentials reach the bucket.** The sweep runs in crond and deletes
   by the row's `bucket_id` and `path`, so crond needs delete rights on autumn's bucket.
   Without them every object delete fails, the rows stay `Deleted` with their objects, and
   the sweep pauses on every tick.
3. **R2's own expiry of incomplete multipart uploads is confirmed** on the bucket and covers
   `e2ee_pc/` (#367, 7.7.13); on MinIO, `stale_uploads_expiry` is 72 h.
4. **The Mongo connection string sets no secondary `readPreference`**, for crond above all.
   Since #383 the reads arm (b) decides "gone" on, and the sweep "still `Deleted`" and "no
   hold", name the primary and `majority` themselves (7.7.5 "Why the grace is enough"), so
   this item is a second line and no longer the only one. The listings are still plain
   reads: on a lagging secondary they would only show an arm fewer rows, later.

BE-FR4 (#377) adds. Decisions owed:

5. **Answered (2026-12-01, #381): the owner confirmed the 24 hours** of a `Reconciled` row
   ("Yes, 24 hours"; 7.7.5 "The age").
6. **The owner / S9 decide what a server delete under a legal hold does** (7.7.6, R36). Today
   it marks the files and clears the hold, and the files are destroyed.

Code that was owed, done in the pre-flag round (#383). To confirm on the deployment: the
build of delta, autumn and crond carries it.

7. **Done: a bulk mark marks a malformed row too** (audit ruling 2) and leaves the bytes to
   the recount, so that one bad row does not fail a user's delete, a channel delete or a
   purge (7.7.5 "Rows that cannot be decoded").
8. **Done: the judge and sweep reads are pinned to primary and majority** in the code (audit
   ruling 4), so that item 4 is not left to the connection string alone (7.7.5 "Why the
   grace is enough").
9. **Done: marks in the ban prune and in account deletion** (audit L1), so that these files
   do not wait for arm (b) and its day (7.7.5).
10. **Done: the quota released at the mark and the recount's blind spots** (audit L3, L4)
    were looked at again (7.7.13). The recount repairs a storage document that does not
    decode, says when it gave up and logs what it healed. The quota is still released at the
    mark: changing that is a design decision, and **the owner is owed the question** (the
    bound and the two ways to close it are in 7.7.13).

Also in that round, from the final audits: an upload needs `UploadFiles` (7.7.3 step 5b), and
a fetch over its budget is refused before the store is asked (7.7.3, 7.7.12).

Rules for operation, from the flag on:

11. **Never run crond against a database that is being restored, or against a clone.** Stop
    crond FIRST, then restore, and start it only once the database is known to be whole. To arm
    (b) a message that is not restored yet is a message that is gone. A clone's rows name the
    `bucket_id` and `path` of the ORIGINAL's objects, so a crond on the clone that reaches the
    store destroys the original's files: an upload that was claimed after the clone was taken
    is an orphan there. An orphan waits 15 minutes and not a day, and the mass alert (7.7.5)
    does not cover arm (a): it is a help, not the safeguard.
12. **Rollback floor.** A build without `Reconciled` cannot decode a row that has it: its
    listings read past the row, so the object is never destroyed (it leaks), and a read of that
    one row is an error (autumn's fetch answers 500 where it owes the 404). It has none of the
    ages either, so its sweep destroys every other marked row at once. So once the flag was on
    anywhere, no service that reads blob rows (crond and autumn today) goes below the build that
    carries `Reconciled`, not even after the flag is off again.

B5-FR (#382) adds:

13. **`[features.protected_channels]` is the same on delta and autumn**, the whole table
    (`attachments`, `storage_per_slot_bytes` and `storage_max_share_pct` above all), and
    `e2ee_enabled` beside it. The meter (7.7.16) answers from delta's copy and the reservation
    decides from autumn's: with different numbers the meter shows an allowance or a share limit
    that no upload is held to, and with `attachments` on one side only the two refuse
    differently (a meter while every upload is refused, or uploads with no meter). Confirmed by
    reading both services' configuration on the deployment.

#### 7.7.16 Storage reads (S3 B5, #379, #380; B5-FR, #382; plan 2.7)

Two delta routes (`routes/channels/protected_storage.rs`) for the storage meter. Both only read.
**Phase 4 slice 2:** the same file holds a third route that writes, the owner's
`POST /channels/:id/protected_storage/release_pending`. It releases the channel's chunked
uploads under way (7.7.17).

| Route | Caller | Answer |
|---|---|---|
| `GET /channels/:id/protected_storage` | a seated member | `{ used, reserved, allowance, share_limit }` |
| `GET /channels/:id/protected_storage/members` | the server owner | `{ members: [{ user_id, bytes }] }`, and `partial: true` when rows were left out |

- **Checks: those of the blob fetch (7.7.3), in its order.** `e2ee_enabled`, then `attachments`
  (`FeatureDisabled`, alike for every caller, before any channel is read); a session bound to an
  E2EE device and no bot (`NotAuthenticated`); then one 404 `NotFound` for a channel that is
  missing or not protected, a caller without access (the reconciler's predicate, so no staff)
  or without an active seat, and a device that is not in the open Text group; then
  `ProtTankFrozen` for Frozen, Settling, Deleted, Terminated or no entitlement. The answers and
  client rules are those of 7.7.14; the client shows no meter for any of them.
- **Why the device is checked** for two numbers: a change of `used` gives away when a file comes
  and how large it is. Who may not fetch the file learns neither, and a removed device loses both
  at the same commit. **Why `attachments` is checked:** a server with files off answers the same
  refusal on delta as on autumn.
- **The numbers are the reservation's (7.7.7).** `used` and `reserved` are the document's, a
  missing one is zeros; `allowance` = `storage_per_slot_bytes * slot_cap + extra_bytes`;
  `share_limit` is `storage_max_share_pct` percent of it. The share cap cannot be turned off
  (at 100 percent it equals `allowance`), so `share_limit` is always a number. Every field is an
  integer >= 0. `used + reserved` may exceed an allowance that shrank. A negative counter or
  allowance, an overflow or a percentage outside `1 ..= 100` is `InternalError` and never a
  number: a reservation does not trust them either, and the recount heals the counter.
- **One implementation of the limits,** in `revolt-database`: `protected_slot_allowance` (autumn's
  step 8), the extra storage and the share (`check_quota`), and `protected_storage_quota`, which
  puts the same parts together for this route. The reservation's decisions and errors are
  unchanged. Tests compare the answer with what a reservation enforces, to the byte.
- **The document is a cache and the read is not a lock.** A reservation may land between the
  answer and the upload; the upload decides.
- **`members`: sent files only (B5-FR, #382; amends #380).** Per uploader the bytes of the
  `Attached` rows, held ones included: the files in messages that were sent. Never `Reserved` or
  `Uploaded` (an upload under way) and never `Deleted`. From the rows and not from the document,
  summed by the database. Largest first, ties by ascending user id, at most 100; no cursor in
  S3a. Uploaders who lost their seat are listed. No names, counts, ids or times of files.
  **Why (owner, 2026-12-02: "Yes, sent files only"):** with uploads under way counted, an owner
  who polls the list sees a member's unsent uploads and when they happen, orphans included for up
  to 6 h; a sent file is in the channel, where the owner sees it anyway. **The share check and
  the meter are unchanged:** a reservation still counts every live row, so a member's own
  `ProtectedStorageShareFull` may name more bytes than the owner's list shows for them.
- **A row that cannot be true is left out and counted, never served (B5-FR, #382).** A sent row
  of a negative size (on Mongo also a size that is not an integer, or an uploader that is not a
  string) adds nothing, and an uploader whose total reaches 2^53 is not listed (the client's JSON
  number is no longer exact there, and its parser refuses the whole list); each counts one. Both
  drivers leave out in one function (`uploader_list`). When anything was left out the route logs
  `PROTECTED_STORAGE_MEMBERS_SKIPPED` at warn with the count and answers `"partial": true`;
  otherwise `partial` is absent. **Why not an error:** one bad row would hide the owner's whole
  list; `partial` keeps a list with rows left out from passing for a complete one. The client
  today reads `members` only and ignores `partial`: it still parses the answer, and shows such a
  list as if it were complete. Saying so on the page is a client follow-up.
- **Time limit (B5-FR, #382).** The list's aggregation runs with `maxTimeMS` 2 s
  (`BY_UPLOADER_MAX_TIME`). It reads one channel's `Attached` rows through a channel index,
  milliseconds on a healthy database; past the limit something is wrong, and the route answers
  `InternalError` (logged as `PROTECTED_STORAGE_MEMBERS_TIMEOUT`) instead of keeping a server
  thread busy. The client then shows no list, only its failed state. The Reference driver has
  no limit. A test reads the limit back from the database profiler; another explains the read
  first and fails on any scan that is not a channel index.
- **The owner check** is the hard id check of the seat-list write (4.3 step 2: the caller IS
  `server.owner`), never the permission calculus, which grants staff everything. It comes after
  the checks of a seated member and before the entitlement, so any other caller gets the one 404
  and never the stage. **The owner must pass the seat and device checks too (accepted ruling,
  2026-12-01):** an owner who is not seated, or whose device is not in the Text group, gets the
  404, so the per-member numbers are never easier to read than the channel's own. **Tested
  (B5-FR, #382):** an owner who is staff gets the 404 on both routes (the access predicate keeps
  staff out before the owner check is reached); a second session of a member or of the owner is
  refused (`NotAuthenticated`) without a device of its own and gets the 404 with one outside the
  Text group. A session never borrows the device another session of the same user is bound to.
- **Rate arm:** `protected_storage`, 10 per 10 s per session and channel, shared by the two.
  The release route has its own, `protected_storage_release`, checked first (7.7.17).

#### 7.7.17 S3c chunked sessions (Phase 4 slice 2, #384; OD-R5-1, OD-R5-12)

A channel file over the one-shot cap goes up as an upload session of the `ProtectedChannel`
kind in `upload_sessions` (OD-R5-1, 7.7.10). Create reserves the full declared ciphertext. The
parts are stored raw (no server key, no sniff, no dedupe) at the reserved row's `path`,
`e2ee_pc/{channel_id}/{blob_id}`. Complete assembles them there and marks the row `Uploaded`.
From then on the row is an ordinary channel blob: the claim (7.7.4), the fetch (7.7.3), every
delete path and the sweep treat it as they treat a one-shot one, except that the sweep waits a
day for a chunked `Deleted` row whatever its reason (complete step 8). The server learns the
ciphertext and its length, nothing else. Code: autumn `protected_upload.rs`, `e2ee_upload.rs`,
`ratelimits.rs`, `api.rs`; delta `routes/channels/protected_storage.rs`; database
`models/protected_blobs/`, `models/upload_sessions/`.

**Routes.** Autumn unless marked. Every route is always registered: the flag decides the
answer, never the router.

| Method | Path | Body limit | Bucket, requests per 10 s |
|---|---|---|---|
| POST | `/protected/{channel_id}/uploads` (create) | 64 KiB, JSON `{ total_size }` | `upload_create`, 5 |
| GET, HEAD, DELETE | `/protected/{channel_id}/uploads/{session_id}` (status, abort) | no body | `upload_session`, 20 |
| PUT | `/protected/{channel_id}/uploads/{session_id}/part/{n}` | `PART_BODY_LIMIT` (32 MiB + 64 KiB), raw bytes | `upload_part`, 30 |
| POST | `/protected/{channel_id}/uploads/{session_id}/complete` | no body | `upload_session`, 20 |
| POST | `/e2ee/upload/create` (DM kind) | 64 KiB, JSON `{ total_size, recipients }` | `upload_create`, 5 |
| GET | `/e2ee/upload/limits` | no body | `upload_session`, 20 |
| GET, HEAD, DELETE | `/e2ee/upload/{session_id}` | no body | `upload_session`, 20 |
| PUT | `/e2ee/upload/{session_id}/part/{n}` | `PART_BODY_LIMIT` | `upload_part`, 30 |
| POST | `/e2ee/upload/{session_id}/complete` | no body | `upload_session`, 20 |
| POST (delta) | `/channels/{id}/protected_storage/release_pending` | no body | `protected_storage_release`, 2, keyed by the channel |

- **The buckets are the plaintext chunked ones, on purpose:** one per-user upload budget across
  all three kinds, as the 5-session cap is one. The protected arms pin the method, the literal
  segments and the segment count, and sit above the generic `[_, "upload", ..]` arms, which the
  `/e2ee/upload/...` routes match.
- **HEAD is metered with GET.** axum's `get` answers HEAD with the whole GET handler, so every
  GET arm takes HEAD too, and a HEAD runs every check of the GET.
- **The delta arm** matches every method on that path and is checked before the meter's
  `protected_storage` arm, so a release never spends the meter's budget.
- **Answers.** Create: `200` with `{ session_id, chunk_size, total_parts, expires_at }`. Part:
  `200`. Complete: `200 { id }` (the one-shot upload answers `201`), and the same `{ id }` again
  after a lost answer. Abort: `204`. Status: `{ state, chunk_size, total_size, total_parts,
  parts, expires_at, blob_id }`, `blob_id` once `state` is `Completed`; that is the id for
  `blob_ids`. Create carries no name, no type and no key.

**Check order, protected kind.** "404" is the one `NotFound` of 7.7.3.

| Step | Check | Refusal |
|---|---|---|
| 1, 1b | as 7.7.3 | `FeatureDisabled { feature: "e2ee" }`, then `FeatureDisabled { feature: "protected_attachments" }` |
| 1c | `[features.e2ee_attachments]` on, loaded and valid (`is_enabled()`) | 404 (not `FeatureDisabled`; the exit gate's "every new route 404") |
| 2 | as 7.7.3 | `NotAuthenticated` |
| 3 to 5 | as 7.7.3 | 404 |
| 5b, 6, 6b | as 7.7.3 | `MissingPermission` (403), `ProtTankFrozen` (403), `ProtectedChannelResecuring` (409) |
| 7 | `total_size` above the floor, 90,001,388 (the ciphertext of 90 MB, the largest one-shot file; m1), then at most the caller's tier `max_ciphertext` | `FileTooSmall` (422; a negative length too), then `FileTooLarge { max }` (422) |
| 7a | the bytes of this caller's chunked uploads released in this channel today are below the daily cap (below) | `ProtectedStorageShareFull { used, max_share }` (409): `used` = released today, `max_share` = the cap |
| 7b | fewer than 5 open upload sessions, of every kind | `TooManyUploadSessions { max: 5 }` (429) |
| 8 | reserve the row: `Reserved`, `chunked: true`, `size = total_size`, `path` from `object_path`, `reserved_until` (below). Pool and share atomically, as 7.7.7 | `ProtectedStorageFull` or `ProtectedStorageShareFull` (409); a driver `InvalidOperation` is `InternalError` |
| 9 | open the multipart upload at the row's `path`, then insert the session with the tier's TTL (48 h; developer 144 h) | any failure releases the row `Deleted { Aborted }` and aborts the multipart upload |

Steps 8 and 9 run in a task of their own, as the one-shot route's (7.7.3).

Part, status, complete and abort run steps 1, 1b, 1c, 2 and 3 to 5 on the path's channel BEFORE
the session is read. Abort skips 1c (m7). Then the lookup: a session of the calling user AND
its bound device, of the `ProtectedChannel` kind, bound to the path's channel (M2). Every miss
is the 404: no session, another user's or device's, a DM or plaintext session (I9), another
channel's.

**Part**, then:

1. The session is `Pending` and `now <= expires_at - complete_budget` (M4). Else 404.
2. The part number and its exact size, else `InvalidOperation` (400). Checked before the
   reservation moves: a PUT the session can never hold is not activity.
3. Extend `reserved_until` (M3). Lost (the idle pass, the access pass or the owner took the row
   first): the session goes `Aborted`, its multipart upload is aborted, 404.
4. The tier again (m2). Over it: the session `Aborted`, the multipart upload aborted, the row
   `Deleted { Aborted }` (m4), `FileTooLarge`.
5. Store raw. The same bytes for a recorded part: 200. Other bytes: `UploadSessionConflict`
   (409), never stored. Another PUT of that part in flight: 409. The session aborted under the
   PUT (the store answers NoSuchUpload): 404.

**Status** moves nothing: a read is not activity.

**Complete**, then:

1. 5b, 6 and 6b again: a complete is part of a send with files.
2. The state. `Completed`: `{ id }`. `Aborted`: 404. `Completing`: re-entry (below).
3. M4: `now <= expires_at - complete_budget`, else 404.
4. Every part recorded, else `UploadIncomplete` (400).
5. The tier again (m2; m4 on refusal, as at part). The row's `size` equals `total_size`, else
   `InternalError`.
6. **N3: extend `reserved_until` to `now + complete_budget + grace`, never past `expires_at +
   grace`, BEFORE anything is assembled.** Lost: the session `Aborted`, the multipart upload
   aborted, 404, nothing assembled.
7. The session's compare-and-set `Pending -> Completing`, its composite slot holding the blob
   id. Lost to a part still in flight: `UploadSessionConflict` (409). Lost to a racing
   complete: it is joined.
8. Assemble once (an object already at the path is a retry after a crash, and is kept), then
   `mark_protected_blob_uploaded`, then the session `Completed`. The owner's release, the
   access pass and the reaper do not read `reserved_until`, so they can still take the row
   between 6 and 8, and the assembly can land after the release. The mark then misses: 404,
   logged at warn as `PROTECTED_CHUNKED_ASSEMBLED_AFTER_RELEASE blob=<id> channel=<id>` (no
   user id). The object is the sweep's: a chunked `Deleted` row waits 24 hours
   (`RECONCILED_SWEEP_AGE`) before arm (c) takes it, whatever its reason, so the row is still
   there when the late object is, and arm (c) deletes the object, then the row, under the
   legal-hold checks of 7.7.5. Nothing lists `e2ee_pc/` for objects without a row; the wait is
   what keeps a late object from being orphaned (wave-3 audit).

**Re-entry of a `Completing` session** (a crash, a lost answer, the loser of a race): past
`expires_at + grace / 2` it is the 404 before anything is read or moved, as on the DM kind,
clear of the reaper (`expires_at + grace`). Before that, the row
decides. `Uploaded` or `Attached`: the session is finished, `{ id }`. `Deleted`: the multipart
upload is aborted, 404, and the session stays `Completing` for the reaper. `Reserved`: step 6,
then 8. If step 6 fails, the row is read again: `Uploaded` or `Attached` (a racing complete
committed) is `{ id }`; anything else is the multipart abort and the 404.

**Abort:** steps 1, 1b, 2, 3 to 5 and the lookup, never 1c (m7: an upload started while the
block was on can always be given up). The session goes `Aborted`; its multipart upload is
aborted now, best effort (the sweeps finish it); the row, while still `Reserved` and unheld,
goes `Deleted { Aborted }`. `204`, also for a session already `Aborted`: the steps run again,
so an abort cut short is finished. `Completing` or `Completed`: `UploadSessionConflict` (409).
It runs in a task of its own. A caller who lost access gets the 404 and cannot abort; the
access pass releases that row. Unlike the plaintext abort (a flip; the store waits for
expiry), both E2EE kinds abort the multipart upload at once.

**The DM kind** (Phase 4 design 5.1 to 5.4). Create checks `e2ee_enabled`, 1c (404), no bot
(`IsBot`), a bound device, the recipients (1 to 128, well-formed, unique; `FailedValidation`),
`SendMessage` to every other recipient user, the floor, the tier, the fan-out
(`recipients x total_size <= fanout_bytes`, else `FileTooLarge { max: fanout_bytes /
recipients }`), at most 10,000 parts, then the 5-session cap. No reservation. Complete checks
`SendMessage` again and mints an `E2EEBlob` whose id is the session id, at
`e2ee_chunked/{session_id}`, `chunked: true`, `expires_at` from the tier's retention. A
`Completing` re-entry past `expires_at + grace / 2` is a 404, clear of the reaper.
`GET /e2ee/{blob_id}` serves a chunked blob in strict ranges and never marks it fetched (F13).
`limits` answers `{ max_bytes }` (plaintext bytes, the caller's tier) with `Cache-Control:
private, no-store`, or 20,000,000 while the block is off or invalid. The DM one-shot cap
follows the block: 91,000,000 bytes on, 20,971,852 off (M1).

**Errors.** Only existing `ErrorType`s, so the client needs no new cast. The client rules are
in the 7.7.14 table. `FileTooLarge.max` is always a CIPHERTEXT length, in the units
`total_size` declares: the tier's `max_ciphertext` (5,000,076,316 at the default 5 GB;
100,001,525,900 for developers), on the DM kind also the fan-out share per device or the part
ceiling. It is never the plaintext `max_bytes` that `limits` answers.

**`reserved_until`** (7.7.1):

- Create and every well-formed part set it to `min(now + idle_window, expires_at + grace)`:
  2 h of idle time (`idle_window_secs` 7200), never past the session's expiry plus
  `complete_grace_secs` (3600). An upload that sends no more parts gives its reservation back
  2 h after its last part, or 2 h after create if it never sent one (N2).
- Complete sets it to `min(now + complete_budget + grace, expires_at + grace)` (900 s +
  3600 s) before it assembles (N3). A fresh complete never reaches the cut, because it is
  refused after `expires_at - complete_budget` (M4); a `Completing` re-entry, open until
  `expires_at + grace / 2`, is cut to it. A reservation never lives past `expires_at + grace`.
- **Extend before uploaded (N3).** The extend is a compare-and-set: `Reserved`, chunked, unheld
  and `reserved_until >= now`; a target at or before `now` is refused. The idle pass takes a row
  only through its own compare-and-set on the same field (`reserved_until < now`;
  `mark_idle_protected_reservation`, `Deleted { Orphan }`). Exactly one of the two wins (test
  `extend_vs_idle_mark_exactly_one_wins`). So the idle pass never takes a row a part or a
  complete has just extended, and a part or complete that lost the row assembles nothing.
- Arm (a)'s 6 h listing leaves out `Reserved` chunked rows (7.7.5). Once `Uploaded`, a chunked
  row is an ordinary row, and `blob_orphan_hours` apply.
- **Accepted limitation (N3).** The session row has no compare-and-set of its own on this
  path. A `Completing` re-entry that comes after `reserved_until` lapsed (more than
  `complete_budget + grace` after the first attempt) cannot extend: it aborts the multipart
  upload and answers 404, and the idle pass may take the row. If the first attempt had already
  assembled the object, or assembles it after the row was taken (a release between step 6 and
  the mark), arm (c) deletes it at the row's `path` with the row. That holds because a chunked
  `Deleted` row waits 24 hours before arm (c) takes it: the re-entry bound (`expires_at +
  grace / 2`) and the reaper's abort of a released row's upload (at once, hourly) keep every
  late assembly inside that day. A late assembly is logged as
  `PROTECTED_CHUNKED_ASSEMBLED_AFTER_RELEASE`. The client starts again with a new create and
  the same encrypted file.

**The reaper (crond, hourly; `prune_upload_sessions`).** Store work first, the row second.

- A `Pending` or `Aborted` protected session: its multipart upload is aborted, then its row is
  released `Aborted` (`release_chunked_protected_reservation`, charged). A `Completing` one is
  taken only after `expires_at + grace`; it is owned if its row is `Uploaded` or `Attached` or
  held, else it is aborted and released. The reaper never deletes an `e2ee_pc/` object (M5);
  arm (c) does that. A session whose row is already `Deleted` (the owner, the access pass, the
  idle pass) is taken at once, not at expiry (wave-2 audit MINOR 2 and 4).
- On the plaintext and DM kinds the reaper deletes an assembled object only at the path the
  session's kind and id give (`UploadSession::path_for`). A row whose stored path says
  otherwise (corrupt, hand-edited) could name any object, a channel file included: it is
  logged as `UPLOAD_SESSION_PATH_NOT_ITS_OWN session=<id> kind=<kind>` and the object is kept
  (wave-3 audit).
- The multipart sweep: under `e2ee_chunked/` and `e2ee_pc/` only, an upload that began more
  than 2 h ago (a constant, never config) and that no session names is aborted (7.7.13).
- The access pass (arm (a2) of `prune_protected_blobs`): a chunked reservation whose uploader
  fails steps 3 to 5 (`chunked_uploader_keeps_access`) is released `Aborted`, charged. A read
  error keeps the row.

**The release counter and the daily cap (OD-R5-12).**

- `protected_upload_releases` holds one document per (channel, uploader, UTC day): the bytes
  released, and `expires_at`, the end of that day plus two days (a TTL index, revision 88). The
  day is `release_day(now)` (`yyyymmdd`), the one shared helper.
- **Charged** with the row's `size`, in the same transaction (Mongo) or under the same lock
  (Reference) as the release: the idle pass (`Orphan`); the reaper on an expired or unowned
  session (`Aborted`); the access pass (`Aborted`); the owner's release (`Aborted`).
- **Not charged:** the uploader's own abort, a tier refusal (m4), and a create that failed after
  its reservation. These use `mark_protected_blob_deleted(Aborted)`, as the one-shot route
  does.
- **The cap.** Create step 7a refuses while the bytes released today reach the caller's tier
  `max_ciphertext`. One released max-size upload therefore stops that member's chunked creates
  in that channel until the next UTC midnight. Other channels and the one-shot route are not
  affected.
- **Open: the hold loop.** Self-abort is not charged, so create, hold just under 2 h, abort and
  create again keeps a member's reservation in the pool for as long as they repeat it (two
  members at the default 50 % share: the whole pool). The cap also does not stop a member who
  trickles parts until the TTL; the owner's release is the remedy there. Slice 2 does not
  close the loop. Phase 4 makes it a slice-3 exit gate (HOLD-LOOP, both kinds), and the 5 GB
  switch, `[features.e2ee_attachments] enabled`, waits for it.

**The owner's release of uploads under way (delta).**

- `POST /channels/{id}/protected_storage/release_pending` answers `200 { released }`, a count.
  It names no member, upload or size.
- **Owner only.** Checks 1 and 1b (`FeatureDisabled`), 2 (`NotAuthenticated`), then 3 to 5 and
  the owner's hard id check, all the one 404, as `members` (7.7.16): the owner must be seated
  with a device in the Text group, and staff get the 404.
- **It skips 1c:** it works with `[features.e2ee_attachments]` off, so what was reserved while
  it was on can be released after. **It skips step 6:** it works on a Frozen, Settling, Deleted
  or Terminated channel and on one with no entitlement, because a release only gives bytes
  back.
- It moves every `Reserved`, chunked, unheld row of the channel to `Deleted { Aborted }`,
  releases `reserved` and charges each uploader's counter, in transactions of `mark_page()`
  rows. One-shot reservations and `Uploaded`, `Attached` and held rows are not touched. Logged
  at info as `PROTECTED_STORAGE_RELEASE_PENDING channel=<id> released=<n>`.
- It does not touch sessions. A released session's next part or complete answers 404 and
  aborts its multipart upload; the reaper takes the rest at once (above).
- Rate arm `protected_storage_release`, 2 per 10 s, keyed by the channel.

**Deploy floor.** Autumn, crond and `rekey_files` deploy together, from the slice-2 merge or
later, with migration revision 88. `[features.e2ee_attachments] enabled` stays false until all
three run that build. Never roll any of the three below the slice-2 merge while an `E2ee` or
`ProtectedChannel` session, or a chunked row, exists. Why: an older crond's reaper is
kind-blind and deletes the `e2ee_pc/` object of an expired `Completing` protected session
(M5); an older arm (a) takes a live chunked reservation at 6 h; an older `rekey_files` does not
skip the E2EE kinds. Rollback is `enabled = false` and a restart, never a downgrade. The floors
of 7.7.15 still hold.

Delta ships too: it carries the owner `release_pending` route and runs migration revision
88 at start, so it goes first and its log must show `Currently at revision 88` before autumn
and crond restart. A rollback of delta alone is safe while no chunked row exists.

**A bad config block turns the feature off, loudly.** A type error or any validator fault in
`[features.e2ee_attachments]` does not stop a service from starting. The block loads as
invalid and `is_enabled()` is false: FEATURE OFF, exactly as with `enabled = false` (every
chunked route but abort answers 404, `limits` answers 20,000,000, the DM one-shot cap stays
20,971,852). Autumn logs `startup_report()` at ERROR and sends it to Sentry:
`e2ee_attachments: FEATURE OFF because the config block is invalid (enabled setting=…,
developers=N), faults=[…]`. It names every bad key and never a developer id. A valid block is
logged at info. Crond reads only `complete_grace_secs`, through the validated accessor (the
default when the block is invalid), and logs the same report once at start. Delta does not read
the block in this slice. Set it identically on delta, autumn and crond anyway (they share
`Revolt.overrides.toml`), so a later slice that reads it on delta needs no config change.

---

## 8. Native command surface (W3)

### 8.1 Separation and routing

- New module `e2ee-core/src/mls/text.rs` with its own tables (8.2). Routing of any MLS
  envelope, commit or Welcome is decided by **native table lookup**, never by a server-supplied
  kind: `e2ee_mls_group_kind(group_id)` returns `"call"`, `"text"` or `null` (for a Welcome:
  the table of the outstanding join intent).
- `mls_call_*` / `e2ee_call_*` refuse text group ids with `WrongGroupKind`; text commands
  refuse call ids the same way.
- `e2ee_call_local_groups` (`mls_call_local_groups`) returns **call groups only**: the
  frontend startup wipe in `mlsCallSession.ts` relies on it.
- `leave_cleanup` and the downgrade grant never touch text groups.
- **Envelope declarations (DECISION (W0-fix4)).** `wire::MlsEnvelope` gains
  `committer: Option<MlsMemberDevice>`, `added: Vec<MlsMemberDevice>`,
  `removed: Vec<MlsMemberDevice>` and `rejoin_intents: Vec<MlsJoinRequest>`, all
  `#[serde(default)]`. **What the server actually sends (W2c, #163; W3 M1):** the server's
  `E2EEEnvelope` marks every declaration `skip_serializing_if` (`committer` when `None`,
  `added`, `removed` and `rejoin_intents` when empty), so a Text commit envelope OMITS each
  empty list, and Call commit, Welcome and ctl envelopes carry none of the four keys. A
  receiver MUST read an absent list as empty; only an absent `committer` on a Text
  `mls_commit` envelope is the "declarations missing" mismatch (3.12.3 step 6). The commit
  fetch's `MlsCommitInfo` always carries `committer`, `added` and `removed`, and
  `rejoin_intents` (`[]` when empty, Call commits included; 6.1 "Errors", #162). With B48
  (#169) envelopes and `MlsCommitInfo` also carry the advisory `removed_reasons`, omitted
  when empty.
  **Race-skipped fan-out (W2c, #165; W3 M8).** `commits_submit.rs` sends the commit
  envelopes only when its group read was at `epoch - 1` (the pre-commit roster). If the
  transaction accepted `epoch` while the route's read was at another epoch, it logs a
  warning and sends NO commit envelope (Welcomes still go out); a per-device queue over its
  budget also skips that device's envelope. Members then learn the commit only through the
  gap refetch (`MlsEpochGap`, `GET .../commits?from_epoch`), so the bridge (W4) builds the
  envelope it hands `_process` by copying ALL FOUR declarations (`committer`, `added`,
  `removed`, `rejoin_intents`) from the fetched `MlsCommitInfo`; a refetched commit is
  processed exactly like a delivered one.
  **Wire element for `rejoin_intents` (DECISION (W0-fix5)), identical on
  the envelope AND on `MlsCommitInfo` (the v0 type W2 adds is `MlsRejoinIntentInfo`):**
  `{ "group_id", "channel_id", "user_id", "device_id", "key_package_ref", "signature" }`, all
  strings. This is exactly native `wire::MlsJoinRequest`, which requires `channel_id`. The
  stored row (`MlsCommit.rejoin_intents: Vec<MlsJoinIntent>`) has no `channel_id`, so the
  server fills it from the group's `channel_id` when it serializes. `_id` and `created_at` are
  not sent. Native verifies the signature over `mls_join_intent_payload(user_id, device_id,
  group_id, key_package_ref)`, which does not cover `channel_id`. Native therefore also checks
  that `channel_id` and `group_id` equal the commit's own group and channel, and refuses a
  mismatch as `CommitDeclarationMismatch`. The server fills them from the stored commit row on every `mls_commit`
  envelope. `_process` on a Text commit uses them for the 3.12.3 step 6 declaration binding.
  Call processing ignores them (unchanged behavior). Commit gap-refetch uses `MlsCommitInfo`,
  which carries the same fields (`rejoin_intents` added).
  **`created_at` (As built (S4-W3), #324).** `wire::MlsCommitInfo` gains `created_at:
  Option<i64>`, last, the server's store time of the commit in integer milliseconds (6.1
  "S4" `MlsCommitInfo.created_at`): absent on a body from an older server, never serialized
  when none, and read with the `issued_at` tolerance of 8.3 (an integer or an integral float
  in `0 ..= 2^53 - 1`; a negative value, a fraction, a larger value or a string is refused).
  Only the history walk reads it (3.14.7 `observed_at`).

### 8.2 Native storage (excluded from key backup in S1)

| Table | Contents |
|---|---|
| `mls_text_groups` | `group_id` (PK), `channel_id`, `generation`, `state` (`joining`/`active`/`poisoned`/`left`; `left` added in W0-fix7: no leaf, MLS state wiped, rejoin allowed, 2.5 "Wipe-and-rejoin"), `last_epoch`, `superseded_by`, `created_at` |
| `mls_text_epoch_keys` | `(group_id, epoch)` PK, `key_sealed`, `roster` (JSON leaf list incl. identity keys), `first_seen_at` |
| `mls_text_seat_lists` | `channel_id` PK, `version`, `body`, `body_sha256`, `signature`, `signer_user_id`, `signer_device_id`, `handovers` (the chain it arrived with, in order; embedded verbatim in this device's commits, 3.12.1) |
| `mls_text_owner_pins` | 4.5 |
| `mls_text_forced_removals` | `(channel_id, user_id)`, `list_version`, `removed_at` |
| `mls_text_seen` | 3.10 |
| `mls_text_join_intents` | intents this device issued `(group_id, channel_id, generation, key_package_ref, created_at)`, where `created_at` is the local time of issue (the single field name, unified in W0-fix9). Used for Welcome routing and the outstanding-intent check; the own-intent replay rule is clock-free and does not read it (3.12.3 step 6) |
| `mls_text_self` | per group: `last_self_update_at`, `sent_since_update` (3.11). (The W0-fix8 `own_leaf_since_at` column is dropped in W0-fix9.) |
| `mls_text_pending_commits` (W0-fix6) | `group_id` PK, `epoch`, `commit_b64`: the serialized own commit written in the same SQLite transaction as the OpenMLS pending stage; deleted on won/lost (2.5 "Commit outcome recovery") |
| `mls_text_consumed_rejoin_intents` (W0-fix6) | `(group_id, signature)` PK: signatures of rejoin intents consumed by commits this device merged, both others' commits (`_process`) and its own (`_commit_won`, W0-fix8); a replay is `ReplayedRejoinIntent` (3.12.3 step 6), and `e2ee_text_remove` refuses a consumed intent |

Table names other than `mls_text_epoch_keys` (plan-pinned) are **DECISION (W0)** and may be
renamed by W3 with a note in its report.

**S2 (S2-W0, #198, #207; S2-D27, S2-D33).**
- NEW `mls_text_authorities` (`channel_id` PK, `version`, `body`, `body_sha256`,
  `signature`, `adopted_at`): the newest accepted authority per channel (4.4.1). It is
  channel-scoped and kept on wipe-and-rejoin like `mls_text_seat_lists`, and excluded from
  key backup like every text table (the `store.rs` classification test gains it).
- `mls_text_seat_lists.body` holds either format; no column changes.
- **CHECK widening.** At W3a (`da03abc`) the `mls_text_owner_pins.source` CHECK is
  `('protect','first_sight','handover','confirmed')` and the `mls_text_groups.generation`
  CHECK is `BETWEEN 0 AND 63`. S2 needs `owner_device` (S2a) and [S2b] `transfer`,
  `succession` and `confirmed_other` in the first, and `BETWEEN 0 AND 65535` in the second.
  W3 D26 asked W3 to add the three S2b sources early; `owner_device` was not in that list.
  S2-W3 rebuilds whichever CHECK is still narrow behind a text-schema version marker (these
  CHECKs are created outside the schema ladder).
- `mls_text_join_intents`: a Text intent lives 24 h (S2-D28).

**As built (S2-W3, #235, #239).**
- **CHECK widening, no marker.** S2-W3 uses no version marker: on every open, the stored
  DDL text of `mls_text_groups` and `mls_text_owner_pins` is compared with the current DDL,
  and a table that differs is rebuilt (renamed aside, recreated under its own name, rows
  copied, old table dropped) in the same transaction that creates any missing table. The
  CHECKs only widen, so every S1 row fits. A `has_text_tables` fast path skips all of it
  once every text table exists, and the S2 tables are created in the rebuild's
  transaction, so "all present" also means "wide".
- NEW `mls_text_admitted_intents` (`(group_id, user_id, device_id)` PK, `issued_at`): the
  staging-only `issued_at` record (6.2 "As built"). Group-scoped: a group wipe deletes it.
- NEW `mls_text_owner_alerts` (`channel_id` PK, `device_id`, `at`): the 4.4.1 rule 9
  `dropped_this_device` flag (4.4.1 "As built"). Channel-scoped: kept on wipe-and-rejoin
  like the authority, since a wipe that cleared it would silence the alert.
- **Add-device split** (the "make this a separate device" step of the multi-device plan):
  it deletes `mls_text_owner_alerts` with the other per-device rows (a flag names the OLD
  device, which the twin keeps and alerts on in its own store; the new device was never a
  signing device), and keeps `mls_text_authorities`, `mls_text_admitted_intents` and the
  seat lists and pins. Both new tables are excluded from key backup like every text table.
- Native holds 15 text tables in all; the table above omits `mls_text_own_device_pins` and
  `mls_text_pin_attempts`, which S1 W3 added.
- **Release note: rolling back past S2 is unsafe (#239).** An S1 build of the core
  reopening an S2 store treats its S2 data as corruption: S1 parses an owner pin with
  source `owner_device` as `StoreCorrupt`, and a held v2 seat list fails S1's v1-only
  parser, also `StoreCorrupt`. A group at generation 64 or above still loads, but S1
  cannot derive its id (`InvalidArgument { field: "generation" }`), and S1 never reads the
  S2 tables. So no shell (desktop, Android, Electron) may ship an S1 core over a store an
  S2 core has opened; a rollback past S2 is not a plain binary downgrade.

**S4 (S4-W0, S4-D1, S4-D4, S4-D5, #275).**
- NEW `mls_text_history_keys` (3.14.2; `key_nonce` and `key_sealed` nullable for the
  provenance-only rows of fix F10).
- NEW `mls_text_membership` (`group_id` PK, `joined_epoch`, `removed_self_epoch` NULL,
  `updated_at`; fix F6, F7, #290, #291): `joined_epoch` is written at a Welcome join or the
  create (the start of the device's current membership run, 3.9 "S4"); `removed_self_epoch` is
  r, the epoch the removing commit establishes (fix round 2, LOW 8), written in the transaction of the processed commit that removed this device (S4-D4,
  S4-PA-21) and CLEARED by a Welcome that re-admits it; kept on wipe-and-rejoin.
- NEW `mls_text_history_state` (`channel_id` PK, `earliest_issued_at`, `floor_group_id`,
  `floor_epoch`, `stopped`): `earliest_issued_at` is the `issued_at` of the earliest list ever
  verified for the channel (4.4.1 "S4"; never raised); the floor fields back
  `TextChannelState.history_floor` (3.14.8); kept on wipe-and-rejoin.
- The three names are **DECISION (S4-W0)** and may be renamed by W3 with a note (the rule
  above). Each is created by the text `ensure` step (`IF NOT EXISTS`, outside the ladder); none
  is an `ALTER` of an existing table. With S2's `mls_text_authorities` there are 16 text
  tables; `TEXT_TABLES` and `has_text_tables` list all three new ones (fix F13), and the
  `ensure` step also runs the provenance backfill of 3.14.2 (fix F10).
- `mls_text_epoch_keys` is unchanged; an imported row's `first_seen_at` holds the MINIMUM
  `observed_at` (history link) or the backed-up value (backup).
- **S4 replaces "excluded from key backup"** for the rows 8.5 carries; the other text rows
  stay excluded.

**As built (S4-W3, #317; rulings R-W3-5 to R-W3-7, R-W3-14).**
- The three names are kept. `mls_text_history_keys` has the three extra columns and the
  CHECKs of 3.14.2 "As built".
- **18 text tables, not 16** (the count above forgot the two tables S1 W3 added): the 15 of
  "As built (S2-W3)" plus these three. `TEXT_TABLES` lists all 18 and `has_text_tables` is
  true only when all exist, so an S2 store goes past the fast path once and gets the three
  tables and the provenance backfill in one `BEGIN IMMEDIATE`.
- **Add-device split.** It deletes `mls_text_membership` with the other per-device rows (the
  membership run is the old leaf's) and KEEPS `mls_text_history_keys` and
  `mls_text_history_state`, like the epoch keys. It also drops the in-memory walk sessions
  and wipe consents.
- **Memory only.** Walk sessions (3.14.8) and the wipe consent (4.9 "S4") are fields of the
  engine, never rows: both die with the process.
- **Release note: rolling back past S4 is unsafe (as #239).** An S2 core reopening an S4
  store cannot parse a held seat list that carries a boundary or `pre_history:wiped` (its
  parser refuses both lines), so those channels fail. It also writes epoch keys with no
  provenance row, and they stay without one: the backfill runs only with the table creation,
  and a later S4 open finds all 18 tables and takes the fast path. Every such epoch is then
  `StoreCorrupt` (3.14.2, fail closed). No shell may ship an S2 core over a store an S4 core
  has opened.

### 8.3 Commands

Each command needs its autogenerated permission TOML and a `capabilities/default.json` allow;
`generate_handler!` has a single owner lane.
**Full registration list (W2c, #167; W3 G7).** The two items above are not enough. A new
command is registered in ALL of: its autogenerated permission TOML; the
`capabilities/default.json` allow; the build script's `APP_COMMANDS` list; the
`generate_handler!` invocation (in `lib.rs`); the dev-build grants; and the
`CONFIRM_GATED` list for a command gated by a native confirmation (the dialog commands
above; the W3 plan pins the exact set). The src-tauri build script checks the registry,
ACL and confirm-gated lists. (Native contract item recorded
from the W3 plan; this backend tree cannot verify the desktop code.)

Argument names below are the Rust parameter names; from JavaScript, Tauri's default mapping takes them in camelCase (`channelId`). Struct
payloads serialize snake_case. Errors are the typed `Error` (8.4).

**DECISION (W0):** prefix `e2ee_text_`, parallel to `e2ee_call_`. The plan's ten names are kept
(`group_create`, `join`, `process`, `encrypt`, `decrypt`, `seat_list_sign`, `seat_list_verify`,
`owner_pin_state`, `remove`, `state`); seven are added because the flows in 6.3 need them:
`admit`, `commit_won`, `commit_lost`, `update`, `owner_confirm_change`, `owner_handover_sign`,
and the routing query `e2ee_mls_group_kind`.

| Command | Arguments | Returns |
|---|---|---|
| `e2ee_text_group_create` | `channel_id, user_id, supersedes: Option<String>` | `TextGroupCreated { group_id, generation, payload: CreateMlsGroupPayload }` (payload carries `kind: "Text"` and `generation`). Refuses `NotOwner` unless this device signed the newest verified seat list (6.1) |
| `e2ee_text_join` | `group_id, channel_id, generation: u32, user_id` | `MlsJoinIntentPayload` (existing wire type). Refuses `ChannelMismatch` unless `generation <= 63` and `group_id == group_id(channel_id, generation)` for exactly that generation (3.1). Refuses `AlreadyMember { group_id }` only while the group is `active`, i.e. this device holds a leaf (2.5 definition: the OpenMLS group is operational AND its own leaf is present). From `left`, `none` or `joining` it proceeds (the eviction-loop guard, 6.3; W0-fix6, pinned in W0-fix7) |
| `e2ee_text_admit` | `request: MlsJoinRequest, claimed: MlsClaimedKeyPackage` | `SubmitMlsCommitPayload` |
| `e2ee_text_process` | `envelope: MlsEnvelope, user_id` | `TextProcessOutcome` |
| `e2ee_text_commit_won` | `group_id, won_epoch: i64, stored_commit_b64: String` (W0-fix6) | `TextProcessOutcome`. Merges only if `stored_commit_b64` (the DS's stored string) equals the b64 persisted with the pending stage; otherwise `OwnCommitMismatch` (wipe-and-rejoin, 2.5). On merge it also records the commit's `rejoin_intents` signatures in `mls_text_consumed_rejoin_intents` (W0-fix8) |
| `e2ee_text_commit_lost` | `group_id` | `()`; also deletes the persisted pending-commit bytes |
| `e2ee_text_pending_commit` (W0-fix6) | `group_id` | `Option<{ epoch: i64, commit_b64: String }>`: the persisted bytes of the staged own commit, so after a crash the bridge can resubmit IDENTICAL bytes or compare (2.5 "Commit outcome recovery") |
| `e2ee_text_encrypt` | `channel_id, user_id, text: String, replies: Vec<String>` | `TextEncrypted { nonce, encrypted: EncryptedPayload }` |
| `e2ee_text_decrypt` | `channel_id, message_id, author_user_id, nonce, encrypted: EncryptedPayload, live: bool` | `TextDecrypted` |
| `e2ee_text_seat_list_sign` (async; native dialog when the list adds users or raises `device_cap`, 4.9) | `channel_id, user_id, seats: Vec<String>, device_cap: u32, server_list: Option<{ version, body }>` (the bridge's latest `GET .../seats` `list`) | `SignedSeatList { version, body, signature, signer_user_id, signer_device_id }`. **Persists nothing** (4.9). Genesis (version 1) only when `server_list` is `null` (the server holds no list) and this device holds no list for the channel. Otherwise version = the stored verified version + 1, and `server_list` must equal the stored verified list (else `SeatListBehind`). Refuses `NotOwner` unless this device is **the pinned owner key OR a chain-verified successor of it** (the held chain walks forward from the pin to this device's key, 4.6; **DECISION (W0-fix3)**) (except genesis). Refuses a version above `2^53 - 1` (4.1). **Refuses (`SignerLeafMissing`) unless this device's text group for the channel is `active` and holds a leaf (2.5 "holds a leaf"); genesis is exempt** (DECISION (W0-fix7); mirrored server-side by 4.3 step 5b). Shows the native growth dialog listing added users and any `device_cap` increase (4.9); cancel is `Declined` |
| `e2ee_text_seat_list_verify` | `channel_id, list: { body, signature, signer_user_id, signer_device_id }, handovers: Vec<SignedHandover>, server_owner_id` | `SeatListVerdict { status: "accepted" \| "unchanged", version, seats, device_cap, signer_user_id, signer_device_id, pinned_now: bool }` |
| `e2ee_text_owner_pin_state` | `channel_id` | `OwnerPinState { channel_id, status: "unpinned" \| "pinned" \| "changed", owner_user_id, owner_device_id, owner_verified: bool, source, pending_signer: Option<{ user_id, device_id, same_user: bool, verified: bool }> }` (the pending identity key is stored natively, never returned) |
| `e2ee_text_owner_confirm_change` | `channel_id` (async; native dialog, 4.7) | `()`; cancel is `Declined`. For a different-user pending signer there is no confirm button; it returns `OwnerChanged { same_user: false }` and changes nothing (S1) |
| `e2ee_text_owner_handover_sign` (async; ALWAYS a native dialog naming the target) | `channel_id, user_id, to_user_id, to_device_id` | `SignedHandover { body, signature }`. The `to` identity key comes from this device's slice-5 pin of `(to_user_id, to_device_id)`; refuses `NotOwner` unless this device is the pinned owner; cancel is `Declined`; persists nothing |
| `e2ee_text_remove` | `group_id, targets: Vec<MlsMemberDevice>, rejoin_intent: Option<MlsJoinRequest>` (W0-fix5) | `SubmitMlsCommitPayload`. **Target rules (DECISION (W0-fix5), consistent with 3.12.2 rule 1, the 6.2 `_remove` row and the 6.3 owner rejoin flow):** (1) a target that is THIS device itself is always refused (OpenMLS `CannotRemoveSelf`); (2) a target that is the owner's pinned signing device is staged ONLY when `rejoin_intent` is supplied for exactly that `(user_id, device_id)` and this `group_id`, and its signature (`acutest:e2ee:mls-join:v1`) verifies under this device's slice-5 pin for that device; otherwise `NotOwner`; (3) another device of this device's own user (the own-user case, e.g. 6.3 handover step 6) is allowed; (4a) **any device of a user the bridge marks as pending removal** (from `GET .../text_group` `pending_removals`) is allowed for ANY member device, whether or not the user is still on the signed list. A kicked, banned or departed user IS still on the list, and any member must be able to remove them, or one kick freezes all sends (7.3 step 5) (**DECISION (W0-fix6)**; this mirrors 3.12.2 rule 3); (4b) devices of users **absent from the newest signed list** are allowed ONLY when this device is the owner's signing device (mirrors 3.12.2 rule 5); (5) a device the bridge marks as revoked, or as having a verified outstanding rejoin intent whose signature is NOT already in `mls_text_consumed_rejoin_intents` (a consumed one is refused, `ReplayedRejoinIntent`, W0-fix8) (passed as `rejoin_intent`), is allowed. Anything else is `NotOwner`. A single `rejoin_intent` covers one target, so a commit removing the owner device carries only that target. The DS enforces the full rule |
| `e2ee_text_update` | `group_id` | `SubmitMlsCommitPayload` (HPKE-only self-update) |
| `e2ee_text_state` | `channel_id` | `TextChannelState` |
| `e2ee_mls_group_kind` | `group_id` | `Option<"call" \| "text">` |

Result shapes:

- `TextProcessOutcome { group_id, channel_id, kind: "welcome_joined" | "commit_applied" | "duplicate", epoch, removed_self: bool, added: Vec<MlsMemberDevice>, removed: Vec<MlsMemberDevice>, new_devices: Vec<MlsMemberDevice>, off_list: Vec<String> }`.
  `new_devices` = added devices whose user already had a leaf (the "new device joined" marker).
  `off_list` = leaf users absent from the newest verified list after this epoch. Plus
  `seat_list_adopted: Option<i64>`, the version adopted from the commit's embedded list
  before decryption (3.12.3 step 3), or `None` when it was not newer. Any failure of the
  pre-decryption checks returns the typed error and decrypts nothing (poisoned path); an
  owner-change pending confirmation returns `OwnerChanged` and decrypts nothing.
- `TextDecrypted { message_id, channel_id, group_id, epoch, author_user_id, sender_device_id, cid, ts, text, replies, sender_verified: bool, ts_skew: bool }`.
- `TextChannelState { channel_id, group_id: Option, generation: Option, epoch: Option<i64>, state: "none" | "joining" | "active" | "poisoned" | "left", members: Vec<{ user_id, device_id, user_verified, on_signed_list, removed_locally }>, seat_list: Option<{ version, signer_user_id, signer_device_id, seats, device_cap, issued_at }>, owner_pin: OwnerPinState, self_seated: bool, roster_matches_list: bool, update_due: bool, update_required: bool, verdict: "ok" | "no_group" | "joining" | "not_seated" | "no_seat_list" | "roster_mismatch" | "owner_changed" | "poisoned" }`.
  `verdict == "ok"` iff: group active, a verified seat list exists, this user is on it, every
  leaf user is on it and none is locally removed, and the owner pin is not in the changed state.
  Otherwise the verdict is the FIRST that applies, in this order: `owner_changed`,
  `no_seat_list`, `not_seated`, `no_group`, `joining`, `poisoned`, `roster_mismatch`.
  (W0-fix2: the round-1 `seat_list_behind` verdict is removed. A newer embedded list is
  adopted before decryption, so a "named but not held" state cannot exist.) State `left`
  (W0-fix7) yields verdict `no_group`, so the shield shows `resecuring` while the device
  rejoins.

**S2 command changes (S2-W0, #198, #200, #207; plan section 7).** S2a unless marked:

| Command | Change |
|---|---|
| `e2ee_text_seat_list_sign` | new `format: Option<u8>` (the bridge passes 2 from the root advert, 7.2; otherwise the held list's format), new `authority: Option<{ body, signature }>` (from `_authority_sign`; else the held authority is embedded unchanged) and new `recovery: bool` (S2-D22: from a NEW owner-user device, a list carrying a new authority whose `owner_devices` is this device, whose native dialog "Take over signing #channel on this device" runs before any successor create; exempt from `SignerLeafMissing`, #213). Refuses `format: 1` while holding a v2 list (#222). Signer qualification adds "an `owner_devices` member of the held authority" (4.4.1). Growth also covers `history` hidden to visible and re-seating a forced-removed user (4.9) |
| `e2ee_text_authority_sign` | NEW. Signs the next authority (version held + 1, `prev` = the held hash, `signer_device_id` = this device, #215) with this device's key; always a native dialog listing the owner devices (and [S2b] delegates and successors) it grants; refuses `NotOwner` unless this device may sign the next list; persists nothing, like `_seat_list_sign` |
| `e2ee_text_seat_list_verify` | the 4.4.1 rules; new `as_of_generation: Option<u32>` (S2-D33; recompute, never scan); stores the accepted authority |
| `e2ee_text_owner_confirm_change` | unchanged for the same-user case, which also confirms a recovery list (4.7); the cross-user case stays refused until [S2b] |
| `e2ee_text_join` | builds the Text join payload (3.13) when the held list is v2; `generation <= 65535`; a Text intent lives 24 h |
| `e2ee_text_admit` | verifies the Text join payload; the cap counts every post-commit leaf, with no exclusion (#212); the staging-only `issued_at` rule (#214) (6.2) |
| `e2ee_text_remove` | new `pending_device_targets: Vec<MlsMemberDevice>`; the staging-only `issued_at` rule (#214) (6.2) |
| `e2ee_text_process` | `removed_reasons` decide forced-removal memory, an unknown value counting as `pending_removal` (6.2, #219); on adopting the first v2 list over v1, a v1-id group becomes superseded, never poisoned (#223); `CatchUpLeafUnresolvable` (S2-D31); rule g from the newest adopted list's signer |
| `e2ee_text_group_create` | the recovery exception (a signer-USER device while the bridge reports `signer_lost` or a stored signer device without a registered identity, #213), `generation <= 65535`, v2 ids |
| `e2ee_text_succession_sign`; cross-user and batch `_owner_handover_sign` | [S2b] |

**W3 `Step6Input.owner_device` contract change (S2-D22, RR#S2-2a).** At `da03abc`
(`checks.rs`) the field is "The channel owner's pinned signing device". S2 replaces that
with "the signer device of the newest list adopted after 3.12.3 step 3", and the caller
builds it after the adoption. A parity test pins server rule 1 and native rule g to the same
device, with a control that protects `owner_devices` on one side only.

**As built (S2-W3, #235; W3 addendum rulings OR-5 to OR-20).** Native at `876c034`. The
dialog commands also take display arguments (`channel_name`, `display_names`) that only feed
the native dialog.

| Command | As built |
|---|---|
| `e2ee_text_seat_list_sign` | `format` other than absent, 1 or 2 is `InvalidArgument { field: "format" }`; an `authority` for a v1 list, or with `recovery`, is `InvalidArgument { field: "authority" }`; `recovery` without a held list, or from the pinned device or a device the held authority lists, is `InvalidArgument { field: "recovery" }`, and from another user's device `NotOwner`. Signer qualification: 4.9 "As built". `SignedSeatList` gains `authority: Option<SignedAuthority>` (omitted when absent) |
| `e2ee_text_authority_sign` | `channel_id, user_id, owner_devices: Vec<String>`: 1 to 5 device ids, no repeat, this device included (else `InvalidArgument { field: "owner_devices" }`); each key comes from this device's pin of that own device (unpinned `IdentityPinRequired`, changed or revoked `BadSig`); the held `delegates`, `delegate_max_device_cap` and `successors` are carried unchanged. Returns `SignedAuthority { body, signature }`. Refuses `NotOwner` unless this device is the pinned owner device or an entry of the held authority, under the pinned owner user (4.9 "As built"; narrower than "may sign the next list" above) |
| `e2ee_text_seat_list_verify` | `as_of_generation` sits beside `as_of_epoch` and `as_of_group_id`; the list input carries `authority`; step 0 as 4.4 "Step 0 as built". `SeatListVerdict` gains `owner_notice: Option<OwnerDeviceNotice>` (omitted when absent) |
| `e2ee_text_process` | NEW `catch_up_tip: Option<i64>` (OR-9; 6.3 "As built"). `TextProcessOutcome` gains `owner_notice` (omitted when absent) |
| `e2ee_text_commit_won` | `group_id, won_epoch, stored_commit_b64, rejoin_intents: Vec<MlsJoinRequest>, removed_reasons: Vec<MlsRemovedReason>`. The bridge copies both lists from the commit's `MlsCommitInfo` (`rejoin_intents` since S1 W3 D11). `removed_reasons` is NEW and REQUIRED (`[]` when none, OR-8): the committer's own forced-removal memory follows the labels exactly as receivers' does (6.2); a v1-id group under a held v2 list uses the v1 rules (3.12.3 "As built") |
| `e2ee_text_group_create` | NEW `recovery: bool, supersedes_generation: Option<u32>` (OR-17). `recovery` only from a device of the held list's signer user that is not the signer device (from the signer device `InvalidArgument { field: "recovery" }`, from another user's device `NotOwner`), and only with `supersedes` (else `InvalidArgument { field: "supersedes" }`); the DS enforces `signer_lost` (#213), which native cannot see. A `supersedes` this store holds gives the generation (a disagreeing `supersedes_generation` is `InvalidArgument`); one it does not hold (a recovery device that never joined) needs `supersedes_generation`, never trusted: it must derive `supersedes` under the held format (else `ChannelMismatch`; absent: `MlsGroupNotFound`). The successor keeps the held format (#232); past 65535 is `InvalidArgument { field: "generation" }` |
| `e2ee_text_encrypt` | refuses a superseded group with `MlsGroupNotFound` (3.1.1 "As built"). With no group at all the error names the channel's v1 generation-0 id even on a v2 channel: a public label, never used for trust (OR-20) |
| `e2ee_text_decrypt` | `TextDecrypted` gains `files: Vec<FileMeta>` (3.6.1; always serialized); `UnsupportedEnvelopeVersion`; superseded groups per 3.9 "S2" |
| `e2ee_text_state` | `TextChannelState` gains `owner_alert: Option<OwnerDeviceNotice>` (omitted when absent), read ONLY from the stored flag (4.4.1 "As built"; `device_id` names this device). A superseded group is reported in its stored state with verdict `no_group`, so **`verdict == "ok"` iff the group is active AND not superseded** (#223) and the other conditions above hold; the order of the verdicts is unchanged |

- `OwnerDeviceNotice { kind: "dropped_this_device" | "changed_by_other" | "seated_by_other",
  device_id, seated: Vec<String> }`: `device_id` is the other owner device that signed
  (this device for `owner_alert`), `seated` the users seated (`seated_by_other` only). A
  passive command never prompts (W3 plan D18): the frontend renders the 9.2 copy (OR-12).
- **Text protocol (OR-13, S8 ask 1).** Core `TEXT_PROTOCOL = 2` (S1 shells answered 1; S9
  takes 3): `ShellEngine::text_protocol()`, Android `text_capability` (`{"protocol":2}`),
  Electron an internal napi `textProtocol()`. It is not a Tauri command. **Protocol floor:**
  the server half is S4's (its plan's 2026-11-11 appendix): on a channel whose stored list is
  v2, Text join intents and Text group creates carry `protocol`, and `join_intent`, Text
  `groups_create`, an Add in `commits_submit` and `welcome_fetch` refuse an absent or lower
  one with `ProtectedClientOutdated { min: 2 }`, so an S1-only device is refused cleanly
  instead of being poisoned by v2 commits (as built in S4-W2: 6.1 "S4" "Minimum text
  protocol", 7.6). The client half (the bridge sends `protocol`,
  the frontend maps the error to "Update Sloga") is S2-W4. S2-W3 native and S2-W4 land as
  a PAIR: an S1 frontend leaves protocol-2 shells dark.
- **`issued_at` across napi (OR-15).** The native wire types accept `issued_at` as a JSON
  integer or an integral float (napi passes millisecond times as `f64`); a string is
  refused. Electron's napi path is not exercised by a built `.node` yet (a landing blocker).

**S4 command changes (S4-W0, S4-D7, #276).** S4a unless marked:

| Command | Change |
|---|---|
| `e2ee_text_process` | derives and stores the history key and the visibility record (3.14.3); records `removed_self_epoch`, and on a Welcome `joined_epoch` (clearing `removed_self_epoch`) (8.2 "S4"); `TextProcessOutcome.history_link` is always `None` here (members write through `_history_link_build` after the stagger, 3.14.6) |
| `e2ee_text_commit_won` | `TextProcessOutcome.history_link: Option<HistoryLinkWire>`: the committer's link for the won transition when its record is visible (3.14.6) |
| `e2ee_text_group_create` | derives the history key of epoch 0 and records its visibility from the bound list (3.14.3) |
| `e2ee_text_history_link_build` | NEW `(group_id, epoch, candidates: Vec<HistoryLinkWire>)` -> `HistoryLinkBuilt { link: Option<HistoryLinkWire>, contest: bool, mismatched_writers: Vec<{ user_id, device_id }>, refused: Option<"hidden" \| "not_derived" \| "too_large"> }`; `epoch` is the holder e'. **DECISION (S4-W0):** the plan's `(group_id, epoch)` gains `candidates`, because the contest comparison (3.14.6) must open the stored candidates natively. `refused` is set, and no link built, when a needed record is absent or hidden (both epochs, fix F3), a needed row is not derived with a sealed key, or the link exceeds the cap (fix F12). `mismatched_writers` lists the writers of candidates whose signature verifies and whose content differs from this device's: the owner notice of fix F9 |
| `e2ee_text_history_import` | NEW `(group_id, session: Option<String>, steps: Vec<HistoryImportStep>)` -> `HistoryImported { session: String, need_more: bool, imported: Vec<{ group_id, epoch }>, floor: Option<{ group_id, epoch }>, stopped: Option<"hidden" \| "missing" \| "invalid" \| "anchor_mismatch" \| "conflict" \| "unanchored" \| "genesis">, refused: Vec<HistoryLinkInvalid> }`, with `HistoryImportStep { holder_group_id, holder_epoch, candidates: Vec<HistoryLinkWire>, commit: Option<MlsCommitInfo>, prev_commit: Option<MlsCommitInfo>, probes: Vec<{ message_id, author_user_id, nonce, encrypted }> }` (up to 3 probes from distinct authors), highest holder first. **DECISION (S4-W0):** the plan's `(group_id, links)` gains the session, the commit rows and the probes that 3.14.7 needs. A session (fix round 2, MEDIUM 4) is one walk: the first call passes `session: None`; native answers `need_more: true` while no level has evidence and no stop was reached, and the bridge calls again with the returned session id and the next page (at most 200 link rows); at most 2000 holders or 64 MiB of candidate bytes per session, else `stopped: "unanchored"` with the staged states discarded. It runs the level-by-level search of 3.14.7 and commits only evidenced paths; `refused` lists every candidate refusal (each also logged loud); nothing unanchored is written; sessions live in memory only and die with the process |
| `e2ee_text_seat_list_sign` | `history_boundary` and `pre_history` for a genesis; the wipe dialog and consent (4.9 "S4") |
| `e2ee_text_state` | `TextChannelState` gains `history_floor: Option<{ group_id, epoch, stopped }>`, `history_setting: Option<"visible" \| "hidden">` (the held list's line; `hidden` for a v1 list), `history_boundary: Option<String>`, `pre_history: Option<"kept" \| "wiped">` (S4-D14) and `history_time_limit: Option<i64>` (4.4.1 "S4") |
| `e2ee_text_decrypt` | `UnknownEpoch.removed_self` (3.9 "S4"); `TextDecrypted.timing_unverified: bool` (fix F4, 3.9 step 9) |
| key backup commands | the text section (8.5) |
| [S4b] | the new-device history confirmation (O-17) and own-device Olm history in hidden mode (O-4) |

Both new commands follow the full registration list (#167): the permission TOML, the
`capabilities/default.json` allow, `APP_COMMANDS`, `generate_handler!` and the dev grants;
neither is confirm-gated (the wipe dialog lives in `_seat_list_sign`, which already is).

**As built (S4-W3, #318, #320, #322, #325).** Native at `b688f121`:

| Command | As built |
|---|---|
| `e2ee_text_seat_list_sign` | NEW `history: Option<"visible" \| "hidden">`, `history_boundary: Option<String>`, `pre_history: Option<"kept" \| "wiped">` and `wipe_count: Option<u64>`, in that order after `recovery` and before the display arguments. `history` is not in the S4-W0 row above (ruling R-W3-1); `pre_history` is accepted on a later list too (4.9 "S4" "As built"). `wipe_count` is the bridge's number of messages: it is shown in the wipe dialog and decides nothing (R-W3-20). The argument errors and their order: 4.9 "S4" |
| `e2ee_text_commit_won` | `history_link` is also filled when the answer is `duplicate`; a build error gives `None` and never fails the commit (3.14.6 "As built") |
| `e2ee_text_history_link_build` | async. At most 200 candidates (`InvalidArgument { field: "candidates" }`); a group id that is not 64 hex or an epoch outside `0 ..= 2^53 - 1` is `InvalidArgument`; an unknown group `MlsGroupNotFound`; a call-plane id `WrongGroupKind`. Any group state: a closed or `left` holder still builds. `refused`: `not_derived` also when this device holds no leaf in the holder roster and when it does not hold the holder epoch at all (the row above said `hidden` for an absent record); the order is `not_derived`, `hidden`, `too_large` (3.14.6 "As built"). `mismatched_writers` is filled on `too_large` and on a discharged duty too. Writes nothing |
| `e2ee_text_history_import` | async. Refused before anything is read: more than 200 link rows over the call's steps (`InvalidArgument { field: "steps" }`) and **a step with more than 3 probes (`InvalidArgument { field: "probes" }`)**. Probes of a step belong to that step's holder, and choosing them (distinct authors who wrote no candidate carrying that epoch's keys) is the bridge's duty (3.14.7 "Evidence"). A step for an unexpected holder is `InvalidArgument { field: "steps" }`, a fresh session at an epoch without a sealed history key `InvalidArgument { field: "holder_epoch" }`. `need_more` stays `true` after a commit until a stop or an anchor (3.14.8 "As built"); `stopped` is `null` for an anchored end; `floor` is set only when the session ended. `IdentityPinRequired` fails the call with nothing written (3.14.7 step 3). Each `refused` entry serializes exactly like the `HistoryLinkInvalid` error (`type`, `group_id`, `epoch`, `reason`). At most 4 sessions in memory |
| `e2ee_text_decrypt` | `TextDecrypted.timing_unverified` is always serialized. Steps 5, 8 and 9 as 3.9 "S4" |

- `MlsCommitInfo` inside `HistoryImportStep` takes `created_at` (6.1 "S4"): an integer or an
  integral float in `0 ..= 2^53 - 1`; a negative value, a fraction, a larger value or a
  string fails the argument's deserialization, so the whole call is refused.
- **Text protocol (ruling R-W3-15).** `TEXT_PROTOCOL` stays `2`, so the protocol floor does
  not tell an S4 device from an S2 one. The cost is a checklist item for turning
  `history_setting` on: every device runs an S4 build first, because an S2 device neither
  writes links nor parses a list with a boundary.

### 8.4 Typed errors (added to `e2ee-core` `Error`, serde tag `type`, snake_case)

No variant carries key material (invariant 6). Plan-pinned: `UnknownEpoch`, `BadSig`,
`NotSeated`, `RosterMismatch`, `OwnerChanged`. Added (**DECISION (W0)**): the rest.

| Variant | Fields | Raised by |
|---|---|---|
| `UnknownEpoch` | `group_id, epoch, oldest_held: Option<i64>, current: i64` | decrypt step 4 |
| `UnknownSender` | `user_id, device_id, epoch` | decrypt step 5 |
| `BadSig` | `user_id, device_id` | decrypt steps 6 and 8; seat list or handover signature, including a list embedded in a commit AD (3.12.3 step 3: nothing decrypted, poisoned path) |
| `NotSeated` | `channel_id` | encrypt; seat list not including self |
| `RosterMismatch` | `group_id, users: Vec<String>` | encrypt (off-list leaves, transient); processing an Add that fails 3.12.3 step 6 (poisoned path). A Welcome with off-list leaves is NOT an error (verdict `roster_mismatch`, W0-fix3) |
| `OwnerChanged` | `channel_id, signer_user_id, signer_device_id, same_user: bool, verified: bool` | seat list verify and the commit-AD pre-check (only after the signature verified, and only for a NEWER list, 4.4; nothing decrypted). `same_user: false` is final in S1 (4.7). NOT used for a Welcome lacking the signer's leaf (that is `SignerLeafMissing`, W0-fix4) |
| `SignerLeafMissing` | `channel_id` | Welcome whose roster lacks the newest list's signer (4.4 step 5; **DECISION (W0-fix4)**). Benign cause: the owner device is mid-rejoin. Never opens the owner-change dialog |
| `CommitDeclarationMismatch` | `group_id, epoch: i64` | a commit's actual adds, removes or committer differ from the server-recorded declarations, or the declarations are missing from a Text commit envelope (3.12.3 step 6; **DECISION (W0-fix4)**); poisoned path. "Missing" means no `committer`: an absent `added`, `removed` or `rejoin_intents` is an empty list, which the server omits (W2c, #163) |
| `NotOwner` | `channel_id` | seat list sign, handover sign, text group create; `_remove` of a forbidden target; processing a commit that Removes the owner's pinned device by another sender (poisoned path, 3.12.3 step 6) |
| `SeatListRollback` | `channel_id, have: i64, got: i64` | seat list verify |
| `SeatListEquivocation` | `channel_id, version: i64` | seat list verify; commit-AD pre-check (nothing decrypted, poisoned path) |
| `SeatListBehind` | `channel_id, have: i64, need: i64` | `_seat_list_sign`: the server's current list (passed by the bridge) is not the stored verified one (4.9). W0-fix2 removed its `_process` and `_encrypt` uses. Also `_seat_list_verify` for a list of an older group generation than the held state (W4 plan D24, #185; shield `resecuring`, 9.2; recorded from the W4 plan, not verified in this tree) |
| `SeatListInvalid` | `channel_id, reason: SeatListRejection` (closed: `malformed`, `wrong_channel`, `unsorted`, `duplicate`, `signer_not_seated`, `signer_mismatch`, `too_many_seats`) | seat list verify; commit-AD pre-check (nothing decrypted, poisoned path). An AD that does not parse at all is `SeatListInvalid { reason: malformed }` (3.12.3 step 2) |
| `RemovedSender` | `user_id, device_id, epoch` | decrypt step 9 |
| `Replay` | `cid, first_message_id` | decrypt step 10 |
| `ChannelMismatch` | `group_id` | join, Welcome, decrypt step 3 |
| `AlreadyMember` | `group_id` | `_join` while the group is `active` (holds a leaf, 2.5) (6.3 eviction-loop guard; **DECISION (W0-fix6)**). Never raised from `left`; every leaf-losing path moves the group to `left` first (W0-fix7) |
| `OwnCommitMismatch` | `group_id, epoch: i64` | the DS shows an own commit at an epoch whose bytes differ from the persisted stage, or an own commit (including one that hit `CannotDecryptOwnMessage`) whose bytes do not match the persisted stage, or for which no stage is persisted. A `CannotDecryptOwnMessage` with MATCHING bytes merges as won instead (W0-fix7). **Wipe-and-rejoin (state `left`), NOT poisoned** (2.5; **DECISION (W0-fix6)**) |
| `DuplicateLeaf` | `group_id, user_id, device_id` | a Welcome or a staged epoch with two leaves for the same `(user, device)` (3.12.3; **DECISION (W0-fix6)**); poisoned path |
| `ReplayedRejoinIntent` | `group_id, user_id, device_id` | a rule-6 Remove citing a rejoin intent whose signature this device already saw consumed (3.12.3 step 6; **DECISION (W0-fix6)**); or a commit whose `rejoin_intents` contains an intent for this device's OWN `(user, device)` while its group is `active` (the clock-free own-intent rule, **DECISION (W0-fix9)**, #121, replacing the W0-fix8 "did not issue since its current leaf" wall-clock check; row corrected in W2c, #166, W3 G5); poisoned path. Also returned by `e2ee_text_remove` for an already-consumed `rejoin_intent` (nothing staged) |
| `UnexpectedMlsContent` | `group_id` | the Text commit path received a standalone proposal or an application message (3.12.3 step 1; **DECISION (W0-fix6)**); refused before anything is stored |
| `UpdateRequired` | `group_id` | encrypt (3.11) |
| `TextGroupFull` | `max: usize` | admit; processing an Add that exceeds 100 leaves (poisoned path) |
| `MalformedTextPayload` | `reason` (closed: `structure`, `envelope`, `cid_mismatch`, `too_large`) | encrypt and decrypt |
| `WrongGroupKind` | `group_id` | call commands given a text id and vice versa |
| `CatchUpLeafUnresolvable` (S2, #203) | `group_id, epoch: i64` | a leaf failure on a commit BEHIND the server tip whose only cause is an unpinned or revoked identity (S2-D31); the bridge marks the group `left` (`catch_up_failed`) and rejoins; never poisoned. As built (#238): only when `_process` got a `catch_up_tip` above the commit's epoch, and for added leaves only, never for the signer of an embedded list (6.3 "As built") |
| `HistoryLinkInvalid` (S4, #277, #286) | `group_id, epoch: i64, reason` (closed: `aead`, `malformed`, `writer_not_member`, `bad_writer_sig`, `roster_identity_mismatch`, `roster_diff_mismatch` (new in S4, native only), `anchor_mismatch`) | `_history_import` (3.14.7): one per refused CANDIDATE, never a refusal of the holder; `group_id` and `epoch` name the HOLDER; every one logged loud (9.2 "S4") |
| `UnsupportedEnvelopeVersion` (S3-N0 in S2, #234) | `v: u8` | decrypt: an outer `encrypted.v` of `2` to `255`, or an envelope `v` of `3` to `255` (3.6.1); nothing is shown. The grey "update" marker (9.2), never red |

Existing `MlsGroupNotFound`, `MlsUnsolicitedWelcome`, `MlsLeafRejected`, `MlsEpochGap`,
`MlsPoisonedEpoch` and `Declined` (a cancelled native dialog) apply to text groups with their
current meaning. None of the text errors
is ever a quiet drop (unlike `MlsStaleCtl`).

**S2 (S2-W0, #207).** `SeatListRejection` gains `immutable_changed` (a changed `group_salt`
or `history_boundary`) and `authority_invalid` (4.4.1, 4.10). `SeatListRollback` is also
raised on the commit-AD path, for a format downgrade or an authority rollback (poisoned
path, 3.12.3 "S2"). `OwnerChanged` can come from an authority whose named signer entry is
ineligible (4.4.1 rule 5). The native wire `MlsRemovalReason` gains a
`#[serde(other)] Unknown` catch-all (#219).
**As built (S2-W3, #234, #235).** `CatchUpLeafUnresolvable` and `UnsupportedEnvelopeVersion`
are appended after the S1 variants; the webview pins the variant order, and later slices
append in slice order (S2, then S3, S4, S9). `authority_invalid` also covers, natively, a
NEW authority whose `signer_device_id` is not the list's signer device at the held list
version + 1, and a wrong `prev` at the held authority version + 1 (4.4.1 "As built").
`ReplayedRejoinIntent` is also the staging-only `issued_at` refusal of `_admit` and
`_remove` (6.2 "As built").

**S4 (S4-W0, #277).** `UnknownEpoch` gains `removed_self: bool` (3.9 "S4").
`HistoryLinkInvalid` never carries key material (invariant 6). The walk's pin step reuses
`IdentityPinRequired` (W3 D5; 3.14.7 step 3). `SeatListRejection` gains `future_boundary` (fix
F15): `_seat_list_sign` refuses a boundary more than 2 minutes after the local clock (4.9
"S4"); a parser still answers `malformed` for `ulid_time(B) > issued_at`.
**As built (S4-W3, #319; ruling R-W3-22).** `UnknownEpoch` is `{ group_id, epoch,
oldest_held: Option<i64>, current: i64, removed_self: bool }`, and EVERY field is always
serialized: `oldest_held` as `null` when there is none, `removed_self` as `false` when not
set, never omitted (every error-wire field is pinned present; a reader that predates the
field ignores it). `current` and `oldest_held` are computed as 3.9 "S4" step 4 "As built"
says. `HistoryLinkInvalid` is appended after the S2 variants (the order rule above) and is
returned inside `HistoryImported.refused`, not thrown; the two new commands add the
`InvalidArgument` fields `candidates`, `steps`, `probes` and `holder_epoch`, and
`_seat_list_sign` adds `history`, `history_boundary`, `pre_history` and `seats` (8.3 "S4").

### 8.5 Key backup text section (S4-D10, S4a; closes R4)

**DECISION (S4-W0), #278** for the field names; the shape, the never-restored set, the
budget rule and the tests are the plan's.

- **Payload.** `BackupPayload` (`backup.rs`) gains `#[serde(default)] text:
  Option<serde_json::Value>`; `BACKUP_PAYLOAD_VERSION` stays 1 (the v8 `pinned_via`
  precedent: `BackupPayload` has no `deny_unknown_fields` and `payload_v` is strict, so an old
  reader drops the section, which is today's R4 and fails safe). A typed field would fail the
  WHOLE `BackupPayload` deserialization on a later type change (`RosterEntry` already uses
  `deny_unknown_fields`), hence the `Value` (S4-PA-11). A new reader checks `text_v` first and
  parses `BackupText { text_v: 1, ... }` inside a fallible block that maps ANY error (an
  unknown `text_v`, a type change, a malformed row) to `text_skipped`, never a failed restore.
  **As built (S4-W3, #323; ruling R-W3-27).** `text` is also `skip_serializing_if` none, and
  **no section is written when the store holds no carried text row at all**, so the payload
  of a store that never used Protected channels is byte-identical to a pre-S4 one.
  `BackupText` ignores unknown fields, as `BackupPayload` does; a writer that changes what a
  field MEANS bumps `text_v`. The restore writes the section under a savepoint: any error
  rolls back the whole section and the rest of the restore goes on.
- **Contents (`text_v: 1`).** `truncated` (`"none"`, `"oldest"` or `"all"`); `groups`
  (`group_id`, `channel_id`, `generation`, `superseded_by`); `rosters` (`{ sha256, roster }`,
  each distinct canonical roster JSON once); `epoch_keys` (`group_id`, `epoch`, `text_key`,
  `history_key` (absent for a pre-S4 epoch), `roster_sha256`, `first_seen_at`; keys b64);
  `seat_lists` (each stored row with its handover chain) and `authorities` (S2): the
  anti-rollback floor; `owner_pins` (without the pending signer); `forced_removals`;
  `consumed_rejoin_intents`; `own_device_pins` (status preserved, O-8); `history_state`
  (`channel_id`, `earliest_issued_at`).
  **As built (S4-W3, #323; wave-audit M1, rulings R-W3-25, R-W3-27).**
  - `groups` entries also carry `state` (the stored state, so a `poisoned` group restores
    `poisoned`).
  - `epoch_keys` entries also carry **`source`**: the provenance the epoch was HELD under on
    the device that wrote the backup (`derived`, `history_link`, `history_link_disputed` or
    `backup`). It is omitted only for an epoch key that had no history-key row, which is not
    refused at backup time. `history_key` is also absent for a provenance-only epoch.
  - An epoch needs an EPOCH-KEY row to be carried. A keyless link import (a history key and
    no text key, 3.14.7 "Text key") is not: it decrypts nothing, and after a restore the walk
    fetches it again.
  - **The candidate rosters of a disputed epoch are NOT carried.** A restored
    `history_link_disputed` epoch has its recorded roster only (3.9 "S4" step 5, 3.14.7
    "Sticky after a restore"; R31 (a)). An additive `candidates` field here is owed before the
    `history_setting` flag is turned on.
  - `history_state` is read for the channels of the carried rows (groups, lists,
    authorities, pins, forced removals). S2-W3 built no schema marker (8.2), so there is none
    to carry or skip.
- **Never restored** (re-derived against the CURRENT table list, S2's `mls_text_authorities`
  and S4's tables included): OpenMLS state (`mls_state`, `mls_groups`), the MLS signature key
  (`mls_signature_key`), KeyPackages (`mls_key_packages`), `mls_text_pending_commits`,
  `mls_text_join_intents` (it would let a stale Welcome pass the unsolicited check),
  `mls_text_self`, `mls_text_pin_attempts`, `mls_text_seen` (skipped in S4),
  `mls_text_membership`, and S2-W3's text-schema version marker, whatever table holds it
  (`ensure` re-derives it) (fix F13). Carried: `mls_text_groups` (the fields above), `mls_text_epoch_keys`,
  `mls_text_history_keys` (the key only), `mls_text_seat_lists`, `mls_text_authorities`,
  `mls_text_owner_pins` (no pending signer), `mls_text_forced_removals`,
  `mls_text_consumed_rejoin_intents`, `mls_text_own_device_pins` and
  `mls_text_history_state` (its `earliest_issued_at` only: the floor columns restore NULL and
  the next walk re-derives them). Every text table is in exactly one of the two lists.
  **As built (S4-W3; ruling R-W3-6).** S2-W3's `mls_text_admitted_intents` and
  `mls_text_owner_alerts` are in the never-restored set too. Of `mls_text_history_keys` the
  key and the `source` are carried; `history_visible`, `list_version`, `roster` and
  `candidates` are not.
- **Restore.** Every group restores as `left` (a `poisoned` one stays `poisoned`), `last_epoch`
  NULL; keys are re-sealed under the FRESH master with `source = 'backup'`, `history_visible`
  NULL and `first_seen_at` the backed-up value (R7 "S4"); a carried epoch without a history
  key restores a `backup` provenance-only row (3.14.2, fix F10); the device rejoins (rule 6, 6.3) and
  walks the gap anchored at both ends (3.14.7 "Anchor"). Copy: "Restoring replaces your old
  device." (Restoring onto a second live machine clones the device; for text groups each
  clone could evict the other through rule 6.)
  **As built (S4-W3, #323; wave-audit M1).** "`source = 'backup'`" for every key laundered
  link provenance: a writer's claimed `observed_at` became a hard `RemovedSender` clause and
  a disputed epoch verified senders again. The restore now maps the carried `source`:

  | Carried `source` | Restored as |
  |---|---|
  | `derived`, `backup`, or absent | `backup` |
  | `history_link` | `history_link` |
  | `history_link_disputed` | `history_link_disputed` (without candidates) |
  | any other value | the epoch is SKIPPED, the rest of the section restores |

  A restore never makes a key's provenance stronger than it was, and no source restores as
  `derived`, so a restored key never builds a link (3.14.6). An epoch carried without a
  history key gets a provenance-only row of that same restored source (3.14.2). A row that
  conflicts or is malformed still fails the whole section (`text_skipped`).
- **Size (S4-PA-12; fix F13).** The section's budget is
  `min(2 MiB, MAX_BACKUP_CIPHERTEXT - BACKUP_SIZE_HEADROOM - fixed)`, `fixed` being the
  invariant sections that `build_payload` measures, inside the same 8 MiB cap
  (`MAX_BACKUP_CIPHERTEXT`), so the backup keeps up to 2 MiB fewer direct messages (the copy
  says so, 9.5). It is NOT a fixed section. The never-truncated part (groups, lists, chains,
  authorities, pins, forced removals, consumed intents, own-device pins; about 11 KiB per
  channel with a full chain) is measured first; if it ALONE exceeds the budget, the section is
  replaced by `{ "text_v": 1, "truncated": "all" }` and the backup stays valid: it never
  spills into the fixed budget of `build_payload`. Otherwise epoch-key entries are added
  newest first until the budget, the oldest are dropped, rosters no longer referenced are
  dropped with them, and `truncated` is `"oldest"`. Pins and lists are never truncated.
  **As built (S4-W3; rulings R-W3-26, R-W3-27).** "Newest first" is by `first_seen_at`
  descending, ties by group id and then epoch, both descending. Adding stops at the first
  entry that does not fit, and `truncated` is `"oldest"` also when NO epoch key fits.
  **An unopenable carried row fails `backup_create`** (`StoreCorrupt`): every sealed text row
  is opened to be carried, and one that does not open fails the whole backup, direct
  messages included, instead of shortening it. That is fail closed and costs availability.
  Planned, not built, and owed before the flag: degrade to a backup without the text section
  plus a field that reports it.
- **Zeroize (fix F13).** The section is a `serde_json::Value`, whose strings are not
  zeroized on drop, so `zeroize_payload_secrets` WALKS the `Value` tree and zeroizes every
  string in it (every `text_key` and `history_key` among them), and the typed `BackupText`
  zeroizes its key fields on drop.
- **Replay dedupe** resets on restore (`mls_text_seen` is not carried; residual R33).
- **Refresh.** The bridge asks for a backup refresh after at least 20 new epoch-key rows
  (derived or imported) since the last backup (the `e2ee.ts` seam, W4 F16).
- **`RestoreReport`** gains `text_epochs: usize`, `text_truncated` (the section's
  `truncated`) and `text_skipped: bool` (the fallible parse failed; **DECISION (S4-W0)**: a
  separate field, since the plan names `text_skipped` as that outcome).
  **As built (S4-W3, #323).** All three are omitted when default (`text_epochs` when `0`,
  `text_truncated` when there was no section or it was skipped, `text_skipped` when
  `false`). `text_epochs` counts the epochs restored. **`text_skipped` has two meanings:**
  (1) the section was present and could not be read or written (an unknown `text_v`, a type
  change, a malformed or conflicting row): NOTHING of it was restored, `text_epochs` is
  absent and so is `text_truncated`; (2) the section restored, but at least one epoch named
  a `source` this build does not know and was left out alone: `text_epochs` counts the rest
  and `text_truncated` is still reported. The bridge tells them apart by `text_truncated`
  being present (W4).
- **`BackupBundle.text_truncated` (As built (S4-W3), wave-audit m7).** The upload bundle
  gains `text_truncated: Option<"none" | "oldest" | "all">`, the `truncated` of the section
  it was built with, omitted when the bundle has no text section.
  It is what `RestoreReport.text_truncated` will report, known at create time. The existing
  `BackupBundle.truncated: bool` still reports MESSAGE truncation only.
- **The two `store.rs` tests are REPLACED, not deleted (S4-PA-14; one lane with
  `backup.rs`).** `every_store_table_is_classified_for_backup` becomes a THREE-way tripwire
  (`BACKED_UP`, `TEXT_SECTION`, `EXCLUDED`): every store table in exactly one list, and every
  text table in `TEXT_SECTION` or `EXCLUDED`, never `BACKED_UP`, with `TEXT_TABLES` listing
  S4's three tables (fix F13). Reason: the section now
  carries selected rows of some text tables, so "no text table is backed up" stopped being
  true, and the tripwire must still force a decision for every new table. And
  `text_tables_are_not_carried_by_a_backup` becomes `text_section_carries_exactly_its_tables`:
  a populated source restores the carried rows and leaves every never-restored text table
  EMPTY. Reason: the old assertion is false by design now, and the never-restored set is the
  property that matters.

---

## 9. Client: shield state and error to UI mapping (W4)

### 9.1 Shield state

Enum (in a `node --test`-loadable module with no Solid or livekit imports):

```ts
type ProtectedShieldState =
  | "protected"      // green: verified local state only
  | "resecuring"     // joining, catching up, pending removal, removal in flight
  | "not_seated"     // read-only; "Ask the owner for a seat"
  | "not_available"  // no native E2EE on this device; read-only, no composer
  | "unverified"     // LOUD: verification failed or the server contradicted a pin
  | "grace"          // reserved (S5); never produced in S1
  | "frozen";        // reserved (S5); never produced in S1
```

It is computed only for channels that are server-protected **or locally pinned**; other
channels have no shield. Inputs:

- `serverProtected`, `locallyPinned`: booleans;
- `capable`: `nativeE2EEAvailable()` AND the Tauri transport;
- `seatListError`: the error tag of the last `e2ee_text_seat_list_verify`, or `null`;
- `groupError`: the error tag of the last text-group join/process call, or `null`;
- `native`: the latest `TextChannelState`, or `null` while loading;
- `serverGroup`: the latest `GET .../text_group` body, or `null`;
- `rosterMismatchAgeMs`: how long `verdict` has been `roster_mismatch` (0 otherwise);
- `signerLeafMissingRetries` (**W0-fix5**): how many consecutive join attempts ended in
  `SignerLeafMissing` (0 otherwise; reset on a successful join);
- `welcomeRetriesExhausted` (**W0-fix6**): true once this device's join-intent retries (3,
  media plan 1.4 step 5) have run out with no Welcome processed. That is the R5 "stranded
  Welcome" shape.

Message-level errors (`bad_sig` on a message, `replay`, ...) never change the channel shield;
they produce markers (9.3). First match wins:

1. `locallyPinned && !serverProtected`: `unverified` (the flag was stripped).
2. `!capable`: `not_available`.
3. `seatListError` in {`bad_sig`, `owner_changed`, `seat_list_rollback`,
   `seat_list_equivocation`, `seat_list_invalid`}, or `groupError` in {`channel_mismatch`,
   `roster_mismatch`, `mls_leaf_rejected`, `owner_changed`, `seat_list_equivocation`,
   `wrong_group_kind`, `bad_sig`, `seat_list_invalid`, `text_group_full`, `not_owner`,
   `commit_declaration_mismatch`, `duplicate_leaf`, `replayed_rejoin_intent`}, or
   `native.verdict == "owner_changed"`: `unverified`. (`bad_sig` and `seat_list_invalid` as
   a `groupError` come from the 3.12.3 commit-AD pre-check; `roster_mismatch`,
   `mls_leaf_rejected`, `text_group_full` and `not_owner` as a `groupError` come from the
   3.12.3 step 6 commit checks, poisoned path, W0-fix3. A Welcome with off-list leaves is
   NOT a `groupError`; it surfaces as `native.verdict == "roster_mismatch"`, step 6. An honest
   server or an honest committer never produces these, so they are loud, not just
   `resecuring`.)
4. `native == null`: `resecuring`.
5. `native.verdict == "not_seated"`: `not_seated`.
6. `native.verdict == "roster_mismatch"`: `resecuring` while `rosterMismatchAgeMs < 60000`, then
   `unverified` (**DECISION (W0)**: a legitimate unseat briefly leaves an off-list leaf until
   the Remove lands; a mismatch that persists past 60 s is treated as hostile).
6c. `signerLeafMissingRetries >= 3` (the join-retry budget): `unverified` (**DECISION
   (W0-fix5)**). Fewer retries fall through to step 7 as `resecuring` (the joiner's verdict
   is `joining`).
6d. `welcomeRetriesExhausted`: `unverified`, loud (**DECISION (W0-fix6)**). The R5 stranded
   Welcome is never shown as an endless `resecuring`. Catch-up is S2; until then the user
   sees the loud state and can retry manually.
6e. (**DECISION (W0-fix7)**) `groupError` in {`own_commit_mismatch`, `already_member`,
   `unexpected_mls_content`} NEVER makes the shield `unverified` by itself:
   - `own_commit_mismatch` is this device's own desync. It goes through wipe-and-rejoin, so
     the state is `left` and the verdict `no_group`, which step 7 shows as `resecuring`.
   - `already_member` is a benign refused duplicate join.
   - `unexpected_mls_content` is a dropped envelope (9.2).

   These fall through to the following steps.
7. `native.verdict` in {`no_group`, `joining`, `poisoned`, `no_seat_list`},
   `serverGroup.pending_removals` non-empty, `native.epoch` behind
   `serverGroup.current_epoch`, or (W4 plan D24, #185) `seatListError ==
   "seat_list_behind"` from `_seat_list_verify`: `resecuring`.
8. `native.verdict == "ok"`: `protected`.
9. Anything else: `unverified` (fail closed).

**Rule:** `protected` is produced only by step 8, which requires the native verdict `ok`.
Green is never derived from a server field, and never shown while the local roster has anyone
off the signed list or locally removed (`verdict` is then `roster_mismatch`). The spec must
assert exhaustiveness (`const exhaustive: never = state`) and every precedence step.

The composer exists only in `protected`. `resecuring` shows a disabled composer with the
re-securing notice; `not_seated` shows "Ask the owner for a seat"; `not_available` shows
"Not available on this device"; `unverified` shows the loud banner and no composer.

**S2 shield changes (S2-W0, #208; S2-D35 to S2-D37).**
- **New state `capacity`** (`reason: "device_cap" | "group_full"`): read-only, not alarming,
  no pulse. Precedence: after step 5 (`not_seated`), before step 6. It is produced ONLY from
  the bridge's own recorded join refusal (`DeviceCapReached` from the join-intent route, or
  `TextGroupFull` / `MlsCallFull` on its Add), never from a server field alone. A
  `DeviceCapReached` on a retry never counts toward `welcomeRetriesExhausted`. Every
  consumer of the enum adds an exhaustive `never` check.
- **S2 replaces step 6d.** With async join (6.3) a missing Welcome is not a failure: the
  joiner keeps re-broadcasting and refetching, and the shield is `resecuring` "Waiting for a
  member to come online" (static after 2 minutes). `unverified` comes only from a VERIFIED
  failure (the step-3 inputs, `SignerLeafMissing` past its budget, a refetched Welcome that
  fails verification), never from silence.
- **Re-securing causes and escalation** (NEW node-testable `protectedResecurePolicy.ts`,
  S2-D36): cause to copy, automatic action, escalation timer and actions. Pending removal: 2
  min, then "Retry removal". Stale epoch or group: 2 min, then "Rejoin". Poisoned group on
  the owner's device: 1 min, then "Re-create the protected group". Poisoned group on a
  member device: 5 min, then "Waiting for {owner}". Owner device lost (`signer_lost`):
  "Recover ownership on this device" on an owner-user device, else the 9.2 copy. Waiting for
  a member to come online: static after 2 min. Escalated means static amber; **red only for
  verification failures**.
- **Composer (S2-D37).** S2a keeps S1's disabled composer while `resecuring`; [S2b] adds a
  single in-memory pending send.
- `seat_list_rollback` joins the step-3 `groupError` set (it can now come from the commit-AD
  pre-check, 3.12.3 "S2").

### 9.2 Error to UI mapping

| Source | Error | Shield / state | User-facing (suggested copy, final strings via lingui) |
|---|---|---|---|
| Server | `ProtectedChannelResecuring { reason }` | `resecuring` | "Re-securing this channel..." The draft stays in the composer; the bridge refreshes state, catches up or commits the pending Remove, then retries the send once |
| Server | `ProtectedChannelResecuring { reason: "stale_seat_list" }` on a commit submit | unchanged (transparent) | the committer calls `_commit_lost`, verifies the current `GET .../seats` list, re-stages and resubmits (3.12.2) |
| Server | `DuplicateNonce` (409), from the `Idempotency-Key` request guard (W0-fix2) | unchanged | On a NON-protected send it keeps its existing meaning (duplicate retry: possibly delivered, refetch). A conforming client never sends the header on a protected send (7.3); if it did, that is a client defect, reported to Sentry, never retried with plaintext. Since W2 a protected send's `DuplicateNonce` comes from the `cid` replay paths instead (next row) |
| Server | `NotSeated` | `not_seated` | "You don't have a seat in this protected channel. Ask the owner for a seat." |
| Server | `SeatCapReached { max }` | owner seat UI | "All {max} seats are in use. Released seats count for 14 days." |
| Server | any 5xx (including `DatabaseError`), a 429, a transport error or a lost response on `PUT .../seats` or `PUT .../protect` (W1.5) | owner seat UI, unchanged shield | none while retrying; the bridge re-sends the SAME signed bytes (a 429 after its stated delay, otherwise with backoff) until a 2xx or another 4xx, and signs nothing new meanwhile (4.9) |
| Server | any non-429 4xx (`InvalidOperation`, or e.g. `NotAuthenticated` after a re-login) on a protect whose earlier attempt is unresolved (W1.5, N3) | owner seat UI | none if the read-back shows this device's genesis list at version 1 on a protected channel (verify it, 4.9); otherwise the protect failed: "This channel couldn't be protected." No self-pin, no second genesis |
| Server | `ChannelProtected` | unchanged | "Not available in protected channels." (the UI should hide these actions on protected channels). On an ownership-transfer request: "Ownership can't be transferred while this server has protected channels." (7.4) |
| Server | `FeatureDisabled { feature: "e2ee" }` on a protected send | unchanged; composer notice | "Encrypted messaging is unavailable right now." The draft stays; never sent as plaintext |
| Server | `DuplicateNonce` (409) on a protected send (W2, #153; was `InvalidOperation` before W2) | unchanged | treated as "possibly delivered", whichever path answered (the nonce cache or the durable index): the bridge refetches the channel to confirm, never re-encrypts under a new `cid` and never retries with plaintext (3.10) |
| Server | `ProtectedFieldRefused { field }` | unchanged | "This message couldn't be sent securely." Never retried, never downgraded to plaintext; reported to Sentry as a client defect |
| Server | `FeatureDisabled { feature: "protected_channels" }` | unchanged | Owner controls hidden; growth actions: "Protected channels are unavailable right now." |
| Server | `SeatListNamesRemovedUsers { users }` on `PUT .../seats` (W2 audit C1, #179) | owner seat UI, unchanged shield | "{names} were removed from the server, so they no longer have a seat. Save the member list without them; you can add them back afterwards." The bridge never re-sends those bytes; it re-signs the same next version without the named users (4.9). Re-adding is an ordinary growth add with the native dialog |
| Native | `UnknownEpoch` (`epoch < oldest_held`) | message marker (gray) | "Sent before this device joined." |
| Native | `UnknownEpoch` (`epoch > current`) | `resecuring` | catch up commits, retry once; if still unknown, red marker "Couldn't decrypt this message." |
| Native | `UnknownSender`, `BadSig` (message) | message marker (red) | "Couldn't verify the sender. This message may be forged." |
| Native | `BadSig` (seat list), `SeatListRollback`, `SeatListEquivocation`, `SeatListInvalid` | `unverified` | "This channel's member list failed verification." |
| Native | `NotSeated` | `not_seated` | as above |
| Native | `RosterMismatch` from `_encrypt` | `resecuring`, then `unverified` (9.1 step 6) | "Re-securing this channel..." then "Someone in this channel isn't on the owner's member list." The bridge commits the Remove |
| Native | `RosterMismatch` / `MlsLeafRejected` / `TextGroupFull` / `NotOwner` from processing a commit (3.12.3 step 6) | `unverified` (9.1 step 3) until the successor group is joined | "A member made an invalid change to this channel. Re-securing with a new group..." The group takes the successor path (W0-fix3), not a per-device rejoin |
| Native | off-list leaf in a Welcome (verdict `roster_mismatch`, not an error) | `resecuring` for 60 s, then `unverified` (9.1 step 6) | "Re-securing this channel..." The pending Remove clears it (W0-fix3) |
| Native | `OwnerChanged { same_user: true }` | `unverified` + native blocking dialog with Confirm/Cancel (4.7) | "The owner of this channel is now signing from a different device." plus that device's verification state |
| Native | `OwnerChanged { same_user: false }` | `unverified`, final in S1; informational native dialog with NO confirm button (4.7) | "This channel's member list is now signed by a different person. This is not allowed and the channel has been locked." |
| Native | `SignerLeafMissing` (W0-fix4) | `resecuring`; after the join-retry budget (3 retries) is exhausted, `unverified` | "Re-securing this channel..." The joiner discards the Welcome and retries its join intent. No owner-change dialog |
| Native | `CommitDeclarationMismatch` (W0-fix4) | `unverified` (9.1 step 3) until the successor group is joined | "A member made an invalid change to this channel. Re-securing with a new group..." Poisoned/successor path |
| Native | `OwnCommitMismatch` (W0-fix7 mapping) | `resecuring`, NEVER `unverified` (9.1 step 6e) | "Re-securing this channel..." This device wipes its group state (`left`) and rejoins; the group itself is fine |
| Native | `AlreadyMember` (W0-fix7 mapping) | unchanged | none; the bridge cancels the duplicate join attempt (the device already holds a leaf) |
| Native | `DuplicateLeaf` (W0-fix7 mapping) | `unverified` (9.1 step 3) until the successor group is joined | "A member made an invalid change to this channel. Re-securing with a new group..." Poisoned/successor path |
| Native | `ReplayedRejoinIntent` (W0-fix7 mapping) | `unverified` (9.1 step 3) | "This channel received a replayed membership change. Re-securing with a new group..." Hostile-server signal; may differ from later joiners' view (R14) |
| Native | `UnexpectedMlsContent` (W0-fix7 mapping) | unchanged | No user-facing marker. **Envelope handling pinned:** the bridge ACKs and DROPS the envelope (it is never retried and never blocks the mailbox queue) and logs it loudly (console error plus Sentry breadcrumb with group id and envelope id, no content) |
| Native | `NotOwner` | owner UI | "Only the channel owner's device can change seats." |
| Native | `RemovedSender` | message marker (red) | "Sent by someone who was removed from this channel." |
| Native | `Replay` | message marker (red) | "Duplicate message (replayed)." |
| Native | `ChannelMismatch` | `unverified` | "This channel's security check failed." |
| Native | `UpdateRequired` | transparent | bridge commits `_update`, retries |
| Native | `TextGroupFull` | admitting member: none; joiner stays `resecuring` | "This protected channel is full." |
| Native | `MalformedTextPayload` | message marker (red) | "Unreadable message." |
| Native | `SeatListBehind` from `_seat_list_sign` (W0-fix2) | owner seat UI, unchanged shield | "The member list changed since you last loaded it. Reloading..." The bridge verifies the current `GET .../seats` list and lets the owner redo the change |
| Native | `SeatListBehind` from `_seat_list_verify` (the list is of an older group generation than the held state; W4 plan D24, #185) | `resecuring` (9.1 step 7), never `unverified` | "Re-securing this channel..." The bridge KEEPS its held state (nothing is adopted or wiped) and re-reads `GET .../seats` on its normal refresh (7.5) |
| Native | `BadSig` / `SeatListInvalid` / `SeatListEquivocation` from the commit-AD pre-check (3.12.3) | `unverified` (9.1 step 3) | "This channel's member list failed verification." Nothing was decrypted; the group takes the successor path |
| Native | `MlsGroupNotFound` on decrypt (the message names a group this device holds no state for) | message marker (gray) | "Sent with a key this device never had." |
| Native | `MlsGroupNotFound` on encrypt or state | `resecuring` | the bridge enters the join flow |
| Native | `MlsEpochGap` | `resecuring` | the bridge gap-refetches commits (`GET .../commits?from_epoch`) and reprocesses; never skips ahead |
| Native | `MlsPoisonedEpoch` | `resecuring` | "Re-securing this channel..." Waits for the owner's device to create the successor group (6.3); with the owner device lost it stays here (R12) |
| Native | `MlsUnsolicitedWelcome` | unchanged; red toast, logged | "Blocked an unexpected invitation to a protected channel." The Welcome is never processed |
| Native | `WrongGroupKind` | `unverified` for the channel concerned | "This channel's security check failed." Indicates a client routing defect or a hostile relay; reported to Sentry |
| Native | `Declined` | unchanged | the user cancelled a native dialog; nothing was signed or re-pinned |
| Native | **any other or unknown error type** (catch-all, fail closed) | message marker (red) for a message; `unverified` for channel-level calls | "Something went wrong verifying this channel." Never rendered as a normal message, never a silent drop |
| Client | no `encrypted` on a protected or pinned channel | message marker (red) | "Unencrypted message in a protected channel. It did not come from a member's protected app." |
| Client | `ts_skew` | message marker (informational) | "Sent time doesn't match." |
| Client | `new_devices` / forced removal | timeline marker | "{name} added a new device." / "{name} was removed by the server and can't rejoin until the owner re-seats them." |
| Server | `ProtectedChannelResecuring { reason: "owner_device_lost" }` (S2) | `resecuring` (amber) | "The owner's signing device was signed out. Messages are paused until the owner signs in on another device." On an owner-user device: "Recover ownership on this device". When the owner's account is disabled or suspended: "The owner's account is unavailable. Messages are paused." |
| Server | `RemovalReasonRequired` (S2) | the kick, ban or unseat dialog | "This member is protected from removal without a reason. Add a reason to continue." A seat PUT is re-sent with the SAME bytes and the reason header (4.9) |
| Server | `DeviceCapReached { max }` on the join path (S2) | `capacity` (`device_cap`) | full pane "This device can't open #channel yet", listing the user's devices in the channel (session name, last active), each with "Sign out that device" (the signing device shown as not removable); "Try again", plus an automatic retry on `ProtectedChannelChanged`; the owner also gets "Raise the device limit" (disabled when `entitlement_device_cap` is `null`; `0` is unlimited) (S2-D38) |
| Server | `InSlowmode` on a successor create (S2) | owner UI | "This channel was re-secured too many times today. Try again later." The owner is told which member's commit forced each successor |
| Native | `CatchUpLeafUnresolvable` (S2) | `resecuring` | "Re-securing this channel..." The bridge marks the group `left` and rejoins |
| Client | a removal pending for 10 minutes (S2-D19) | owner seat UI | "Removal waiting" with "Finish now"; on a poisoned group, "Re-create the protected group" |
| Client | deleting an account that owns servers with protected channels (S2-D43) | `Account.tsx` | "You own N servers with protected channels. Deleting your account deletes them, including their protected channels." |
| Server | `revoked_owner_devices` non-empty in `GET .../seats` (owner caller, #216) | owner seat UI | "A device that could sign this channel's member list was signed out or changed its key. Re-sign your signing devices." (#231) One native dialog signs an authority without those devices (`e2ee_text_authority_sign`) |
| Native | an adopted authority drops this device, another device of the owner changed it, or another owner device's list seated someone (4.4.1 rule 9, #216, #227) | owner-user device: alert / notice; "Your other device {device} seated {names}." for the last | "This device can no longer sign #channel's member list. If you didn't do this, secure your account." / "Your signing devices were changed from {device}." |
| Native | `TextChannelState.owner_alert` (`dropped_this_device`, the stored flag; S2-W3, #236) | owner-user device: the same alert, shown on every state read until an adoption pins or lists this device again (the `owner_notice` of an adoption is shown once) | "This device can no longer sign #channel's member list. If you didn't do this, secure your account." |
| Native | `UnsupportedEnvelopeVersion { v }` (S3-N0 in S2, #234) | message marker (gray), never red | "Update Sloga to see this message." |
| Native | `TextDecrypted.files[]` entry with `state: "failed"`, `fail_reason: "unsupported"` (envelope v2, 3.6.1) | the message renders; each file shows as unavailable (name, type, size), never as another file | "Update Sloga to open this file." |
| Server | `ProtectedClientOutdated { min }` (S4 server half of the protocol floor, 8.3 "As built") | unchanged; notice, never a generic failure | "Update Sloga to use this protected channel." |
| Server | `ProtectedBlobInvalid` (400) on a protected send with files (S3; B4, #370; BE-FR4, #376) | unchanged | ONLY on the first attempt under that `cid`, its answer received (after a lost answer: two rows down): nothing was stored, there is no message and none of its files is claimed. The draft and its files stay in the composer. The bridge never re-sends under the same `cid`: it uploads the missing files again (the SAME encrypted bytes, never encrypted again) and sends a NEW envelope under a NEW `cid`, once; if that is refused too: "These files couldn't be sent. Try again." Never downgraded to plaintext, never sent as an Autumn upload (7.7.14) |
| Server | `DuplicateNonce` (409) on a protected send whose `cid` was answered `ProtectedBlobInvalid` on its first attempt, with no answer under that `cid` lost (S3; B4, #370; BE-FR4, #376) | unchanged | NOT "possibly delivered", unlike the `DuplicateNonce` row above: the claim miss used the `cid` up and stored nothing (3.10). Handled as the row before this one (a NEW `cid`). A conforming client never gets here, since it never re-sends that `cid`; reported to Sentry as a client defect |
| Server | ANY refusal (`DuplicateNonce`, `ProtectedBlobInvalid`, `InSlowmode`, `MissingPermission`, any other) of a protected send under a `cid` with an earlier attempt whose answer was lost (S3; B4, #370, had `DuplicateNonce` only; BE-FR4, #376) | unchanged | "possibly delivered", as the `DuplicateNonce` row above: the lost attempt may have been stored or refused, and the client cannot tell from the answer to a later one (3.10). The bridge refetches to confirm (3.10). Found: delivered. Not found: the draft stays, and the bridge never posts it again on its own, under this `cid` or a new one |
| Client | a role or permission edit in a server with protected channels (S2-D16) | role editor | "Roles make members eligible; the owner seats them." plus a generic warning before the edit |
| Server | `ProtectHistoryMoved` (S4) | owner protect UI | none while the bridge retries (at most 5, 4.9 "S4"); after the fifth: "This channel is too busy to protect right now. Try again in a quiet moment." |
| Server | `HistoryLinkExists` (S4) | unchanged | none; logged; never retried (this user's candidate already stands, or the five slots are taken) |
| Native | any `HistoryLinkInvalid` (S4; fix F2) | unchanged shield | per CANDIDATE: logged loud (console error and Sentry breadcrumb, ids and the reason only) and the next candidate is tried; only when no candidate of a holder is accepted does the walk stop, with a loud notice at the history floor: "Earlier history couldn't be verified and wasn't loaded." |
| Native | `TextDecrypted.timing_unverified` (S4, fix F4) | message marker (grey, informational) | "Timing of this message can't be verified." |
| Native | the history walk stopped `conflict` (S4, fix round 2) | unchanged shield; a loud notice at the history floor | "Two different versions of this channel's earlier history were offered, so earlier history wasn't loaded." Sentry breadcrumb, ids only; the owner learns through the contest path (3.14.6) |
| Native | the history walk stopped `unanchored` (S4, fix round 2) | a loud notice at the history floor | "Earlier history couldn't be confirmed yet. Sloga will try again later." |
| Native | a message of an epoch imported from a merged roster (`history_link_disputed`, S4, fix round 2) | message marker (informational), `sender_verified: false` | "Sender couldn't be verified (history)." |
| Native | `SeatListInvalid { reason: future_boundary }` from `_seat_list_sign` (S4, fix F15) | owner protect UI | "This device's clock is behind the newest message. Check the date and time settings and try again." |
| Native | `_history_link_build` refused `too_large` on an owner-user device (S4, fix F12; unreachable by honest traffic since the 40 KiB cap, #300) | owner notice | "History from before {time} can't be shared with new members: too many people joined or left at once." |
| Native | a signed mismatch confirmed by `_history_link_build` on an owner-user device (S4, fix F9) | owner notice | "{writer} shared history keys for #channel that don't match. New members may not be able to read some earlier messages." |
| Native | `UnknownEpoch` with `removed_self` (S4) | message marker (gray) | "Sent after you were removed." |
| Client | the history walk stopped `hidden` (S4) | timeline marker (gray) at the floor | "History from before you joined isn't shared here." |
| Client | the history walk stopped `missing` (S4) | message marker (gray) | "Sent before this device joined." (the S1 copy) |

**S2 client surfaces (S2-W0, #208; S2-D38 to S2-D44).** Owner seat UI (S2-D39): a "Released"
section from `cooling[]` with the cause; a banner "N people on your signed list no longer
have seats. Update the list." (removal only, no dialog); "Removal waiting / Finish now"; a
per-seat device column; the cap editor clamped to the entitlement cap. Removal reason prompt
(S2-D40): kick, ban and unseat require a reason whenever the server has a protected channel
(`channel.protected` is already visible, so this leaks nothing), and it never queries
contribution data. Owner-change review (S2-D41): the banner "This channel's owner changed.
Review" opens the native `e2ee_text_owner_confirm_change` (native is the gate; the webview
shows copy only); after Declined: "Still locked. Review again / Leave channel". Server
settings "Protected channels" page (S2-D42, owner only): the channels with seat and slot
counts, "Move ownership key to this device" (the 6.3 handover: the webview drives, native
confirms) and "Recover ownership on this device" (S2-D22); [S2b] a backup-owner picker and
"Who can manage seats". Device-cap screens (S2-D38): above; [S2b] a member-device panel.
stoat.js (S2-D44): `ProtectedChannelChanged` in `events/v1.ts`, routed to
`client.e2ee.onEvent`; `RemovalReasonRequired`, `ProtectedHandoverRequired` and
`DeviceCapReached` in the error lists; any new `Server` field needs hydration `keyMapping`
and `functions`. Every string goes through lingui.

### 9.3 Message markers

Markers render in place of the message body (`Messages.tsx`) and are never mistaken for a
normal message. Red markers are loud; gray and informational markers are not alarms. Every
string goes through lingui.

**S4 markers (S4-W0, S4-D4, S4-D8, S4-D16, #279).** New, all through lingui:

- gray "History from before you joined isn't shared here." (the walk stopped on a hidden
  transition, 3.14.8);
- gray "Sent after you were removed." (`UnknownEpoch.removed_self`: keyed on native's explicit
  `removed_self` record for that group, never on a bare `left` state; S4-PA-21);
- informational "Sender couldn't be verified (history)." (an imported epoch whose roster names
  a device missing from the directory, 3.14.7 step 3; never green); as built (S4-W3), also
  EVERY sender of an epoch imported `history_link_disputed`, this device's own messages
  included (3.9 "S4" steps 5 and 8);
- grey informational "Timing of this message can't be verified." (`timing_unverified`, fix F4:
  a removed-sender time verdict that rests on imported history timing is never red);
- the permanent divider "Messages above weren't protected" and the informational marker on an
  encrypted row listed at or below B (9.5);
- the grey S3-N0 "Update Sloga to see this message" marker is unchanged, and also applies to
  a v2 envelope reached through history.

### 9.4 Never-plaintext client rules

- **SDK** (`Channel.ts`): a protected `TextChannel` send goes to `handleProtectedSend`; it
  **throws** when `client.e2ee` is null or the bridge fails; it never falls back to a plaintext
  POST.
- **Local protected pin:** the client persists "channel id seen protected" (one-way). A pinned
  channel refuses plaintext sends and attachments even if the server later strips the flag
  (shield `unverified`).
- **Rows without `encrypted`:** a message without `encrypted` in a protected or pinned
  channel, live or from a history fetch (including a plaintext row left by R15), renders as
  the red "Unencrypted message in a protected channel" marker (9.2), never as a normal or
  protected message (**DECISION (W1.5)**). Since W2 the server DROPS such rows from every
  protected-channel history read, search and single fetch (R15 backstop, 7.5, #139), and a
  stray is never broadcast live (R15). Against an honest W2 server this rule should therefore
  not fire on those paths; it stays as the client half of the backstop, for any path or
  server that serves the row anyway. One visible effect of the server-side drop: the oldest
  history page can come back short (R19).
- **`Draft.ts`:** files in protected or pinned channels are refused **before any upload**.
- **Bridge:** a text-group manager separate from the call session with a multi-group sink;
  routing by `e2ee_mls_group_kind`; decrypt on live receive (`live: true`) and history fetch
  (`live: false`); inject via `#inject`.

**S4 (S4-W0, #280).** "Rows without `encrypted`" above gains the pre-boundary exception of
9.5, decided by the row policy alone, never ad hoc in `Messages.tsx`. The local protected pin
(one-way) also stores `{ boundary, wiped }` (`wiped` one-way; S4-D16).

### 9.5 Pre-protect history: row policy, divider, paging and copy (S4-D16, S4-D17, S4-D21, S4-D23)

**Row policy (NEW pure `protectedRowPolicy.ts`, node-testable; W4 L4g and L4j).** Inputs: the
row (`encrypted` present or not, its id), the local pin, and native `TextChannelState`
(`history_boundary`, `pre_history`, `history_time_limit`, `verdict`); the boundary and the wipe
state come ONLY from the VERIFIED list, never from the server's `protected_history`. For a row
in a protected or pinned channel, first match wins:

1. An encrypted row: the decrypt result (9.2, 9.3); when its id is at or below B, also the
   informational marker "Listed among the earlier, unprotected messages." (S4-D16).
2. A plaintext row while the native state is not loaded or not verified: a "Checking..."
   placeholder, never a red flash and never a normal message.
3. A plaintext row with a verified B, an id at or below B, `pre_history` `kept` (and the pin
   not `wiped`), and a ULID time at or before `history_time_limit`: an ordinary unencrypted
   message ABOVE the permanent divider, with no shield.
4. Every other plaintext row (an id above B, wiped, no boundary, or a ULID time after
   `history_time_limit` whatever B says, S4-PA-1): the red "Unencrypted message in a protected
   channel" marker (9.2).

The spec asserts every arm and its precedence with the production options bag, and
`const exhaustive: never` over the result.

**Divider.** Permanent and not dismissable, directly below the newest row at or below B:
"Messages above weren't protected". After a wipe, at the top of the channel: "Earlier
unprotected messages were deleted."

**Paging (S4-D17).** stoat.js and `Messages.tsx` (W4 C7) end backward and forward paging ONLY
on an empty page or a server `has_more: false`, never on a short page (R19 "S4").

**Wipe purge (S4-D21).** On `ChannelUpdate { protected_history }` with a wipe `requested` or
`done`, stoat.js removes the cached plaintext rows at or below B of that channel; encrypted
rows stay.

**Copy (lingui, US spelling; the final strings are W4's):**

- Protecting a channel with messages: "Messages already in #channel stay as they are, above a
  line that says they weren't protected. New messages are end-to-end encrypted." Option:
  "Also delete the earlier messages".
- Wipe (S4-D23): "Earlier messages and their files will be deleted from Sloga's servers. This
  can't be undone. Copies on people's devices, forwards, crossposts and reports may remain."
  Native dialog: "Delete {N} earlier unencrypted messages from Sloga's servers? This can't be
  undone." As built (S4-W3), native owns that dialog's strings (they are not lingui strings):
  the singular and the no-count variants, the scope paragraph and the "number is not
  verified" line are in 4.9 "S4" "Copy".
- History setting (S4-D2b, S4-D8): toggle "New members can read earlier messages"; on: "People
  who join later can read messages sent while this is on, and so can a new device of anyone in
  the channel. Anyone in the channel can still share what they read."; off: "New members only
  see messages sent after they join."
- hidden -> visible native growth dialog: "Let people who join #channel later read messages
  sent from now on?"
- New device (S4-D2b): "{name} added a new device. It can read this channel's history." (while
  history is visible; the S1 copy otherwise).
- Removal (O-5): "If you're removed from this channel, you keep what you've already read on
  this device. Signing out without a key backup loses it."
- Backup (8.5): "Restoring replaces your old device." and "History from protected channels
  uses up to 2 MB of your backup, so fewer direct messages may fit."
- Protect retry exhausted (4.9 "S4"): "This channel is too busy to protect right now. Try
  again in a quiet moment."
- A wipe the server refuses (a legal hold or any other 4xx): "Earlier messages couldn't be
  deleted right now."

---

## 10. Deferred to later slices

- **S2:** the commit-outcome recovery of 2.5 applied to the CALL path too (needs an
  `mlsCallSession.ts` change and an `rtc-mutations.py` run; W0-fix6); permission-loss
  reconciler; every removal path; signing delegated to admins;
  device-cap UI; owner handover/succession UX and server-ownership transfer; catch-up and
  rejoin (incl. stranded Welcomes, R5, and devices offline past retention, R9); full
  re-securing UX; push events for seat and removal changes; more than 64 successor
  generations; owner device-loss recovery and succession (R12); lifting the S1 refusal of
  server ownership transfer (7.4); Removes or forced Updates for long-idle devices (R13);
  stronger member-side detection of a suppressed unseat (R11). Added in W2c (#168 to
  #172): device revocation adds a pending removal, and a signed revocation that native may
  act on (R23; a BETA BLOCKER); a Welcome store and refetch route (7.2); a per-plane
  join-intent context (R21); any use of the advisory `removed_reasons` (6.1); the seat-list
  body `v:2` (4.1). Added in the W2 audit fix round (#177 to #180): binding the 3.1 Text
  group id derivation to viewer-only material, closing the Call-create oracle (R24; a
  HOLD on any flag-on, beta included, 1.1); moving the `Active` entitlement predicate into
  the transactions (R25, with S5); followups: a backfill that marks Text commit rows
  written before the marker (R22 (a)), and a retention sweep of expired and released seat
  rows (7.5).
- **S2 after S2-W0 (#209).** Specified for S2a in this document: the permission-loss
  reconciler; every removal path (device revocation, removal reasons, events, the removal
  duty); the device-cap UI; owner device-loss recovery (R12) through `owner_devices` and the
  recovery list; catch-up and rejoin (R5, R9: async join, stored Welcomes, the pager); the
  full re-securing UX; events for seat and removal changes; more than 64 successor
  generations; device revocation adding a pending removal (R23); the Welcome store and
  refetch route; the per-plane join payload (R21); the use of `removed_reasons`; the v2
  seat-list body; the viewer-bound Text group id (R24). **Still S2b:** signing delegated to
  admins (S2-D24); owner succession and "leave and hand over" (S2-D23, O-17) and their UX;
  cross-user handover (S2-D4); lifting the S1 refusal of server ownership transfer (S2-D25,
  7.4); chain compaction (S2-D26); Removes of long-idle devices (R13, S2-D34); the in-memory
  pending send (S2-D37); the member-device panel (S2-D38). **Out of S2 (plan section G):**
  stronger member-side detection of a suppressed unseat (R11, O-14, post-beta); the
  commit-outcome recovery on the CALL path (its own media lane, O-13); R14 per-device
  barring; the platform ban and a server-side identity-key log (S9); dry-run "who would lose
  access". Moving the `Active` predicate into the transactions stays with S5 (R25); the R22
  (a) backfill and the seat-row retention sweep stay followups.
- **S3:** attachments (persistent ciphertext blobs, storage allowance, large files).
- **S3 after S3-B0 (#326).** Specified for the server in this document, so no longer
  deferred: the channel blob, its routes and check order, the claim, the reconciler and sweep,
  legal holds on the sweep, the allowance, the stages and the size tiers (7.7), the
  `blob_ids` field (2.6), and the envelope v2 send rules (3.6.2). **Still to come, by slice:**
  S3b (the channel-scope 90 MB cap, the render split, the Android bounds); S3c (Phase 4 slices
  1, 2, 4 and 5); the storage add-on (an S5b follow-up, D-6). The native store, render and
  shell surfaces and the client are specified in the plan (2.4, 2.7, "Pinned signatures"),
  not here. **Out of S3:** prune on quota (D-2 refused it); a file key backup of its own (not
  needed, 7.7.10); verifying files in reports (S9).
- **S4:** history sharing (owner setting), the "protected from here" divider, opt-in wipe,
  protecting an existing channel, text tables in key backup.
- **S4 after S4-W0 (#281).** Specified for S4a in this document, so no longer deferred:
  history sharing with the owner setting (3.14, 4.1.1), the "protected from here" divider and
  the row policy (9.5), protecting an existing channel (6.3, 7.2), the opt-in wipe (7.2, 7.5)
  and text tables in key backup (8.5; O-7 taken as S4a). **Still S4b:** own-device history in
  hidden mode over Olm (O-4); the native confirmation on an existing device before an honest
  new device of a seated user walks history (O-17). **Out of S4:** a native plaintext cache
  for kicked members (O-5); content search over old plaintext (O-12); archive-and-lock threads
  (O-11); the "protect pending" send freeze, unless the live leg shows retries still losing
  (O-10).
- **S5:** Prot coin, ledger, Stripe, fuel tank, expiry stages; entitlement states `Grace`,
  `Frozen`, `Deleted` and the matching shield states.
- **S6:** in-app purchase.
- **S7:** Android and Linux/Electron parity.
- **S8:** iOS native E2EE.
- **S9:** franking (`encrypted.franking`), in-app reports, NCMEC process, termination policy.
- **S10:** animated shield, whole-server plan, raising the 100-leaf cap after measurement.
- Unscheduled: ciphertext padding (R6), mention notifications inside protected text.

---

## 11. Verification obligations carried by this contract

Each wave's tests MUST include the plan's verification list. This document adds:

- Server: the 5.3, 5.4 and 5.5 vectors through the server builders and parsers, and the 5.6
  `payload_json` accepted by the structural validator while each single-field corruption is
  refused.
- Native: every section 5 vector byte-exact, including ciphertext, both signatures and the
  5.7 commit `authenticated_data`.
- W0 fix-round obligations: server tests that a protected send with an `Idempotency-Key`
  header is refused, that a byte-identical seat-list re-PUT is a no-op, that a Text create by
  anyone but the current list signer's device is refused, that ownership transfer is refused
  while a protected channel exists, and that protect emits `ChannelUpdate`; native tests that
  `_seat_list_sign` persists nothing, and that `OwnerChanged` is never raised for a list
  whose signature fails.
- W0 fix-round-2 obligations. Server:
  - a Text commit whose AD is not byte-identical to the newest stored list is refused with
    `stale_seat_list`;
  - each single-byte corruption of the 5.7 framing prefix is `FailedValidation`, including a
    non-minimal varint;
  - Call commits are unaffected;
  - the protected-send header refusal tests the raw header (a request without the header is
    accepted even though the guard minted a key).

  Native:
  - a commit whose embedded list fails verification is refused WITHOUT calling
    `process_message` (assert the secret tree did not advance by successfully processing the
    next valid commit);
  - a newer embedded list is adopted before the Add check;
  - an older valid embedded list is not adopted and cannot re-admit a user the held list
    dropped;
  - a same-user owner change parks the commit undecrypted and processes it after confirm;
  - a different-user owner change cannot be confirmed;
  - `ProcessedMessage::aad()` equals the pre-checked bytes;
  - a `device_cap` increase triggers the growth dialog.
- W0 fix-round-3 obligations. Server (both drivers where noted):
  - **a Remove of the current list signer's (owner's) device is refused** (`FailedValidation`)
    in every case except the rejoin case: by another member, by another device of the owner
    user, while the owner is pending, and while the device is revoked (W0-fix4 wording);
  - each Remove-rule branch is accepted (own user's OTHER devices, `pending_removals` user,
    revoked identity, owner-committed off-list user, rejoin intent), and an off-list user
    removed by a non-owner who is not pending is refused;
  - an Add commit is refused with `pending_removal` while `pending_removals` is non-empty;
  - an Add exceeding `min(signed cap, entitlement cap)` is refused inside the commit
    transaction;
  - a race test in both drivers: a seat PUT interleaved with a commit carrying the old AD
    never yields an accepted commit whose AD differs from the group's `seat_list_ad_sha256`
    at win time;
  - a 4-byte AD varint is refused;
  - a list with `version > 2^53 - 1` is refused;
  - `GET .../seats` returns `as_of_epoch`;
  - the handover append rules of 4.3 step 8.

  Native:
  - a held list `v+1` plus a replayed `v` signed by an older owner key yields
    `SeatListRollback` (GET path) or "not adopted" (AD path), never `OwnerChanged`;
  - after the owner's device leaf is gone (removed in the rejoin case, before its re-add),
    commits embedding the current (equal-version) list are still accepted;
  - a commit Removing the owner's pinned device by another sender takes the poisoned path;
  - a step-6 failure takes the successor path, not a rejoin;
  - the GET path catches up to `as_of_epoch` before adopting;
  - a Welcome with an off-list leaf is accepted with verdict `roster_mismatch`;
  - the full 6.3 handover flow (K1 joins, K0 signs, K1 qualifies and signs, members
    re-pin);
  - `_seat_list_sign` accepts a chain-verified successor.
- W0 fix-round-4 obligations. Server:
  - **transaction rewrite:** the Text `insert_mls_commit` is one multi-document transaction
    (group read, checks, commit insert, field-level `update_one` filtered on
    `{_id, open, current_epoch: e-1, seat_list_ad_sha256: h}`), retried on
    `TransientTransactionError`, with no `replace_one` and no repair loop on the Text path;
  - **concurrent seat PUT vs commit race** (both drivers, many iterations): no accepted
    commit's AD hash ever differs from the group's `seat_list_ad_sha256` at its commit time;
    the seat PUT's `pending_removals` and hash writes are never lost;
  - **Call-path field preservation:** a Call commit applied to a group document carrying
    `kind`, `generation`, `pending_removals` and `seat_list_ad_sha256` leaves them
    byte-identical (no `replace_one` on either kind);
  - **rejoin-Remove case:** a Remove of the owner's signing device is accepted only with an
    outstanding signed rejoin intent from that device, and the intent is copied into the
    commit's `rejoin_intents`; with no intent, or a stale one (> 30 s), it is refused;
  - the revoked-identity case is refused when the identity re-exists at transaction time,
    and is not retried;
  - **GET snapshot:** `GET .../seats` reads the list and group in one snapshot transaction,
    so under a racing seat PUT the returned `(list.version, as_of_epoch, as_of_group_id)`
    is always a consistent pair; it returns `entitlement_device_cap`;
  - a signed `device_cap` below the entitlement cap is accepted, above it is refused, and
    `0` is refused unless the entitlement cap is `0`;
  - a handover `issued_at > 2^53 - 1` is refused;
  - the `mls_commit` envelope and the commit fetch carry `committer`, `added`, `removed` and
    `rejoin_intents`.

  Native:
  - **declared-vs-actual mismatch takes the poisoned path:** under-declared remove,
    over-declared remove, an undeclared add, a wrong committer, and a missing declaration;
    each gives `CommitDeclarationMismatch`;
  - a Remove of the owner's pinned device is accepted with a verified rejoin intent and
    refused without one or with one signed by another key;
  - a Welcome lacking the signer's leaf gives `SignerLeafMissing` (never `OwnerChanged`);
  - the 6.3 owner-device rejoin flow end to end;
  - the 6.3 handover step 6 (K1 removes K0 after `v+2`);
  - no test anywhere relies on a device removing itself.
- W0 fix-round-5 obligations:
  - **intent consumption** (server, both drivers): a Text commit deletes the join-intent rows
    of every added device and of every rule-6-consumed intent inside the commit transaction;
    an aborted transaction deletes nothing;
  - **repeated-evict prevention** (server): after K0's rejoin re-Add, a second Remove of K0
    citing the same (now deleted) intent, or any intent created before K0's
    `member_added.at`, is refused; a fresh post-re-Add intent is accepted exactly once;
  - **won-but-errored commit recovery** (bridge + native): with a fault injected after the
    transaction commits (lost response / `UnknownTransactionCommitResult`), and on a resubmit
    that returns `Lost { winning: self }`, the bridge fetches `{group}:{epoch}` and calls
    `_commit_won` (same committer, identical bytes), never `_commit_lost`; with a different
    stored committer it calls `_commit_lost`;
  - **non-Add/Remove proposal refusal** (native): a Text commit carrying `Update` by
    reference, `PreSharedKey`, `ReInit`, `ExternalInit`, `GroupContextExtensions`,
    `SelfRemove` or `Custom` is `CommitDeclarationMismatch` (poisoned path); a path-only
    self-Update is accepted; a `SelfRemove` hidden from `remove_proposals()` is still caught
    by the leaf-set difference;
  - **wire-shape parity for `rejoin_intents`**: the v0 `MlsRejoinIntentInfo` serialization on
    the envelope and on `MlsCommitInfo` deserializes into native `wire::MlsJoinRequest`
    (all six fields, `channel_id` filled from the group), and a `channel_id` / `group_id`
    differing from the commit's own is refused;
  - `e2ee_text_remove` stages a Remove of the owner's pinned device only with a verified
    `rejoin_intent` for that exact device and group, refuses targeting itself, and accepts
    the own-user case;
  - the Mongo Call repair loop never touches a Text group;
  - the join-intent route checks the enforced (min) cap;
  - the all-members-wiped case leads to an owner-created successor.
- W0 fix-round-6 obligations:
  - **a non-owner member removes a still-listed pending user** (both drivers + native): a
    kicked user still on the signed list, in `pending_removals`, is removed by a NON-owner
    member's commit; the DS accepts it (rule 3), native `_remove` stages it (4a), every
    receiver merges it, and sends resume once `pending_removals` clears. The same commit
    from a non-owner for an off-list user who is NOT pending is refused (rule 5 / 4b);
  - **repeated-evict prevention runs on BOTH drivers** (the round-5 test, now explicitly
    Mongo and Reference); a current member with no `member_added` entry is refused under
    rule 6; a same-commit remove + re-add of one device is REFUSED (W0-fix8 correction of the
    round-6 "drop-then-add" obligation; see the round-7 N4 obligation and the round-8
    adversarial test);
  - **commit outcome recovery:** "absent" leads to a resubmit of identical bytes (idempotent)
    until definitive; an own commit with different bytes, and a refetched own commit
    raising `CannotDecryptOwnMessage` with bytes NOT equal to the persisted stage, both lead
    to wipe-and-rejoin, never poisoned (equal bytes merge as won, W0-fix7);
    `e2ee_text_pending_commit` survives a native restart; `_commit_won` refuses
    mismatching bytes;
  - **roster uniqueness:** a Welcome or a staged epoch with two leaves for one
    `(user, device)` gives `DuplicateLeaf`; the multiset difference catches a duplicated
    add that a set difference would hide; a user with two DIFFERENT devices is accepted
    (no Call `verify_roster` per-user rule on Text);
  - **replayed rejoin intent:** a commit citing an already-consumed intent signature gives
    `ReplayedRejoinIntent`;
  - **non-commit content:** a standalone proposal or an application message on the Text
    commit path gives `UnexpectedMlsContent`, and nothing is stored;
  - **eviction-loop guard:** `_join` refuses with `AlreadyMember` while active, and the
    bridge cancels join retries when a Welcome is processed;
  - frontend step 6d: `welcomeRetriesExhausted` leads to `unverified`.
- W0 fix-round-7 obligations:
  - **existing-row check before validity** (route AND both drivers): a resubmit of a commit
    that already won returns `Lost { winning: self }` even when the committer has since been
    removed from the group (still seated with ViewChannel), the seat list has advanced (AD
    now stale), `pending_removals` is non-empty, or the flag is off, i.e. even when every
    later validity check would refuse it;
  - **(W0-fix8) access checks before the existing-row check:** a bot, an unbound session, or
    a caller without seat plus ViewChannel gets its access refusal and NEVER a
    `Lost { winning }` body, even for an existing `{group}:{epoch}`;
  - the bridge re-fetches once after a definitive refusal and classifies a now-present own
    row as won; a 404 on resubmit leads to wipe-and-rejoin;
  - **N2:** `_seat_list_sign` refuses (`SignerLeafMissing`) when this device's group is not
    `active` (genesis exempt); the server refuses a seat PUT whose signer device is not in
    the open Text group's `members` (genesis exempt); wipe-and-rejoin keeps the
    channel-scoped tables (seat list, owner pin, forced removals, seen ids, consumed
    rejoin intents) and still verifies the next commit's embedded list without a refetch;
  - **N3:** each leaf-losing path (`removed_self`, `not_member`, R9 catch-up failure,
    `OwnCommitMismatch`, 404 on resubmit) moves the group to `left`, wipes the MLS state, and
    lets `_join` proceed (no `AlreadyMember` wedge);
  - **N4:** a Text commit listing one device in both `added` and `removed`, or adding a
    current member, is refused;
  - **N5:** `GET .../text_group` returns `member_added`; replay of a consumed rejoin intent to a
    later joiner merges on the joiner and poisons older devices (documented split, loud on
    the older devices);
  - **N6:** a refetched own commit hitting `CannotDecryptOwnMessage` with bytes equal to the
    persisted stage merges as won; with different bytes it gives `OwnCommitMismatch`;
  - **N7:** an `UnexpectedMlsContent` envelope is acked and dropped (the queue keeps
    draining) and logged; `OwnCommitMismatch` never yields `unverified`.
- W0 fix-round-8 obligations:
  - **ADVERSARIAL undeclared same-commit replacement** (native, with a real OpenMLS group of
    at least 3 members). Member M claims victim X's KeyPackage and commits
    Remove(X's leaf) + Add(X's KeyPackage) with EMPTY `added`/`removed` declarations.
    - Every honest receiver refuses it with `CommitDeclarationMismatch` (poisoned path) and
      does NOT merge.
    - Run it once with X = an ordinary member and once with X = the owner's signing device.
    - FRESH-KeyPackage variant: assert it is caught independently by EACH of:
      - the credential rule;
      - the signature-key rule (W0-fix9);
      - with both proposal rules disabled in a test build, the leaf-identity diff on its own
        (the re-Add has a new HPKE encryption key).
    - **ORIGINAL-KeyPackage variant (W0-fix9):** X has not updated since joining, and M
      re-Adds X's ORIGINAL admitting KeyPackage. The re-Add refills X's index with
      byte-identical keys. Assert:
      - the leaf-identity diff alone does NOT flag it (documenting the limit);
      - the credential rule alone (signature-key rule disabled) catches it;
      - the signature-key rule alone (credential rule disabled) catches it.
    - Also cover an Add that lands on a LOWER pre-existing blank index (the leftmost free
      leaf), not X's own.
    - Assert that a legitimate path-only self-Update (the committer's encryption key changes)
      is NOT flagged as a replacement, and that a legitimate Add of a new device (signature
      key not in the tree) passes.
  - **N1 order:** a bot, an unbound session, or a caller without seat plus ViewChannel
    submitting to an existing `{group}:{epoch}` gets its access refusal and never a
    `Lost { winning }` body; the flag-off resubmit case above still returns
    `Lost { winning: self }`;
  - **byte-identical seat re-PUT** returns success before step 5b, even after the signer
    device lost its leaf;
  - **consumed set:** `_commit_won` of an own rule-6 Remove records the intent; a later
    `e2ee_text_remove` with that intent is refused (`ReplayedRejoinIntent`); a commit citing
    an intent for this device's own `(user, device)` that it did not issue since its current
    leaf is refused loudly on that device, even when it is the newest member.

**Lane ownership for the new wire fields (DECISION (W0-fix6)).** The `mls_commit` envelope
declarations (`committer`, `added`, `removed`, `rejoin_intents`; 8.1) touch the database
`E2EEEnvelope` model and the v0 `E2EEMessage` event DTO. Owners: **W2 L2i (v0 DTOs)** for
`E2EEMessage` and the new `MlsRejoinIntentInfo` / `MlsCommitInfo` fields, together with
**the owner of the e2ee model file** (`crates/core/database/src/models/e2ee/model.rs`) for
`E2EEEnvelope`. These are a single atomic cross-file change, so they form one lane per the
plan's lane rules. Native `wire::MlsEnvelope` is W3 L3b.
- Frontend: the 9.1 precedence table, step by step, in the shield-state spec (including steps
  6c and 6d).
- W1.5 obligations. Server (W2):
  - a byte-identical seat re-PUT after a 5xx returns success (the first PUT landed, its
    response was replaced by a 5xx), and the same re-PUT when the first PUT did NOT land
    applies the list normally (4.3, 4.9);
  - a protected message sent with `flags: 1` is stored as `1` and
    `has_suppressed_notifications()` is true for it; `flags: 2` (or any value other than
    absent, `0`, `1`) is refused (7.3);
  - crond with `commit_retention_days = 0` never calls `prune_mls_text_commits` and deletes
    no commit (R9, 2.5, 7.1);
  - a protected-channel history read drops or flags a stored row without `encrypted` (R15;
    W2 chose DROP, #139: query, search, single fetch and safety snapshots, MONGODB);
  - **re-protect (N3), both drivers:** after a protect that landed, the same protect with
    byte-identical bytes returns 2xx with `protected: true`, writes no seat or seat-list
    change, and emits no second `ChannelUpdate` (AMENDED by #134, W2: the route re-emits
    `ChannelUpdate` on the server topic, and the W2 test asserts the event IS re-emitted;
    the database write set stays empty); it still succeeds after a message was sent
    in the channel and with the growth flag off; the same channel with a different body or
    signature is `InvalidOperation`; once the stored list is at version 2, the identical
    genesis re-protect is `InvalidOperation` (7.2).

  Bridge and frontend (W4): a 5xx, 429 or transport error on `PUT .../seats` or
  `PUT .../protect` re-sends the same bytes and never calls `_seat_list_sign` until a 2xx or
  another 4xx (4.9); a 429 waits the header delay in milliseconds, else the body's
  `retry_after` in its error type's unit (4.9); any non-429 4xx on a protect retry
  (`InvalidOperation`, `NotAuthenticated`) resolves to "landed" only when the read-back shows this device's genesis bytes at version 1 on a protected channel, and to
  "refused" (no self-pin) otherwise (4.9); a row without `encrypted` in a protected or pinned
  channel, from a history fetch, renders the red marker (9.4).

- **S2-W0 obligations, from plan section 8 (S2a items only).** Backend tests run on
  REFERENCE and MONGODB with `TEST_DB` set (never production), through `cargo-serial`; every
  control is pinned to a literal SHA.
  - **Formats (S2-W1 L1a; native S2-W3):** every 5.8 vector through the builders and parsers
    on both sides (the v2 list, the authority, AD v2 including the worst case by length and
    SHA-256, the Text join payload, group ids v2 at g = 0, 1, 64 and 65535, the succession
    statement by parse only); a control that renames any S2 context string, or reuses the v1
    group-id derivation for a v2 channel, fails on both sides; v2 refused while `formats_v2`
    is off; the boundary, `pre_history` and `history` rules of 4.3 step 4c and 4.4.1; a v1
    list after a v2 list refused; the first v2 list over v1 emits `history:hidden`;
    `seats_put` refuses `kept` to `wiped`; a changed salt refused; an AD of 16383 bytes
    passes the length check and one of 16384 is refused.
  - **Reconciler:** each hook route releases a seated user who lost View (control: delete
    that hook); regaining access keeps the cooldown (control: a reactivating reconciler);
    the signer is never queued (control: no skip, so a wedge); a CAS no-op after an owner
    re-seat (control: drop the `seated_at` filter); an unpaced MONGODB seat PUT racing a
    role removal never ends with an active seat lacking access (control: no post-claim
    recheck, deterministic seam); the sweep releases an injected row, two concurrent sweeps
    converge, and it runs with both flags off (control: an unregistered task, via the
    `include_str!("../main.rs")` pin); a timeout keeps the seat; a suspension gives every
    device of the user a pending device entry and the seat stays; a predicate parity matrix
    (GET vs the reconciler); an injected release failure answers 500 after the write while
    the voice sync still ran (control: `?` before the sync); every edited upstream pin keeps
    a biting mutation.
  - **The owner signing state machine (the S2-W0 audit's first lens):** the signer device is
    protected identically on the server and natively (parity test; control: protect
    `owner_devices` on one side); the owner logs out of the signing device, giving
    `signer_lost`, refused sends, an accepted Add of the owner's new device, and its newer
    list (a higher authority omitting the lost device) clearing `signer_lost` and queuing
    the old device (control: skip instead of `signer_lost`, and the "silent leaf" test
    fails); a solo owner, cap = 1 and Grace each recover through the recovery successor; an
    authority from a key outside the pin and the held `owner_devices` raises `OwnerChanged`;
    adopting an `owner_devices` member's list moves the pin (`owner_device`); the
    replacement device is killed between the successor create and the PUT and another owner
    device still recovers (`signer_lost` copied into the successor; the recovery exception
    keyed on the missing identity; #213); an authority listing {pinned D1, X} but signed by
    X is refused, never a silent re-pin (control: try every listed key; #215); a list from
    another device without a qualifying authority while `signer_lost` is set gets
    `owner_device_lost` (#222); the reconciler skips the signer user (#222).
  - **Removal:** a revocation gives a pending device entry and 409 on send; a member Remove
    clears it; logout, suspension and scheduled deletion each produce entries; a revocation
    racing an Add never leaves a member without a pending entry (MONGODB race, deterministic
    seam between the two passes; control: no second pass); the sweep repairs an identity
    bound to a dead session and a superseded same-session identity; an over-cap Add is
    refused while `signer_lost` is set, and a cap-1 owner recovers through `g + 1` (control:
    exclude the lost device from the transaction's count, and receivers poison the group;
    #212); the join-intent count ignores pending devices only; a cap-1 owner recovers via
    `g + 1`, then sends and admits a member (control: queue the lost device D1
    unconditionally, and the channel stays frozen; #224); D3 dies between the create and the
    PUT and D4 recovers via `g + 2`, then sends (#224); D2 signs a routine list carrying the
    D1-signed authority unchanged and the server accepts it (control: require
    `signer_device_id` = the PUT signer for an unchanged authority, #225); with the growth
    flag off, a member of the predecessor generation joins a recovery, a poisoned-epoch and
    a v1-to-v2 successor while a device new to the channel is refused (#226; owed with the
    feature, W2 wave audit MINOR-3); an owner
    device sees a notice when another owner device's list seats someone (#227); a
    signer-user caller gets a derived `signer_lost` when the stored signer device has no
    identity and no flag is stored (#228); the staging-only `issued_at` rule compares two
    intent `issued_at` values, with a skewed local clock changing nothing (#229);
    `revoked_owner_devices` lists a key mismatch (#231); a recovery on a v1 channel needs
    one successor, with a v1 id (#232); one Remove+Add commit admits a reinstalled device
    and a partial clear is refused; Call commits leave the new fields byte-identical; old
    documents decode; the event reaches viewers only (control: the server topic, and the
    non-viewer test fails); a kick in a server with a protected channel needs a reason even
    when the target holds no seat (control: a seat-keyed rule, and the oracle test fails); a
    kick, ban or seat PUT without a reason is refused with nothing persisted (control: the
    reason check after `ServerBan::create`); an unused seat's release has no cooldown
    (control: always cool); `removed_reasons` matches the rule for every reason, in the S2
    priority order (control: the B48 order).
  - **Catch-up:** a Welcome survives a full queue and the post-win error paths; the Welcome
    route refuses a bot, an unbound session, a device not added, an evicted device and a
    non-viewer with the byte-identical unknown answer, and the Welcome never appears in
    `GET .../commits`; a 23 h rejoin intent evicts, a 25 h one does not, and one older than
    `member_added` never does; with the growth flag off and in Grace, a rejoin, a re-Add and
    a successor pass while a new device is refused; a pruned middle row is a documented gap.
    Controls: drop the Welcome exemption; a 30 s window for Text; drop the `rejoin` reason.
  - **Fix-round obligations (#212 to #223):** a viewer's Call squat at a v2 Text id is
    evicted by the Text create (control: the v1 derivation in the database layer, #217);
    with `formats_v2` off, a channel already on v2 keeps working (a removal-only seat PUT, a
    commit, a successor) while a new v2 genesis and a v1-to-v2 upgrade are refused, and the
    revocation hook writes nothing (#218, #219); an unknown `removed_reasons` value
    deserializes as `Unknown` on the server and natively, and records memory (#219); a
    ViewAuditLog holder without ViewChannel never receives `ProtectedSeatsUpdate` or
    `ProtectedSeatRelease` entries for that channel (control: no filter, #221); an unseated
    viewer gets no `join_requests`, `pending_device_removals` or `signer_lost` (all three
    absent) from `GET .../text_group` (#222); `removed_reasons` are stamped inside the
    commit transaction (a pending removal cleared between the route's read and the
    transaction gives the transaction's label, #222); a first v2 list over v1 accepts any
    salt (#222); native refuses `format: 1` while holding a v2 list (#222).
  - **Join payload:** the v2 fields round-trip through every carrier (3.13); a Call intent
    replayed as a Text rejoin is refused.
  - **Native (S2-W3):** a single-device rule-6 rejoin is merged by every member (older and
    newer) with no memory row; a `pending_removal` label still records memory, even with a
    verified rejoin intent; a single-device `pending_device` Remove records none; catch-up
    through an Add of a revoked or unpinned device gives `CatchUpLeafUnresolvable`, then
    left, then rejoin (a mismatched key gives poisoned); re-seating a forced-removed user
    shows the growth dialog (control: "added = not on the previous list"); first sight pins
    the signer and checks the authority's owner; a rejoin intent with an `issued_at` older
    than this device's record of the latest Add is not staged by `_remove` or `_admit`,
    while a commit citing one is still merged (staging-only, #214); after the first v2 list
    over v1, the v1-id group is superseded, not poisoned (#223).
  - **Native as built (S2-W3, `876c034`; #234 to #238):** the envelope v2 decoder (the
    `n0_*` tests, 3.6.1); a Welcome 23 h 59 m late joins and one past 24 h is unsolicited
    (simulated clock); a skipper and a first sight adopt an authority another owner device
    carries unchanged, and a pinned device the authority dropped is `OwnerChanged` for a
    skipper too (4.4.1 "As built"); `prev` is checked only at the next version, on both
    paths; the rule 9 flag survives a refused decryption half and is never set for a
    never-listed device; draining a v1-id group after a `GET` upgrade uses the v1 rules
    (3.12.3 "As built"); a superseded group decrypts live until its successor is held; a
    member confirms a recovery list through the same-user dialog. **Owed before landing**
    (pair-landing with S2-W4): a built Electron `.node`, the napi argument-path and OR-15
    tests on it, and a live leg. A follow-up, not a landing blocker: the first exception of
    3.12.3 "As built".
  - **Frontend (S2-W4, `node --test` on pure modules with the production options bag):**
    shield precedence including `capacity` and the `never` check; a `DeviceCapReached` retry
    never reaches 6d; capacity never from a server field alone; the re-securing policy is
    exhaustive and red only from verification inputs; the catch-up pager (several pages, a
    hole mid-page, an empty page with current > held, the pin retry once, silence never
    red); the device-cap model (`null` is unknown, `0` unlimited, the signer device not
    removable); the reason policy; the i18n dist floor.
  - **Live leg (dev stack only):** as plan section 8 (role removal, a member's logout, the
    owner's logout and recovery, offline catch-up, a dropped Welcome refetched, the capacity
    screen, a Grace rejoin).
- **S4-W0 obligations, from plan section 6 (S4a; #282).** Every control is pinned to a
  literal SHA, never `HEAD`; backend tests run on REFERENCE and MONGODB with `TEST_DB` set.
  - **Vectors:** every 5.9 block through the native builders (exporter label and context, the
    seal AAD, link plaintext, AD, XChaCha20-Poly1305 with the fixed nonce, signature payload
    and signature, the wire JSON, the bridge, `ulid_time`) and the server's link-wire parser
    and `ulid_time`; a control that swaps the two epochs in the AD fails on both sides.
  - **Native, adversarial (S4-W3):** a removed member cannot open the link of its removal epoch
    or any later one; a joiner decrypts and verifies a pre-join message; a link built under a
    hidden embedded list yields nothing (control: invert the visibility check); a hidden epoch
    after a hidden -> visible flip yields no link (control: build from the currently held
    list); a roster identity that differs from its pin is refused (control: drop the
    cross-check); an anchor mismatch is loud; a link replayed at another epoch fails its AD;
    a writer outside the holder roster is refused; imported rows never feed the
    removed-sender clause with their import time (control: write `now` as `first_seen_at`);
    the `UnknownEpoch` floor is right with imported keys; bridge links across generations,
    and a bridge whose G is not the predecessor refused; the hidden -> visible growth dialog
    (control: drop the check); a seal-AAD edit of `history_visible` fails to open; a builder
    refuses imported rows.
  - **Contest (S4-PA-2, S4-RR-1, S4-RR-2):** a forged FIRST link by one member, an honest
    member's contest and the joiner's fallback to the honest candidate (control: one
    first-write-wins slot, history lost); one user with five devices takes ONE slot; the exact
    roster diff accepts an honest unseat and refuses an added colluder (control: compare
    `roster(e)` with the list embedded in e -> e + 1, which refuses the honest unseat);
    `observed_at` is the MIN over matching candidates.
  - **Backup:** the text section round-trips; groups restore as `left` (control: keep the
    original state); the never-restored set is empty after restore; an oversized section
    truncates oldest first and keeps pins; a never-truncated part over budget drops the
    section and the backup stays valid; an old payload still restores; an unknown or
    type-changing `text_v` is skipped, not fatal; zeroize covers the new keys; the two
    replaced `store.rs` tests state their reason.
  - **Backend, history links:** the route auth matrix incl. malformed-body oracle parity
    (both routes, a Call group included); first write wins per writer user, an identical re-PUT
    is idempotent, different bytes are `HistoryLinkExists`, a sixth user is refused; the byte
    caps (per group, per user); a hidden or pruned commit's link refused (S4-PA-4); `e' >
    current` refused; the bridge rules; delete cascade on both drivers; commit pruning leaves
    links untouched; a link PUT refused while `history_setting` is off.
  - **Backend, protect:** B = newest succeeds; a row newer than B gives `ProtectHistoryMoved`
    with nothing written; a future B is refused at sign, at server parse and at native verify
    (S4-PA-1); a v1 genesis or an empty boundary on a non-empty channel refused; a boundary
    genesis seating anyone but the owner refused; a MONGO plaintext send racing protect never
    leaves a servable plaintext row above B (control: remove the hold); the owner-only
    genesis retry on a busy channel lands within 5 attempts at 1 message per second (MONGO);
    a delayed earlier genesis counts as landed (S4-RR-5); `is_servable` truth table (controls:
    `<=` to `<`, the wipe arm dropped); history, pins, single fetch and snapshots serve
    pre-boundary rows and drop a stray above B; the query filter yields full pages around a
    stray; a seat PUT changing the boundary or `wiped -> kept` refused; poll votes and softres
    reservations refused after protect.
  - **Backend, wipe:** a non-owner, a ManageMessages member and a privileged caller refused;
    `seats_put` with `kept -> wiped` refused; the wipe route updates the group's
    `seat_list_ad_sha256` (control: write the list row only, and the next commit wedges);
    idempotent; the job never deletes an encrypted row (a hostile fixture: an encrypted row
    with id <= B; control: drop the `encrypted` filter); attachments incl. forwarded copies
    marked; polls and softres cascaded; resumes after an injected mid-batch failure; a legal
    hold set after `Requested` stops the next batch; `last_message_id` and mentions fixed.
  - **Frontend (`node --test`, production options bag):** the row-policy matrix with the
    `never` check, including "a plaintext row timed after `history_time_limit` is red whatever
    B says" (control: drop the time check); the pin store is one-way; paging ends only on an
    empty page (control: today's `< FETCH_LIMIT`); the stoat.js wipe purge keeps encrypted
    rows; the history walk (several pages, a stop on a missing link, the hidden marker, a
    bridge).
  - **Live leg (dev stack):** protect a channel with 500 messages while a bot posts (retry,
    then the divider); a new member sees the pre-protect plaintext above the divider and the
    encrypted history below (visible); the owner flips to hidden and a later joiner sees the
    "not shared" marker; a wipe removes the old rows on every client and marks their files
    deleted; logout and restore from backup, then history readable after the rejoin; a
    manager-free observer confirms Mongo holds only ciphertext after B.
  - **Fix-round obligations (#285 to #299).** (F1) a forged FIRST link two levels deep
    above an EMPTY epoch e, next to an honest candidate: the search (now level by level,
    #302) accepts the honest chain (control: take the first passing candidate, and history is
    lost); a forged candidate whose subtree reaches no evidence is never committed; the bridge
    test fails when an epoch with messages gets no probe. (F2) every reason refuses one
    candidate and the next is tried; a declaration mismatch is `roster_diff_mismatch`. (F3)
    messages of the epoch current at a hidden -> visible switch are never linked: native
    builder, server PUT (both commits) and joiner step 6 (control: check e + 1 only). (F4) a
    time clause resting on a `history_link` row gives `timing_unverified`, never
    `RemovedSender` (control: red). (F5) a second list signed on a slow clock is accepted.
    (F6) a missing epoch between `oldest_held` and `current` triggers the walk; a message above
    the last held epoch of a superseded group walks, never catches up. (F7) kick, re-add, then
    a message ahead of this device is NOT "sent after you were removed". (F8) a hold row in
    `server_legal_holds` stops the next batch, both drivers. (F9) a contest PUT emits at most one
    event per group per 5 minutes; the owner notice needs a signed mismatch under the owner's
    keys and names the mismatching writer. (F10) the backfill gives every pre-S4 epoch-key row a
    provenance row, a second opener inserts nothing, a missing provenance row is
    `StoreCorrupt`. (F12) `roster(e)` derived from `added`/`removed` equals the writer's; the
    99-removed and 99-added worst case (35379 bytes) is stored by the server and imported by a
    joiner (#300); a test-only link over 40960 bytes is refused `too_large` on every member
    and the owner is told. (F13) the
    three-way classification with S4's tables; zeroize walks the `Value`. (F14) a writer added
    after e' is refused. (F15) a link whose wire fields name another holder fails even with a
    valid AEAD under the wire values; a lowercase or `8`-led ULID boundary is refused on both
    sides; the wipe consent does not cover a later `kept -> wiped` list.
  - **Fix-round-2 obligations (#301 to #309).** A probe that fails to open is no
    evidence and refuses nothing; a probe whose author wrote a candidate carrying those keys
    does not count (control: let it count); up to 3 probes from distinct authors are passed;
    a writer plus a planted probe by a second colluder is imported only when no honest
    candidate has evidence, and with one the walk stops `conflict`; two evidenced states with
    different keys stop `conflict` (control: first-wins); candidates carrying one key with
    different rosters merge to the union and grey that epoch's senders (control: the first
    roster wins and history below is cut); a sixth distinct history key at one holder stops
    `conflict`; a crafted ciphertext opening under two parent keys never yields more than five
    states, and a holder costs at most 25 opens; a middle gap (held 0 to 50 and 100 upward)
    walks 99 to 51 and anchors at 50; a session that reaches 2000 holders without evidence stops
    `unanchored` and imports nothing; `observed_at` is capped at the commit's `created_at`, and
    an honest member contests a matching candidate whose `observed_at` is more than 5 minutes
    after its own; `hidden` or `genesis` alone never imports an unprobed epoch; the server
    refuses a writer with `member_added >= e'`; a message at exactly epoch r after a removal
    establishing r is "sent after you were removed"; a history switch is followed at once by
    the switching device's Update commit.
  - **As-built obligations (S4-W3, #317 to #324).** One forger's duplicate leaf or pre-placed
    `removed` entry gives a disputed epoch, never a stopped walk; a probe prunes the roster
    it contradicts, and a forger's own message does not
    prune the honest roster; the honest roster survives both variant caps; a fresh session at
    a disputed epoch starts from its stored candidates, and one without candidates never
    imports undisputed; decrypt reads a sender from any candidate roster and never verifies
    it; an imported epoch without the leaf does not mask a later derived one; a derive over
    an identical link import upgrades it and a different key
    is a fork; the builder refuses without its own leaf; a step with 4 probes is refused; a
    backup round trip keeps `history_link` and `history_link_disputed`, restores `derived` as
    `backup` and skips an unknown source alone; `created_at` refuses a negative value, a
    fraction and a value above `2^53 - 1`; a later `kept -> wiped` list that changes anything
    else is refused before signing; the wipe consent is granted only by the commit after the
    dialog and ends after 5 signatures or 60 s.
  - **Crypto lens (O-1):** S4-W0's dedicated `media-e2ee-reviewer` re-checks the chain first
    (candidates, roster diff, bridge), then the exporter use and the seal AAD; S4-D1 is on the
    independent-audit list.

---

## 12. DECISION (W0) index

1. Labeled newline-canonical lines for the new formats (0.3).
2. Context strings `sloga-text-group-v1`, `sloga-seat-list-v1`, `sloga-owner-handover-v1` (0.4).
3. No ciphertext padding in S1 (R6).
4. Entitlement `slot_cap` capped at 100 (2.2).
5. `channel_seats` carries explicit `channel_id` / `user_id` fields (2.3).
6. Re-seating a cooling user reuses their slot (2.3).
7. Staff = `privileged`; refused with `InvalidOperation` (2.3).
8. The owner occupies a seat (2.3).
9. Append-only handover chain on the seat-list row, max 16 (2.4, 4.3).
10. Per-user device limit passed into the driver's commit path (2.5); for Text it is checked
    inside the commit transaction (W0-fix4, see 74).
11. `franking` non-null refused in S1 (2.6).
12. Unknown fields in `encrypted` refused (2.6).
13. `Message.nonce` is the client message id: required, ULID, persisted and returned (2.6).
14. Deterministic text group id; generation capped at 63. CHANGED in the fix round, see 41
    (3.1).
15. AAD length prefix is u16 big-endian; group id as its hex ASCII (3.5). The field-length
    rule CHANGED in the fix round, see 46.
16. Signature payload as labeled text with b64 binary fields (3.7).
17. AEAD failure reported as `BadSig` (3.9).
18. Timestamp-skew marker at 10 minutes; removed-sender check via local removal time plus 5
    minutes (3.9).
19. Update cadence: per device, 7 days or 500 sent; hard ceiling 14 days or 2000 (3.11).
20. Signer ids inside the seat list body (4.1).
21. SUPERSEDED by 81 (W0-fix4). Was: signed `device_cap` equals the server's effective cap
    (4.1). Now: at most the entitlement cap.
22. Server requires version exactly +1 (4.3); the exceptions are a byte-identical re-PUT,
    see 45, and the byte-identical genesis re-protect at stored version 1 (#128).
23. First-sight consistency check against the server-reported owner (4.5).
24. TOFU owner pin allows green (4.5).
25. Kind-aware gates: growth vs maintenance; `e2ee_enabled` stops the text plane (7.1).
26. Flag off keeps encrypted send and receive working for existing protected channels (7.1).
27. Admin grant route path `PUT /channels/:id/protected_entitlement` (7.2).
28. Protect only channels with no messages; genesis seat list required in the protect body (7.2).
    A byte-identical re-protect is exempt (#128, W1.5).
29. `seated_without_access` shown to the owner only (7.2).
30. New `GET /mls/channels/:id/text_group` route (7.2).
31. `encrypted` refused on non-protected channels (7.3).
32. Pin/unpin allowed, their system message suppressed (7.4).
33. No new websocket events in S1; polling refresh rules (7.5).
34. Error fields: `reason`, `field`, `max`; status codes (7.6).
35. Command prefix `e2ee_text_` and seven added commands (8.3).
36. Additional native error variants (8.4).
37. Native table names other than `mls_text_epoch_keys` (8.2).
38. Roster mismatch shown as re-securing for 60 s, then unverified (9.1).

Added or changed in the W0 fix round (audit FAILED; items numbered as in the fix request):

39. SUPERSEDED by 54 to 57 (W0 fix round 2). Was: the commit AD carried only a seat-list
    `(version, sha256)`, with a fetch-and-defer receiver and a `seat_list_behind` verdict.
    That was withdrawn because of the OpenMLS `SecretReuseError` on re-decrypt and the
    insider wedge. What survives: residual R11 exists, and the 1.2 "cannot hide an owner
    unseat" claim stays withdrawn.
40. DECISION (W0-fix), item 2: seat-list signature verified under the signer's slice-5 device
    pin BEFORE `OwnerChanged`; the pending signer stored with its identity key, `same_user`
    and `verified`; the dialog distinguishes same user/new device vs different user and shows
    verification state (4.4, 4.5, 4.7, 8.3, 8.4).
41. DECISION (W0-fix), item 5: only the current seat-list signer's device creates a Text group
    or successor; `generation: Option<u32>` stored on `MlsGroup`, sent on create, returned by
    the state route; joiners check exactly that generation (cap 63) (2.5, 3.1, 6.1, 6.3, 7.2,
    8.3).
42. DECISION (W0-fix), item 3: server ownership transfer refused while any protected channel
    exists, reusing `ChannelProtected` (no new variant) (6.3, 7.4, 9.2).
43. DECISION (W0-fix), item 3: owner device loss freezes seat changes and successor creation
    until S2 (R12, 6.3, 10).
44. DECISION (W0-fix), item 3: genesis allowed only when the server holds no seat list for the
    channel, not "this device has no pin" (4.5, 8.3).
45. DECISION (W0-fix), item 7: `_seat_list_sign` persists nothing; the stored version and the
    genesis self-pin advance only on verified read-back; lost-response retry re-PUTs the same
    bytes, and the server treats a byte-identical re-PUT as an idempotent no-op (4.3, 4.9,
    8.3). Extended by #127 (W1.5): also on a transport error or any 5xx.
46. DECISION (W0-fix), item 8: each AAD field at most 255 bytes, refused above (3.5).
47. DECISION (W0-fix), item 6: native confirmation when a signed list adds users (lists them);
    the handover signature always confirms natively, naming the target; cancel is the existing
    `Declined` (4.9, 8.3).
48. DECISION (W0-fix), item 4: protected sends omit `Idempotency-Key`; the server refuses one
    (`ProtectedFieldRefused { field: "idempotency-key" }`); a duplicate `nonce` is
    `InvalidOperation` (today's behavior), handled by refetching (3.10, 7.3, 9.2). Amended
    by #153 (W2): on a protected send a duplicate `nonce` is `DuplicateNonce` (409).
49. DECISION (W0-fix), item 10: protect emits `ChannelUpdate { protected: true }` (7.2).
50. DECISION (W0-fix), item 11: a privileged account cannot be seated and therefore cannot own
    a protected channel; the live leg needs a non-privileged owner. #8 (the owner occupies a
    slot) confirmed by the main session (2.3, 7.2).
51. DECISION (W0-fix), item 12: residual R13, inactive devices never Update (1.3).
52. DECISION (W0-fix), item 13: an encrypted send with `e2ee_enabled = false` is
    `FeatureDisabled { feature: "e2ee" }` (7.1, 7.3, 9.2).
53. DECISION (W0-fix), item 9: error-to-UI rows for `MlsGroupNotFound`, `MlsEpochGap`,
    `MlsPoisonedEpoch`, `MlsUnsolicitedWelcome`, `WrongGroupKind`, `Declined`,
    `SeatListBehind` and a red catch-all (9.2).

Added or changed in W0 fix round 2 (re-audit FAILED on 3.12; main-session redesign):

54. DECISION (W0-fix2), N1/N2/(a): the commit AD is SELF-PROVING. It carries the full stored
    seat list (body, raw signature) and the full handover chain, as `u16_be` fields under
    context `sloga-text-commit-ad-v1`, at most 16384 bytes (16383 since W0-fix3, see 71).
    The worst case is 10291 bytes,
    15.7% of the 64 KiB commit cap. The signer ids are not separate fields because they are
    inside the signed body. Native calls `set_aad` immediately before every commit (3.12.1,
    5.7).
55. DECISION (W0-fix2), (b): the delivery service accepts a Text commit only if its AD is
    byte-identical to the `commit_ad` of its newest stored list, else
    `ProtectedChannelResecuring { reason: "stale_seat_list" }` (existing variant, new reason).
    W2 parses the pinned MLSMessage/PrivateMessage framing prefix (RFC 9420 varints, minimal),
    and a malformed prefix is `FailedValidation` (3.12.2, 6.1, 7.6, 9.2).
56. DECISION (W0-fix2), (c)/N4: receivers read `PrivateMessageIn::aad()`, parse it, and verify
    the embedded list under the owner pin BEFORE decrypting. A newer list is adopted, then
    processing continues. A verification failure means nothing is decrypted and the group is
    poisoned, loud. After processing, `ProcessedMessage::aad()` must equal the pre-checked
    bytes. The Add checks run AFTER adoption, against the newest held list (3.12.3, 4.4, 6.2).
    The `mls_text_seat_list_named` table, the `seat_list_behind` verdict and shield step 6b
    are removed. `SeatListBehind` survives only for `_seat_list_sign` (4.9, 8.2 to 8.4,
    9.1, 9.2).
57. DECISION (W0-fix2), deviation from the request's "version >= held": a verified embedded
    list with `version < held` is NOT an error. It is not adopted, and processing continues.
    It arises legitimately when a device reads a newer list via `GET` before processing a
    commit sequenced earlier; rejecting it would poison the group on a routine race. Safety
    comes from the Add check, which uses the newest held list, so an old list can never
    re-admit anyone (3.12.3 steps 3 and 6).
58. DECISION (W0-fix2), (d): R11 rewritten. A hostile server can suppress an unseat only by
    refusing every owner commit AND keeping every other member on the old list; the owner
    detects it. This is narrower than before but not "the whole group stalls" (see R11 for
    why). New residual R14: a hostile server can always deny service (1.2, 1.3).
59. DECISION (W0-fix2), N5: any `device_cap` increase, including to `0`, gets the native growth
    dialog (4.9, 8.3).
60. DECISION (W0-fix2), N6: a different-user owner change is refused outright in S1, with no
    confirm button. That covers a cross-user handover link and a first-sight signer who is
    not the server owner. Same user, new device stays confirmable (4.5, 4.6, 4.7, 8.3, 8.4,
    9.2).
61. DECISION (W0-fix2), N7: the protected-send header refusal tests the RAW header, because
    `IdempotencyKey::from_request` mints a key when the header is absent. A 9.2 row was added
    for the guard's `DuplicateNonce` (409) (7.3, 9.2).
62. DECISION (W0-fix2), clash: the `e2ee_enabled` send check runs after authentication and
    the existing permission checks, and before any body processing; 7.1 and 7.3 now state
    the same order. WORDING CHANGED in W0-fix3, see 72.

Added or changed in W0 fix round 3 (re-audit #3 FAILED: 1 BLOCKER, 2 HIGH). Numbering follows
the fix request. #54 is amended by 71 (cap 16383) and #55 by 65 (in-CAS); #57 still holds, but
with an honest server the "older embedded list" case can no longer occur (65, 66).

63. DECISION (W0-fix3), item 1(a) [BLOCKER]: the signer-leaf check runs ONLY when adopting a
    list NEWER than the held one; never for an equal or older list (4.4 step 5, 3.12.3
    step 3, 4.8).
64. DECISION (W0-fix3), item 1(b) (main-session decision): the DS accepts a Text commit's
    Removes only for the committer's own user's devices, `pending_removals` users, revoked
    identities, or (owner device only) users absent from the newest signed list, else
    `FailedValidation`. Receivers refuse a Remove of the owner's pinned signing device by any
    other sender (poisoned path, `NotOwner`). Bridges never stage it. R12 and R14 updated
    (1.3, 3.12.2, 3.12.3 step 6, 6.1, 6.2, 6.3, 8.3, 8.4, 9.1, 9.2).
65. DECISION (W0-fix3), item 2(c): the AD byte-compare is INSIDE the commit compare-and-set in
    both drivers. A new `MlsGroup.seat_list_ad_sha256` is updated atomically with every
    seat-list row change, and the winning condition includes it (2.5, 3.12.2, 6.1).
66. DECISION (W0-fix3), item 2(a): catch-up-first. `GET .../seats` returns `as_of_epoch`
    (read after the list), and a device with group state processes commits up to it before
    adopting a `GET` list (4.4 step 0, 6.3, 7.2). Amended by #80 (single snapshot read with
    `as_of_group_id`; no "read after" ordering).
67. DECISION (W0-fix3), item 2(b): the DS enforces device cap = `min(signed-list cap,
    entitlement cap)`, with 0 meaning unlimited in either (2.5, 6.1, 7.2).
68. DECISION (W0-fix3), item 2(d)(e): a 3.12.3 step-6 failure takes the poisoned/successor
    path, not a per-device rejoin. R14 restated: a malicious seated member can force a
    successor group as in calls, which is a liveness cost while the owner device is available
    and a freeze under R12 (1.3, 3.12.3, 6.2, 8.4, 9.1, 9.2).
69. DECISION (W0-fix3), item 3 [HIGH]: anti-rollback FIRST. A list at or below the held
    version never raises `OwnerChanged`; an embedded older list skips signer acceptance
    entirely. The pin moves only forward, along the stored chain or by a same-user confirm on
    a NEWER list (3.12.3 step 3, 4.4 steps 2 to 4, 4.6, 4.8).
70. DECISION (W0-fix3), item 4: the handover flow (K1 joins as an owner-user device, K0 signs
    and publishes the handover with its next list, K1 qualifies by chain and signs the
    following list, members re-pin). The 4.3 step 8 server rule is rewritten (the `from`
    device publishes), and `_seat_list_sign` accepts "pinned key OR chain-verified successor"
    (4.3, 4.6, 6.3, 8.3).
71. DECISION (W0-fix3), item 6: `version` and `issued_at` bounded to `2^53 - 1` (4.1, 4.3,
    4.4, 8.3); the AD is capped at 16383 bytes so its length is always a 1- or 2-byte varint,
    and the prefix parser refuses a 4-byte varint (3.12.1, 3.12.2). Vectors unchanged (the
    832-byte 5.7 AD already uses a 2-byte varint).
72. DECISION (W0-fix3), item 7: the `e2ee_enabled` check is "the first check inside the
    handler, after request guards and JSON parsing" (7.1, 7.3).
73. DECISION (W0-fix3), item 5: the DS refuses Add commits while `pending_removals` is
    non-empty (`pending_removal`). A Welcome with an off-list leaf is accepted with verdict
    `roster_mismatch` and shield `resecuring` for 60 s, not a hostile red (3.12.3, 6.1, 6.2,
    8.4, 9.1, 9.2).

Added or changed in W0 fix round 4 (re-audit #4 FAILED: 3 HIGH). Earlier "CAS" wording for
Text commits (#10, #55, #65) now means the commit transaction of #74.

74. DECISION (W0-fix4), N1(a): the Text `insert_mls_commit` is ONE multi-document Mongo
    transaction, retried on `TransientTransactionError` (5 attempts). It reads the group,
    checks epoch / hash / Remove rule / `pending_removals` / caps / revoked identities,
    inserts the commit row, then runs a field-level `update_one` filtered on
    `{_id, open, current_epoch: e-1, seat_list_ad_sha256: h}`. There is no repair loop on the
    Text path (2.5, 3.12.2, 6.1).
75. DECISION (W0-fix4), N1(b): never `replace_one` of a clone. Effects writes are field-level
    for BOTH kinds. The Call path keeps its insert-then-apply structure and repair loop, but
    `$set`s only `current_epoch` and `members`. W1 test: Call commits preserve the new fields
    (2.5, 11).
76. DECISION (W0-fix4), N1(c)(d): protect, seat PUT, handover append and Text create each
    write the seat-list row, seats and group hash/pending fields in ONE transaction. The
    Reference lock order is `channel_seat_lists -> channel_seats -> mls_groups ->
    mls_commits` (2.5). Extended by #150 (W2).
77. DECISION (W0-fix4), N2: a new Remove-rule case for a device with an outstanding signed
    rejoin intent (copied into `MlsCommit.rejoin_intents`). Receivers accept a Remove of the
    owner's pinned device only with a verified rejoin intent from it. Every "self-remove"
    flow and test is deleted (OpenMLS `CannotRemoveSelf`). Handover step 6 is now "K1 removes
    K0". There is a new owner-device rejoin flow (2.5, 3.12.2, 3.12.3, 6.2, 6.3, 11, R12).
78. DECISION (W0-fix4), N3: receivers compare the `StagedCommit`'s actual adds, removes and
    committer with the server-recorded `committer` / `added` / `removed`. These are carried on
    the `mls_commit` envelope (new fields) and on the commit fetch. A mismatch or missing
    declaration is `CommitDeclarationMismatch`, poisoned path. The server-side Remove rule is
    stated to be enforceable only together with this binding. The R14 overclaim is corrected
    (1.3, 3.12.2, 3.12.3, 6.2, 8.4, 9.1, 9.2).
79. DECISION (W0-fix4), N4: the DS refuses ANY Remove of the current list signer's device
    except the rejoin case, regardless of the other cases (6.1, 3.12.2, 11). The round-3
    owner-account-deletion case is deleted: `User::delete` deletes owned servers first, so it
    cascades as a server deletion (6.3).
80. DECISION (W0-fix4), N5: `GET .../seats` reads the list and the group in one snapshot
    transaction and returns `as_of_group_id` with `as_of_epoch` (7.2, 4.4).
81. DECISION (W0-fix4), N6: a signed `device_cap` may be at most the entitlement cap (0 only if
    the entitlement cap is 0); `GET` returns `entitlement_device_cap` (4.1, 4.3, 7.2).
82. DECISION (W0-fix4), N7: a Welcome lacking the signer's leaf gives a distinct
    `SignerLeafMissing` (resecuring), never `OwnerChanged` (4.4, 8.4, 9.2).
83. DECISION (W0-fix4), N8: handover `issued_at` is bounded to `2^53 - 1` (4.6).
84. DECISION (W0-fix4), N9: the revoked-identity lookup runs inside the commit transaction. If
    the identity re-exists, that case does not apply, the Remove is refused and is not
    retried (2.5).

Added or changed in W0 fix round 5 (re-audit #5 FAILED: 1 HIGH):

85. DECISION (W0-fix5), H1: `e2ee_text_remove` gains `rejoin_intent: Option<MlsJoinRequest>`.
    A Remove of the owner's pinned device is staged only with a rejoin intent for exactly
    that device and group, verified under this device's slice-5 pin. A target equal to this
    device is always refused (`CannotRemoveSelf`). The own-user case is explicit. The stale
    "unless this device IS that device" clause is deleted (8.3; consistent with 3.12.2, 6.2,
    6.3).
86. DECISION (W0-fix5), M1: the Text commit transaction consumes the join-intent rows of
    every added device and of every rule-6-consumed intent. New `MlsGroup.member_added`
    (per-device last-Add epoch and time). Rule 6 needs an intent created after that time.
    R14 is updated (2.5, 3.12.2, 1.3).
87. SUPERSEDED by #96 and #101 (and refined by #106/#111). Was (W0-fix5, M2): commit outcome
    recovery where "otherwise `_commit_lost`" included "absent" and the recovery applied to
    both kinds. Now: "absent" resubmits identical bytes, a mismatching own commit goes to
    wipe-and-rejoin, and the scope is Text only in S1.
88. DECISION (W0-fix5), M3: the `rejoin_intents` wire element on the envelope and on
    `MlsCommitInfo` is `{group_id, channel_id, user_id, device_id, key_package_ref,
    signature}` (= native `wire::MlsJoinRequest`), with `channel_id` filled from the group.
    Native checks that `channel_id` and `group_id` match the commit (8.1).
89. DECISION (W0-fix5), M4: Text commits may carry only `Add` / `Remove` proposals, or none
    with an update path; anything else (including `SelfRemove`) is
    `CommitDeclarationMismatch`. "Actual added/removed" is the pre/post leaf-set
    difference, not the proposal iterators (3.12.3 step 6).
90. DECISION (W0-fix5), L1: the Reference lock order is extended to `... -> mls_commits ->
    mls_join_intents -> e2ee_identities`. The Mongo Call repair loop never applies effects
    to a Text group (2.5). Extended again by #150 (W2).
91. DECISION (W0-fix5), L2: #21 is marked superseded by #81.
92. DECISION (W0-fix5), L3: 4.4 step 0 is aligned with the 7.2 single-snapshot read
    (`as_of_epoch` + `as_of_group_id`).
93. DECISION (W0-fix5), L4: a new 9.1 input `signerLeafMissingRetries` and step 6c (`>= 3`
    gives `unverified`).
94. DECISION (W0-fix5), L5: the join-intent row checks the ENFORCED cap. Every member wiped
    their state: the owner device (or a chain-verified successor) creates a successor group,
    and under R12 it is a freeze (6.1, 6.3).

Added or changed in W0 fix round 6 (re-audit #6 FAILED: 1 HIGH introduced in round 5):

95. DECISION (W0-fix6), HIGH: `e2ee_text_remove` rule 4 is split. (4a) any member may remove
    any device of a user marked pending removal, whether or not they are still on the signed
    list. (4b) off-list users' devices are removable by the owner's signing device only. One
    kick no longer freezes the channel. 3.12.2 rule 3 is clarified ("by ANY committer, listed
    or not"); 6.2 and 6.3 were already split (8.3, 3.12.2).
96. DECISION (W0-fix6), M2: commit outcome recovery rewritten. "Absent" means resubmit the
    identical bytes until definitive (idempotent by `_id`). The comparison is an exact b64
    string comparison. Native persists the commit bytes with the stage
    (`mls_text_pending_commits`, `e2ee_text_pending_commit`, `stored_commit_b64` on
    `_commit_won`). An own commit with different bytes, or `CannotDecryptOwnMessage` (refined by
    #111: only when the bytes mismatch), gives
    `OwnCommitMismatch` and the wipe-and-rejoin path, not poisoned. Text only in S1; the Call
    path is an S2 follow-up (2.5, 3.12.3, 8.2, 8.3, 8.4, 10).
97. DECISION (W0-fix6), roster uniqueness: Text groups refuse any epoch with two leaves for one
    `(user, device)` (`DuplicateLeaf`, at Welcome and on every staged epoch). Actual
    added/removed are MULTISET differences (computed over leaf identity since #114, W0-fix8). The Call `verify_roster` one-leaf-per-user rule
    does not apply to Text (3.12.3 step 6, 8.4).
98. DECISION (W0-fix6) (the "drop, then add" half is superseded by #109 and unreachable): `member_added` maintenance is "drop, then add". A current member with
    no entry is never evictable under rule 6 (2.5).
99. DECISION (W0-fix6): R14 "cannot repeatedly evict" is qualified as honest-DS only. Native
    `mls_text_consumed_rejoin_intents` and `ReplayedRejoinIntent` catch a hostile DS's
    replays (1.3, 3.12.3, 8.2, 8.4).
100. DECISION (W0-fix6): the Text `_process` refuses non-commit MLS content
     (`UnexpectedMlsContent`) before storing anything; own add/remove/self_update consume the
     proposal store (3.12.3 step 1).
101. DECISION (W0-fix6): the "applies to Call commits as well" line is dropped; the Call-path
     recovery is an S2 follow-up (2.5, 10).
102. DECISION (W0-fix6): lane owners for the new envelope fields: W2 L2i (v0 DTOs) plus the e2ee
     model file owner, as one atomic lane; native `wire::MlsEnvelope` is W3 L3b (11).
103. DECISION (W0-fix6): Welcome-retry exhaustion (R5) gives `unverified`, loud (9.1 step 6d).
104. DECISION (W0-fix6): eviction-loop guard. `_join` refuses (`AlreadyMember`) while the
     device holds a leaf in the current epoch, and the bridge cancels join retries on a
     Welcome (6.3, 8.3, 8.4).
105. DECISION (W0-fix6): index #66 annotated "amended by #80".

Added or changed in W0 fix round 7 (re-audit #7 PASSED; folded before the W0 commit):

106. DECISION (W0-fix7), N1: the FIRST check on a Text commit, in the route and in the
     driver, is "row exists at `{group}:{epoch}` gives `Lost { winning }`", before every
     validation. The bridge re-fetches once after a definitive refusal; a 404 on resubmit
     leads to wipe-and-rejoin (2.5 step 0 and recovery, 6.1). Amended by #115 (the check
     runs AFTER the access checks and before every VALIDITY check, not before everything).
107. DECISION (W0-fix7), N2: `_seat_list_sign` requires an `active` group with a leaf, and the
     server refuses a seat PUT whose signer device is not a member of the open Text group
     (genesis exempt both sides). Wipe-and-rejoin keeps the channel-scoped tables (2.5, 4.3
     step 5b, 8.3).
108. DECISION (W0-fix7), N3: "holds a leaf" = operational OpenMLS group AND own leaf present
     (= `active`). New native state `left`: every leaf-losing path moves there and wipes the
     MLS state before `_join`; `AlreadyMember` only in `active` (2.5, 8.2, 8.3, 8.4).
109. DECISION (W0-fix7), N4: no same-commit Remove + re-Add of one device in S1; the
     "drop, then add" clause is unreachable; the 6.1 Add row requires "not already a
     member, not also removed" (2.5, 6.1). Supersedes the "drop, then add" half of #98.
110. DECISION (W0-fix7), N5: `ReplayedRejoinIntent` is per-device history, so a replay can
     split verdicts (older devices poisoned and loud, later joiners merged). It is
     hostile-DS-only. `GET .../text_group` exposes `member_added` (1.3 R14, 3.12.3, 7.2).
111. DECISION (W0-fix7), N6: on `CannotDecryptOwnMessage`, compare with the persisted stage
     first; equal means merge, mismatch means `OwnCommitMismatch` (2.5).
112. DECISION (W0-fix7), N7: 9.1 step 6e and 9.2 rows for `OwnCommitMismatch` (`resecuring`,
     never `unverified`), `AlreadyMember`, `DuplicateLeaf`, `ReplayedRejoinIntent`,
     `UnexpectedMlsContent`; an `UnexpectedMlsContent` envelope is acked and dropped, loudly
     logged.
113. DECISION (W0-fix7), N8: #87 marked superseded by #96/#101.

Added or changed in W0 fix round 8 (targeted re-check: N1 to N8 confirmed except N4 partial;
1 new HIGH):

114. DECISION (W0-fix8), HIGH: receivers refuse any Text commit in which an Add credential
     equals a Remove target's credential. Actual adds and removes are computed over LEAF
     IDENTITY: `(leaf_index, signature key, encryption key)`, or for the committer's own leaf
     `(leaf_index, signature key)`. A leaf replaced by a FRESH KeyPackage counts as remove
     plus add; a re-Add of the ORIGINAL KeyPackage is not visible to the identity diff and is
     caught only by the proposal-level rules (corrected by #119). The encryption key is
     included because an Add fills the leftmost blank (`free_leaf_index`), possibly the
     removed leaf's own index, with the same constant signature key. The stale round-6
     sentence is deleted; R14 and the "UNREACHABLE" note now hold at the receiver (1.3, 2.5,
     3.12.3 step 6, 11).
115. DECISION (W0-fix8): the existing-row check runs AFTER the access checks (bot,
     `assert_bound_session`, seated plus ViewChannel) and BEFORE every validity check
     (2.5 step 0, 6.1, 11).
116. DECISION (W0-fix8): the section-11 "drop-then-add leaves exactly one entry" obligation is
     replaced by "refused", with cross-references to the N4 and adversarial tests (11).
117. DECISION (W0-fix8): the consumed rejoin-intent set is also filled by `_commit_won`;
     `e2ee_text_remove` refuses an already-consumed intent; a device refuses (loud) a commit
     citing an own-device intent. That last check was originally wall-clock based; it is
     REPLACED by the clock-free rule of #121 ("refuse any own-device intent while
     `active`"), and `own_leaf_since_at` is dropped (3.12.3 step 6, 8.2, 8.3).
118. DECISION (W0-fix8): a byte-identical seat re-PUT returns the stored success at 4.3 step
     4, before steps 5 to 8 (including 5b) (4.3).

Added or changed in W0 fix round 9 (final W0 fold-in; targeted re-check PASSED):

119. DECISION (W0-fix9): the leaf-identity diff does NOT catch re-use of a never-updated
     victim's ORIGINAL KeyPackage (byte-identical leaf at its own index). The proposal-level
     credential rule is REQUIRED, and implementers must not drop it. A second required rule:
     refuse any Add whose leaf signature key equals the signature key of any pre-commit
     leaf. "Refills the SAME leaf index" is corrected to "fills the leftmost blank
     (`free_leaf_index`), possibly a lower index" (3.12.3 step 6).
120. DECISION (W0-fix9): the 11 adversarial test adds the original-KeyPackage variant, with
     the credential rule and the signature-key rule each shown to catch it alone, and a
     lower-blank-index Add (11).
121. DECISION (W0-fix9): the clock-free own-intent rule. A device refuses (loud,
     `ReplayedRejoinIntent`) any commit citing a rejoin intent for its own `(user, device)`
     while its group is `active`. It replaces the W0-fix8 wall-clock check, and
     `own_leaf_since_at` is dropped (3.12.3 step 6, 8.2; #117 amended).
122. DECISION (W0-fix9): one field name, `created_at`, for the native intent row's local time
     of issue (8.2; the 3.12.3 text no longer references a separate `issued_at` for intents).
123. DECISION (W0-fix9): #106 annotated "amended by #115".

Added in W1.5 (post-W1 contract corrections):

124. DECISION (W1.5): residual R15, the MongoDB protect vs plaintext-send compensation window
     (one never-broadcast plaintext row may survive a crash or failed delete). Backstop:
     protected-channel history reads drop or flag rows without `encrypted` (W2); clients
     render such a row as the red marker, never as protected (1.3, 9.4, 11). W2 chose DROP
     (#139).
125. DECISION (W1.5): `commit_retention_days = 0` disables pruning (Text commits kept
     forever); crond MUST NOT call `prune_mls_text_commits` when it is `0`. Mirrors
     `default_device_cap = 0` = unlimited (R9, 2.5, 7.1, 11).
126. DECISION (W1.5): protected-send `flags` is absent, `0` or `1`, stored AS-IS (never via
     `MessageFlagsValue::has/set`), so a stored `1` is silent per
     `has_suppressed_notifications` and pushd. The separate `fix/silent-message-flags` fix
     MUST keep "stored `1` = suppress", or change 7.3 in the same merge; W2 test ties the
     allowlist to `has_suppressed_notifications` (7.3, 7.5, 11). Rewritten by #138 (W2): the
     upstream fix landed and kept stored `1` = silent, so there is no special store path.
127. DECISION (W1.5): a seat-list publish resolves only on a 2xx or a 4xx. On a lost
     response, a transport error or ANY 5xx (including `DatabaseError` from exhausted
     transaction retries) the bridge re-PUTs the SAME bytes, and it never signs a new
     version while a publish is unresolved; extends #45 (4.3, 4.9, 6.3, 9.2, 11). Amended by
     #128 (protect follows the same rule) and #129 (a 429 does not resolve).
128. DECISION (W1.5), N3: a protect whose genesis list is byte-identical (`body` and
     `signature`) to the stored list of an already-protected channel, while that list is
     still version 1, returns the stored success. It runs after the owner hard check
     (caller == server owner) and 4.3 steps 1 to 3, and before 4.3 steps 4 to 8, the
     staff-owner (privileged) refusal, and every other protect rule. It writes nothing (no
     seat changes, no second `ChannelUpdate`). A different body, or any re-protect once the
     stored list is past version 1, stays `InvalidOperation`. The bridge re-sends the same
     protect bytes under the #127 rule and resolves ANY non-429 4xx on a retry whose earlier
     attempt is unresolved (`InvalidOperation`, or e.g. `NotAuthenticated` after a re-login)
     by read-back (`GET /channels/:id` plus `GET .../seats`): landed only if the channel is
     protected and the list is its own genesis at version 1 (then `_seat_list_verify`
     self-pins); otherwise refused, with no self-pin and no second genesis. This is the
     existing 4.9 crash read-back rule and keeps 4.5's "self-pin only on verified
     read-back" (4.3, 4.5, 4.9, 6.3, 7.2, 9.2, 11). Amended by #134 (W2): N3 is decided
     inside the protect transaction, and the route re-emits `ChannelUpdate` on an N3
     success (the database write set stays empty).
129. DECISION (W1.5): a 429 on a seat-list or protect publish is retryable, not a resolving
     4xx; the bridge re-sends the same bytes after the server's stated delay, else backs
     off. Delta sends no standard `Retry-After`. Prefer the `X-RateLimit-Reset-After`
     header (MILLISECONDS, the limiter's `left_until_reset`); otherwise use the body's
     `retry_after` in the unit of that error type: the rate limiter's own 429 body,
     MILLISECONDS (`ratelimits/src/rocket.rs`); route-level errors such as `InSlowmode`,
     SECONDS (4.9, 6.3, 9.2, 11).
130. Measured and rejected (W1.5): claiming the group doc first in the Text commit
     transaction, on every attempt (starved concurrent seat PUTs, 5/6 runs) or on retries
     only (no demonstrated benefit; turns a retried idempotent resubmit's conflict-free
     step-0 read into a possible write conflict). W1 ordering kept: step 0 is the first
     statement of every attempt (2.5 (a)).

Added in W2 (backend routes; plan `protected-channels-W2-routes.md`). #131 to #149 are the
plan's decisions 1 to 19 in order, with their [A#n], [R#n] and [PA#n] amendments as they
stand in the plan; #150 onward record lane findings.

131. DECISION (W2), decision 1 [A#13, WA#1, WA#3, RR#1, RR#2, RR2#1, RR2#2] (REWRITTEN by
     the W2a audit, #155, and again by the fix re-reviews, #156 and #157): MLS route check
     order. Invariant: for ANY
     caller (member, bot, unbound session), a Text group whose channel the caller cannot
     view, or whose channel no longer exists, answers byte-identically (type, status, body;
     `location` no longer serializes, #158) to an unknown group id. Kind dispatch on the stored `MlsGroup.kind` (a Call
     or unknown group gets the media gate FIRST; a Text group passes with no gate yet).
     Unknown id -> `as_unknown_group(db, user, session)`: media gate -> `require_mls_caller`
     (not a bot -> bound session; one source site) -> `NotFound` (one source site); no
     request validation. Call group -> the route's existing checks, request validation at
     its existing position. Text group -> fetch the channel (any failure ->
     `as_unknown_group`) -> ViewChannel (missing -> `as_unknown_group`) ->
     `require_mls_caller` -> route request validation -> availability or growth gate ->
     seated -> route rules. Request validation never runs between `dispatch_group` and the
     branch or before `dispatch_group` (#157). Why: the
     W2a order gated Text before access, so a non-viewer of a hidden channel could compute
     `text_group_id(id, n)` and tell protected from unprotected by which gate answered
     (`FeatureDisabled` vs `NotFound`) with growth off and media on; the #155 fix ran the
     caller checks only on the Text branch, so with media off a bot or an unbound session
     still told a hidden Text group from an unknown id, and a deleted channel's
     still-closed Text group answered differently. A dispatch read error other than
     `NotFound` still passes the media gate first (media off answers 400), then is
     returned. Accepted: on a Call route the Mongo repair write in
     `fetch_mls_group_repaired` runs before the media gate (it only applies an epoch the
     server already arbitrated). Commit submit checks seated after the caller checks (its
     access) and runs its existing-row check right after, before the AD pre-check and the
     growth gate. The Call branch of every MLS route stays byte-identical for every Call
     group that exists, and the existing `mls/tests.rs` passes unchanged. Accepted
     exception (#156, #157): an UNKNOWN group id answers through `as_unknown_group`, so for
     an unknown id only: (a) the error `location` changes (no longer on the wire, #158);
     (b) for a bot or an unbound
     caller, the check order (media -> caller -> `NotFound`) can change; (c) route-specific
     per-device checks no longer run (`commits_submit` bound on device X submitting for Y:
     was `NotAuthenticated`, now `NotFound`; a caller with no registered device: was
     `FailedValidation` 400, now `NotAuthenticated`); (d) a malformed body was
     `FailedValidation` and is now `NotFound` for a caller who passes the caller checks.
     Clients never rely on these answers (6.1, 7.1).
132. DECISION (W2), decision 2 [A#8]: the route parses the AD from the commit's framing
     prefix and byte-compares it with `stored.commit_ad()` (mismatch: 409
     `stale_seat_list`), then passes `stored.commit_ad_sha256()` to the driver. Never the
     group's own `seat_list_ad_sha256`; never hand-rolled hex (3.12.2).
133. DECISION (W2), decision 3: `require_protected_available()` (`e2ee_enabled`) and
     `require_protected_growth()` (plus `protected_channels.enabled`);
     `require_media_e2ee_enabled` byte-identical; KeyPackage publish needs
     `e2ee && (media || protected)`; `GET .../seats` and `GET .../text_group` use the
     available gate; the root advert reports the effective `e2ee && enabled` (7.1, 7.2).
134. DECISION (W2), decision 4 [A#7]: both idempotent retries (the byte-identical seat
     re-PUT and N3) run before the growth gate and every validity check. N3 is decided
     inside the protect transaction (the stored-version-1 compare returns
     `unchanged: true` before `check_channel_protectable`) and only while the signer still
     owns the server. AMENDS #128: on an N3 success the route re-emits `ChannelUpdate`,
     because a landed-but-5xx protect never emitted it and a re-emit is idempotent; the
     database write set stays empty (4.3, 7.2, 11).
135. DECISION (W2), decision 5: flag off refuses only growth (seat claims, Adds, Text
     create, join intents, KeyPackage claims; the grant and protect except N3). It allows
     removal-only PUTs, `device_cap` changes, Remove/Update commits, fetch, send and reads.
     It never stops pruning. No refusal depends on a flag (7.1).
136. DECISION (W2), decision 6 [R#10]: the route checks seating eligibility: every listed
     user exists (an id-set compare against `fetch_users`, since both drivers skip unknown
     ids), is not a bot, not `privileged`, and is a server member. ViewChannel is required
     only for newly claimed users (an existing seat that lost access shows as
     `seated_without_access`). A handover on the genesis list is refused, and a handover's
     `from_user_id` must equal the signer (4.3).
137. DECISION (W2), decision 7: Text errors. Ineligible Add target: `NotSeated`;
     unregistered target device: `FailedValidation`; over the device cap: the new
     `DeviceCapReached { max }` (400); over 100 leaves: the reused `MlsCallFull { max }`;
     claimer not a member device: `NotSeated`; a missing or inactive entitlement refuses
     Adds (`InvalidOperation`) but allows Remove/Update; no blocked-pair check on Text; only
     Text envelopes carry the declarations (6.1, 7.6).
138. DECISION (W2), decision 8 [R#2]: protected send order e2ee -> raw `Idempotency-Key`
     header -> allowlist (one `pub` list in the data layer) -> seat -> bound session ->
     group -> pending -> epoch -> member -> slowmode -> `create_from_api`, after the
     `SendMessage` check and before the thread/masquerade/file checks;
     `session: Option<Session>` for bots; a send into a thread under a protected parent is
     refused. "Stored verbatim" is superseded: the upstream silent-flag fix (`1f3b8067`,
     merged as `d41d5dc6`) stores a request's `1` as `1` through
     `SUPPRESS_NOTIFICATIONS_MASK`, and the allowlist is tied to that mask (7.3, 11).
     Rewrites #126.
139. DECISION (W2), decision 9 [R#3, R#4, A#1, A#15]: the R15 backstop is DROP.
     `Message::is_servable(channel_protected)`; `fetch_with_users` takes
     `channel_protected` and drops non-servable rows before `referenced_user_ids`; safety
     snapshots filter too; a single fetch is `NotFound`; a query search on a protected
     channel is empty and the pinned listing keeps working; the driver fetch paths are
     untouched, so `message_delete` can still remove a stray. New residual R19 (the oldest
     page can be short); 9.4 wording updated (1.3, 7.5, 9.4, 11). Settles #124's "drop or
     flag".
140. DECISION (W2), decision 10 [R#5]: S1 produces no push for a protected message (no
     mentions). `PushNotification::from` and pushd still redact ("New message", no image;
     `encrypted`, `content`, `attachments`, `embeds` and `forwarded` stripped) for any
     message carrying `encrypted` or in a protected channel; both pushd consumers redact
     through `render_notification_content` (7.5). Amended by #155: the embedded message is
     built from an allowlist, not stripped by the list above.
141. DECISION (W2), decision 11 [R#6, R#7, A#9, PA#4, PA#5, PA#12]: `Member::remove` order:
     first release (error returned) before upstream's thread-leave loop; the loop;
     `soft_delete_member`; a second release whose result is kept; the existing tail,
     including `ServerMemberLeave`, always; then the second release's error. "Never report
     removed" means the route response, and W3 must not treat `ServerMemberLeave` as proof
     of release. A failed second release is repaired by a ban; a persistent first-release
     failure makes the member unkickable and unbannable until an operator fixes or deletes
     the corrupt seat row. `Member::create` releases before inserting the membership;
     `User::delete` releases before `clear_memberships`; no flag gates removal (6.3).
     Amended by #181 (the kept error is `RemovalOutcome::ReleasePending`, callers record
     and evict first; `User::delete` gains a second release) and #180 (the release decodes
     no seat or group row, so "corrupt seat row" now means one whose `channel_id` is not a
     string).
142. DECISION (W2), decision 12: `Channel::delete` calls `delete_protected_channel_data` for
     every `TextChannel`, unconditionally, as the last cascade before the event and the row
     delete; `Server::delete` loops over channel ids (7.5). Amended by #180 (Text group rows
     deleted, not closed; the server loop covers entitled channels too).
143. DECISION (W2), decision 13 [A#2, A#3, R#8]: race closure. Protect refuses a channel
     with threads and claims the `servers` document filtered on the owner (`NotOwner`);
     protect and the seat PUT claim each newly claimed or reactivated user's
     `server_members` document (`FailedValidation`); Mongo claim order groups -> servers ->
     server_members -> seats; no member claim in the Text commit transaction;
     `create_thread` holds the parent through `hold_thread_parent_unprotected` right after
     the insert and before any join or publish, deleting the thread on failure; unpaced
     MONGODB race tests resolve every round without `DatabaseError` (2.5, 7.2).
144. DECISION (W2), decision 14 [A#10]: `server_edit` refuses a changed `owner` with
     `ChannelProtected` while any channel of the server is protected (per channel id,
     tolerating a dangling id). New residual R16 records both race orders with protect; it
     fails closed and loud (1.3, 6.3, 7.4). Amended by #180 (the ids include the server's
     entitled channels) and #184 (the refused transfer burns the MFA ticket).
145. DECISION (W2), decision 15 [A#1, R#9]: durable `cid` replay refusal. A partial unique
     index `channel_nonce_encrypted_unique` on `messages { channel, nonce }` over rows with
     `encrypted`, folded into the unshipped revision 75 and built from one spec; both
     drivers' `insert_message` map a hit on that index (Mongo: error 11000 matched by the
     index NAME) to `DuplicateNonce`, and Reference emulates it. Deploy notes cover the
     collection-wide build and dev databases that ran the pre-renumber revision 73 (2.7,
     3.10).
146. DECISION (W2), decision 16: pin and unpin on a protected channel suppress the system
     message and never fail (7.4). Amended by #184 (a stray stays pinnable).
147. DECISION (W2), decision 17 [A#18, R#2]: doc fixes. The impossible "Forum posts"
     refusal line is removed; suspension/disabling is residual R17 and the kept seat rows of
     deleted accounts are R18; a 7.1 row records that pruning is unaffected by both flags
     (`commit_retention_days = 0` = never prune); 6.3 states "release before the membership
     delete, then a second release" (#141); the kind-dispatch existence leak is accepted,
     since `protected` is already on the channel object for viewers; the 7.3 W1.5 flags and
     cross-dependency paragraphs are rewritten (#138) (1.3, 6.1, 6.3, 7.1, 7.3, 7.4).
     NARROWED by #155 and #156: the accepted leak is for VIEWERS only; a non-viewer of any
     caller class (member, bot, unbound session) now gets exactly the unknown-group answer
     (#131, 6.1 invariant).
148. DECISION (W2), decision 18 [R#11, PA#7]: every W2 `ChannelProtected` refusal runs after
     the route's first authorization on that resource (session routes: after the first
     channel-permission check; token routes: after `assert_token`; `server_edit`: after the
     owner/permission check), so an unauthorized caller gets the pre-W2 error. Accepted
     exemption: `interactions/modal.rs` and `modal_submit.rs` call
     `ensure_interactions_allowed` first (reachable only with a valid interaction id from
     that channel). #147's leak acceptance is for authorized viewers only (7.4). Amended by
     #182 (both modal routes also judge a thread's parent, after their `SendMessage`
     check).
149. DECISION (W2), decision 19 [R#12, PA#9]: bonfire's reveal of a CACHED hidden channel
     re-reads it through `reveal_channels` (fresh visibility; nothing emitted if hidden
     again or unreadable), so the revealed `ChannelCreate` carries `protected`; protect and
     the N3 re-emit publish `ChannelUpdate` on `.p(server_id)`. W3/W4: a visibility loss
     yields a synthetic `ChannelDelete { id }`, on which the client must NOT wipe protected
     group state (6.4 keeps the seat) (7.2, 7.5).
150. DECISION (W2), R#17 (lane A1): every `protected_channels` transaction retries
     transient errors within a 10 s budget (backstop 100 attempts) with capped, jittered
     exponential backoff (20 to 320 ms), replacing "at most 5 attempts" for those
     transactions; the commit step keeps its 5 `UnknownTransactionCommitResult` retries, and
     the Text commit transaction keeps its 5 attempts. The Reference lock order is now
     `channels -> messages -> channel_entitlements -> servers -> server_members ->
     channel_seat_lists -> channel_seats -> mls_groups -> mls_commits -> mls_join_intents ->
     e2ee_identities` (2.5 (c), (d)). Extends #76 and #90. Consequence (#155): under
     contention a seat PUT or protect can take about 10 s to answer; an exhausted budget
     answers 5xx, which the bridge re-PUTs with the same bytes (4.9).
151. DECISION (W2), lane A1: protect refuses an entitlement that belongs to another server
     (`InvalidOperation`), and N3 answers only while the signer still owns the server
     (otherwise the retry falls through and is refused) (7.2).
152. DECISION (W2), lane A7: `DataCreateMlsGroup.kind` is `Option<MlsGroupKind>`, absent =
     `Call`; `ResponseChannelSeats` serializes `entitlement_device_cap` and `slot_cap` as
     `null` without an entitlement and `device_cap` as `null` without a list; the push body
     is `PROTECTED_PUSH_BODY = "New message"`, and the redaction covers any message in a
     protected channel (7.2, 7.5). Amended by #155: the redacted message is built from an
     ALLOWLIST (`id`, `nonce`, `channel`, `author`, `flags`), not a denylist.
153. DECISION (W2), PA#6: on a protected send both replay paths, the in-memory
     `consume_nonce` cache and the durable index, answer `DuplicateNonce` (409), and a 409
     from either means "possibly delivered" (refetch; never re-encrypt under a new `cid`).
     The plaintext path keeps `InvalidOperation` (3.10, 7.6, 9.2). Amends #48.
154. W2 index maintenance: #22 reworded ("the exceptions are ..."); #48, #76, #90, #124,
     #126 and #128 annotated with their W2 amendments.
155. DECISION (W2), W2a wave audit fix round [WA#1, WA#2, WA#3, WA#5, WA#6; WA#4 is a
     test-only fix with no contract change]: (a) #131 rewritten: on a Text
     group, ViewChannel runs BEFORE the availability/growth gate, and a non-viewer gets
     exactly the unknown-group answer, closing the non-viewer protected-status oracle; the
     Call-route repair write before the media gate is accepted; #147's leak is narrowed to
     viewers (6.1, 7.1, 7.4). (b) New residual R20: a protected channel missing from
     `server.channels` keeps its protected rows on server delete; partial cleanup after a
     failed per-channel cascade is accepted (1.3). (c) 6.3: a thread-loop failure after the
     first release leaves the member in place but unseated (fail closed, idempotent retry);
     the first-release operator repair (PA#12) also covers joins; a corrupt entitlement row
     of another channel no longer blocks removal or joins (the scoped release projects
     channel ids, WA#6); crond's account deletion isolates per-account errors (B46, WA#2).
     (d) 7.2: seating eligibility refusals are `FailedValidation` (bot `IsBot`, staff
     `InvalidOperation`), matching the driver's membership claim; `NotSeated` stays for MLS
     Add targets. (e) #150: seat-PUT latency up to about 10 s; an exhausted budget answers
     5xx and the bridge re-PUTs. (f) R15: `message_query` reads the flag before the rows (a
     microsecond window serving one stray), accepted. (g) Push: the embedded message is
     built from an allowlist (`id`, `nonce`, `channel`, `author`, `flags`) (7.5, WA#5).
     Annotated in place: #131, #140, #147, #150, #152. Item (a) is superseded in part by
     #156 (caller checks on the unknown answer; missing channel).
156. DECISION (W2), W2a fix re-review [RR#1, RR#2]: (a) RR#1: the #155 order was still an
     oracle for bots and unbound sessions with media off (the caller checks ran only on the
     Text branch), and a deleted channel's still-closed Text group answered differently.
     Now the invariant holds for EVERY caller class: a Text group whose channel is missing
     or not viewable answers byte-identically (type, status, body; `location` no longer
     serializes, #158) to an unknown id. The caller checks live in ONE helper, `require_mls_caller`, which both
     `as_unknown_group(db, user, session)` (media gate -> caller checks -> `NotFound`) and
     the Text branch (after the channel fetch and ViewChannel) call. The 6.1 line "steps 2
     and 3 depend only on the caller, so they leak nothing" is withdrawn as false. (b)
     RR#2: documented exception to the Call branch's byte-identity: an unknown group id
     answers through `as_unknown_group`, so its error `location` (log-only since #158)
     and, for a bot or an
     unbound caller, the check order can differ from before W2; the b1 oracle tests compare
     the full JSON body per caller class and flag combination (6.1, 7.1, 7.4). Annotated in
     place: #131, #147, #155. Amended by #157: "type and status are unchanged" was false
     and is replaced by the full list of unknown-id changes (a) to (d) in 6.1.
157. DECISION (W2), W2a fix re-review #2 [RR2#1, RR2#2]: (a) RR2#1: route request
     validation runs ONLY inside a branch: a Call group at its existing position, a Text
     group right after `require_mls_caller` and before the Text gate (6.1 step 5), an
     unknown id never (it answers `as_unknown_group`); never between `dispatch_group` and
     the branch, never before `dispatch_group`. Reason: with media off an unknown id stops
     inside `dispatch_group` while a hidden Text group passes it ungated, so validation
     there would answer `FailedValidation` to a malformed body for the hidden Text group
     only (an oracle). b1 oracle tests include a malformed request with media off and on,
     for every caller class. (b) RR2#2: "type and status are unchanged" (#156) is replaced
     by the explicit list of what changes FOR AN UNKNOWN GROUP ID only (Call groups that
     exist are unchanged): the error `location`; the check order for bots and unbound
     callers; route-specific per-device checks no longer run (e.g. `commits_submit` bound
     on device X submitting for Y: `NotAuthenticated` -> `NotFound`; no registered device:
     `FailedValidation` 400 -> `NotAuthenticated`); a malformed body: `FailedValidation`
     -> `NotFound` for a caller who passes the caller checks. Clients never rely on these
     answers. The helpers' pinned signatures take `db` (`require_mls_caller(db, user,
     session)`, `as_unknown_group(db, user, session)`) (6.1, 7.1). Annotated in place:
     #131, #156. Amended by #158: `location` no longer serializes, so item "the error
     `location`" is no longer a wire change.

Added in W2c (doc lane; addendum `protected-channels-w2c-addendum.md`, base `4206add3`).
Where this document and the code disagreed, the code was taken as the truth unless noted.

158. DECISION (W2c), addendum item 1: upstream `2e8bf9d7` (in the base `ab530457`) keeps
     `location` out of every serialized error (it stays on the Rust `Error`, in `Display`
     and in logs; a body without it deserializes). Decision 1's invariant is therefore
     "byte-identical (type, status, body)"; the unknown-id exception (a) "the error
     `location`" is withdrawn as a wire change; the Call branch's byte-identity means
     (type, status, body), and the Call-path `location` shifts caused by moving each route's
     Call code into its own function are log-only. Tests that must tell refusal sites apart
     can do so only through a direct handler call's `error.location` (6.1; the W2 plan's
     decision-1 prose rewritten to match). Annotated in place: #131, #156, #157.
159. DECISION (W2c), lane B5 (owed): the Text create order and errors are pinned in 6.1
     "Text group create": channel + ViewChannel (else caller checks then `NotFound`, one
     site) -> `require_mls_caller` (`IsBot`, `NotAuthenticated`) -> body validation
     (`FailedValidation`) -> growth gate -> protected (`InvalidOperation`) -> `Active`
     entitlement (`InvalidOperation`) -> SEATED (`NotSeated`, a step the W0 row omitted) ->
     stored list (`InvalidOperation`), signer user and device (`NotOwner`), signer device
     registered (`FailedValidation`) and bound (`NotAuthenticated`) -> successor rule
     (`FailedValidation`) -> driver (409 `Conflict`, `InvalidOperation`, squat eviction).
     Doc fix: `generation` on a Call create is IGNORED (stored `None`), not "refused"; the
     code is kept (6.1, 7.2).
160. DECISION (W2c), lane B8 (owed): `GET .../text_group` requires ViewChannel and the
     caller checks but NO seat, so every viewer, seated or not, reads the roster (user and
     device ids, pending removals, `member_added`); accepted. A missing, unreadable or
     non-viewable channel answers the route's one `NotFound` before any other check; a Text
     group stored without `generation` answers `InternalError` (7.2).
161. DECISION (W2c), lane B3 (owed): a NEW device's join intent also needs an `Active`
     entitlement and a stored seat list (`InvalidOperation`); the device-cap count includes
     a revoked device whose leaf remains (R23); rejoins are exempt; there is no early
     100-leaf refusal on Text (only the commit transaction's `MlsCallFull` and the
     admitter's native `TextGroupFull`); a closed group answers `NotFound` after the seat
     check (6.1).
162. DECISION (W2c), lane B2 (owed): `MlsCommitInfo.rejoin_intents` serializes `[]` on every
     commit with none, Call commits included (`#[serde(default)]`, no skip); the envelope
     omits it (6.1, 8.1).
163. DECISION (W2c), W3 M1: the server omits every empty declaration list (and a `None`
     `committer`) from `E2EEEnvelope`; absent = empty, and only a missing `committer` on a
     Text commit envelope is the "declarations missing" `CommitDeclarationMismatch`.
     `MlsCommitInfo` always carries the four declarations (3.12.3 step 6, 6.1, 8.1, 8.4).
164. DECISION (W2c), W3 M5: a commit fetch from a pruned epoch answers 200 with the commits
     that remain (first epoch above `from_epoch`, or an empty list while `current_epoch >=
     from_epoch`), never 404; the bridge classifies it as desync (wipe and rejoin) and never
     skips ahead (R9, 2.5, 6.1).
165. DECISION (W2c), W3 M8: commit fan-out is skipped when the submit route's group read was
     not at `epoch - 1` (and per device when its queue is over budget); members learn the
     commit by gap refetch, and the bridge copies all four declarations from `MlsCommitInfo`
     into the envelope it processes (8.1).
166. DECISION (W2c), W3 G5: the 8.4 `ReplayedRejoinIntent` row now states the W0-fix9
     clock-free own-intent rule (#121) instead of the withdrawn W0-fix8 wording (8.4).
167. DECISION (W2c), W3 G7: the 8.3 command registration list is completed: permission
     TOML, `capabilities/default.json`, `APP_COMMANDS`, `generate_handler!` in `lib.rs`, dev
     grants and `CONFIRM_GATED` (native item, recorded from the W3 plan, not verified in
     this tree) (8.3).
168. DECISION (W2c), lane B47 / W3 M9 (addendum item 4): a Call squat at a protected
     channel's derived Text id (or its next generation) is fixed by the Text create EVICTING
     it, atomically with the Text insert, only when the row is a Call group and the id is
     the derived id for the create's `(channel, generation)`, logging `AUDIT
     mls_text_squat_evicted` with ids only; not by a Call-side refusal. New residuals: R21
     (both planes' join intents sign the same `acutest:e2ee:mls-join:v1` payload; a
     per-plane context is S2) and R22 (orphan Call commits landing at an evicted id after
     the eviction; they share the Text group's `{group}:{epoch}` id space; open for the W2
     audit) (1.3, 3.1, 10). R22 FIXED by #177; the eviction also deletes queued envelopes
     (#178); the id's publicity is also the R24 oracle (#178).
169. DECISION (W2c), lane B48 (addendum item 5): advisory `removed_reasons` on Text commit
     rows, `MlsCommitInfo` and envelopes (reason priority `pending_removal` > `off_list` >
     `revoked` > `own_user` > `rejoin`; skip if empty; never on Call; never changes
     admission). 6.2 forced-removal memory is REWRITTEN to mirror W3 D26: memory only for an
     on-list, last-leaf, non-verified-rejoin, non-own-user Remove; native ignores
     `removed_reasons` in S1; "revoked" earns no memory until S2's signed revocation, and S1
     native never stages a revoked-only Remove. Resolves the contradiction with 6.3's owner
     signing device rejoin (6.1, 6.2, 8.1, 10). At base `4206add3` the field is not yet in
     the code: lane B48 lands it in the same wave. Amended by #178 (the reasons are the
     route-time view, A7).
170. DECISION (W2c), addendum item 5: 7.2 no longer promises a Welcome refetch. No route
     stores or serves Welcomes; a lost Welcome is R5 and ends in the loud 9.1 step 6d state;
     a Welcome store is S2 (7.2, 10).
171. DECISION (W2c), addendum item 5: new residual R23. `revoke_device` (and logout or
     session revocation) adds no pending removal, so a revoked device's leaf stays and
     still counts toward its user's device cap at the join-intent route (`join_intent.rs`,
     `member_devices_of(..).count()`); S2 fixes it (beta BLOCKER, item 2) (1.3, 6.1, 6.2, 10).
172. DECISION (W2c), addendum item 5: the seat-list body `v:2` is S2-owned; S1 parsers
     accept only `v:1` (4.1, 10).
173. DECISION (W2c), b6 lanes B42 and B46 (addendum item 6): the ban releases seats with one
     unconditional top-level statement after the ban is persisted, the membership removed
     and the audit entry recorded, and before the call eviction and the purge (6.3 "Ban
     order"); crond's account deletion isolates every step of each account (6.3, extends
     #155 (c)). Amended by #181 (the ban keeps its removal and release errors, records,
     evicts, then returns them).
174. DECISION (W2c), b6 lane B43 (addendum item 6): the daily crond task
     `prune_mls_text_commits` (0 days = keep forever and the primitive is never called; a
     window past the earliest time prunes nothing; no flag is read; Call commits untouched)
     (2.5, 7.1; implements #125 and #147).
175. DECISION (W2c), b6 lane B30 (addendum item 6): scheduled-message delivery fails closed
     on a protected channel or a thread under one, after the author re-checks and before
     any attachment, embed or insert work; the row ends `Failed` and its attachments are
     released (7.4). The floor's thread gap it noted is closed by #182.
176. W2c index maintenance: #131, #156 and #157 annotated with #158; 1.3 gains R21 to R23;
     10 gains the W2c S2 items.

Added in the W2 audit fix round (doc lane; addendum `protected-channels-w2fix-addendum.md`,
base `2acdf5f0`; findings A1 to A8, B1 to B9 and C1 to C11 of the W2 wave audit on
`ab530457..2acdf5f0`, built by lanes F1 to F4). Where this document and the code disagreed,
the code was taken as the truth.

177. DECISION (W2 fix), lane F1 [A1 (= C2), A3, A5]: R22 is FIXED with a STORAGE-LEVEL Text
     commit marker, not an `MlsCommit` field (a deviation from the addendum's `kind`
     field, which would have broken struct literals in other lanes' files): Mongo stamps
     `kind: "Text"` on the commit document inside the Text commit transaction; Reference
     keys a Text row `text:{group}:{epoch}`. New trait method
     `fetch_mls_text_commits_from` (marked rows only) backs the route's step 0 check, its
     re-read of a `Won` row and the Text commit fetch; the driver's step 0 reads marked rows
     only. An unmarked row at the id is deleted inside the transaction before the insert,
     with `AUDIT mls_text_stray_replaced group=<id> epoch=<n>` (ids only; Mongo logs after
     the commit). Beyond the addendum: Mongo's Call-path `Lost` reads skip Text-marked rows.
     Residuals (R22 (a), (b)): a Text row written before the marker (dev only) reads as
     unmarked (never served, replaced on landing; backfill = followup); a stray at an epoch
     never reached lingers until the Text prune. A5: the transaction's cap refusals are the
     route's types (`MlsCallFull { max: 100 }`, `DeviceCapReached { max }`), not
     `FailedValidation`. A3: Reference's Call `create_mls_group` refuses an id that already
     exists (`InvalidOperation`, Mongo's answer) instead of overwriting it. A8: the stale
     "`location` is part of the body" comments in the MLS routes are fixed (the last one,
     `text_group.rs`, by the orchestrator); the Text create's entitlement check reads
     `is_active()` (1.3, 2.5, 3.1, 6.1).
178. DECISION (W2 fix), audit lens A [A2, A4, A6, A7]: (a) A2 is new residual R24 (a Call
     create at `text_group_id(X, g)` tells a NON-viewer whether hidden channel X is
     protected and how many successors it has); the root fix is S2's (bind the 3.1
     derivation to viewer-only material, e.g. the genesis seat-list hash; it also removes
     B47 and R22 at the root; native and vectors change, so not S1); new HOLD in 1.1: NO
     flag-on, beta included, before R24 is fixed. (b) A4 is new residual R25 (the `Active`
     entitlement predicate is checked in the route only; one racing Add or create can land;
     S5 moves it into the transactions). (c) A6: the squat eviction also deletes the
     envelopes queued for the evicted id (both drivers; Reference lock order gains
     `e2ee_queue`). (d) A7: `removed_reasons` is the submit route's view, advisory only
     (1.1, 1.3, 2.5 (d), 3.1, 6.1, 10).
179. DECISION (W2 fix), lane F2 [C1, decision 2]: no silent re-seat of a removed user. A
     seat PUT whose list names a user (other than the signer) whom the stored list also
     names and whose seat row is released is refused 400 `SeatListNamesRemovedUsers {
     users }` (new `ErrorType`, sorted ids, all status-mapping files), writing and claiming
     nothing. No `release_reason` field was added (deviation from the addendum): every list
     write reconciles the seat rows to the list, so such a row can only have been released
     by the server-forced primitive. Checked by the driver's planner after 4.3 step 4 (N3
     and the byte-identical re-PUT still answer success) and before 5b, the growth flag
     and the claims; and first by the route's validator, after its retry return and before
     the step 5 eligibility rules (so a user who has not rejoined gets the same answer).
     A voluntary leave and rejoin is refused the same way (fail closed); the owner's own
     unseat and a later re-add is not; the signer is never reported; protect never answers
     it. W3 (`_seat_list_sign`) and W4 MUST map it: never re-send the refused bytes;
     re-sign the same next version without those users; re-add only through the growth
     dialog; the frontend `ErrorType` cast (4.3, 4.9, 6.2, 6.3, 7.2, 7.6, 9.2).
180. DECISION (W2 fix), lane F2 [C4, C7, C8, C9]: (a) C4: `Server::delete` and the
     ownership-transfer refusal walk the union of `server.channels` and the channel ids of
     the server's entitlements (`fetch_entitled_channel_ids`, a projection); R20's orphan
     case is closed for every channel protect can flag. (b) C7: the delete cascade deletes
     every Text group row of the channel, open or closed, with its commits and join intents
     (expired and released seat sweeps are a followup). (c) C8: a server delete that fails
     part way leaves the cleaned channels protected with no entitlement, list or group
     (fail closed); retry the delete (R20). (d) C9: the seat release reads only
     `channel_id` through projections and writes with `update_many`, so a seat or group row
     with an undecodable field still releases; 6.3's "undecodable seat row blocks kicks,
     bans and joins" is stale and replaced (a row whose `channel_id` is not a string still
     fails closed) (1.3, 6.3, 7.4, 7.5).
181. DECISION (W2 fix), lane F3 [C3, C5, C6, C11]: (a) C3: `Member::remove_with_outcome`
     returns `RemovalOutcome::{Removed, ReleasePending(error)}` (`remove` keeps its
     signature); the kick records its audit entry and evicts, and the leave evicts, BEFORE
     either returns a kept release error, while a first-release failure on kick or leave
     still returns at once (nothing happened); the ban keeps any removal or release
     error, records its audit entry once, evicts, then returns them and skips the purge
     until the retry. Upstream's source-text
     pins in `ban_create.rs` and `member_remove.rs` amended minimally. (b) C5: a database at
     revision 74 without `server_audit_log` panics loudly before revision 75, naming the
     dev-database trap and the fix (reset to 72). (c) C6: `User::delete` runs a second
     release after `clear_memberships`, fail closed. (d) C11: crond's Sentry report of a
     skipped account carries the account id and the step; the hourly retry never escalates
     (2.7, 6.3).
182. DECISION (W2 fix), lane F4 [B1, B8]: a thread is judged by its parent everywhere. (a)
     The DB floor `validate_protected_insert(channel, parent)`: a Thread is judged on its
     parent's flag (no parent read: refuse; parent `NotFound`: unprotected; any other read
     error: refuse; Reference under the `channels` lock, Mongo a parent fetch). (b) Every
     route judges the permission target: forward (source and destination), the four
     interaction paths (`ensure_interactions_allowed_in`), the two modal routes (added by
     the orchestrator after their `SendMessage` check), pin and unpin system messages,
     events import, calendar events, scheduled messages, roll, poll, softres, and the
     fetch, query and search reads plus the safety snapshot. (c) `create_thread`'s
     clean-up after a refused hold is `delete_refused_thread`: Sentry (ids only) on every
     failure and one retry; if both fail it returns the delete error and the row stays,
     the only way such a thread can exist. B8: stale `location` comments fixed (2.5, 2.6,
     7.3, 7.4, 7.5).
183. DECISION (W2 fix), lane F4 [B2, B3, C10]: (a) B2: creating a calendar event on a
     protected channel (or a thread under one) and moving an event to one are refused
     `ChannelProtected`, after `require_event_channel_view` (decision 18). (b) B3 and C10:
     a report of a message whose channel (or thread parent) is gone files WITHOUT the
     server-side copy (it failed with 404 before); other read errors fail closed;
     `create_system`'s missing-channel skip gains its test (7.4, 7.5).
184. DECISION (W2 fix), audit lens B, documented behavior [B4, B5, B6, B7, B9]: (a) B4: a
     crosspost skips a protected follower but never reaps the follow or its webhook. (b)
     B5: a transfer refused with `ChannelProtected` burns the MFA ticket (the request
     guard claims it), as `NotOwner` always did. (c) B6: voice join checks `Connect` before
     reading the voice shape, then answers `ChannelProtected` for a protected channel, then
     `NotAVoiceChannel`; a caller without `Connect` on a non-voice channel now gets
     `MissingPermission` (upstream answered `NotAVoiceChannel` first). (d) B7: a stray
     stays pinnable and unpinnable, with no system message; the pinned listing drops it.
     (e) B9: the scheduled-message refusal follows the payload permission checks
     (masquerade, colour, embeds, files, interactions), which do not depend on the flag
     (7.4).
185. DECISION (W2 fix), from W4 (2026-10-24, plan D24): `_seat_list_verify` can answer
     `SeatListBehind` (a list of an older group generation than the held state); the
     bridge keeps its held state and the shield is `resecuring` (9.1 step 7 and a new 9.2
     row), never `unverified`. 4.9's and 8.4's "`_seat_list_sign` only" wording is
     corrected. Recorded from the W4 plan; the native side is W3's and is not verified in
     this tree (4.9, 8.4, 9.1, 9.2).
186. W2 fix-round index maintenance: #141, #142, #144, #146, #148, #168, #169, #173 and
     #175 annotated in place; 1.1 gains the R24 HOLD; 1.3 gains R24 and R25, R20 is
     narrowed and R22 marked fixed; 10 gains the fix-round S2 items.

Added in S2-W0 (the S2 document and vectors lane; contract `protected-s2-W0-addendum.md`,
base `be915a8d`, plan `protected-s2-membership-plan.md`, approved 2026-10-25). The contract
said the index ran to 180; it runs to 186 (the W2 fix round), so S2 starts at #187. Points
where the plan, the contract and the code disagree are #210.

187. DECISION (S2-W0): S2 is added to this contract as marked text ("DECISION (S2-W0)", "S2
     replaces", "[S2b]"); the S2 vectors use their own `tv2:` marker, because the S1 checker
     freezes every `tv:` block against the S1 baseline and refuses unknown `tv:` names
     (header, 5.8, 13).
188. DECISION (S2-W0), S2-D1 to S2-D6: six new context literals, `sloga-seat-list-v2`,
     `sloga-text-group-v2`, `sloga-channel-authority-v1`, `sloga-text-commit-ad-v2`,
     `sloga-text-join-v1` and `sloga-owner-succession-v1`; no S1 literal renamed; the v1
     builders and parsers stay for flag-off and dev data (0.4).
189. DECISION (S2-W0), S2-D1 (plan audit PA-18; S4-PA-7, S4-PA-8): the v2 seat-list body is
     the nine v1 lines under a new context line and `v:2`, plus `authority`, `history`,
     `history_boundary`, `pre_history` and `group_salt` (14 lines; at most 3161 bytes).
     Anti-rollback for every new line on both sides: salt and boundary immutable;
     `pre_history` one-way, with `kept` to `wiped` only on S4's wipe route or a protect
     genesis (so never in S2, where the boundary stays empty), and `wiped` refused with an
     empty boundary and before S4's flag; `history` free, hidden to visible being growth;
     the v1 predecessor rule and `history:hidden` on the first v2 list; v1 after v2 refused
     (`SeatListRollback`). Emitted and accepted only while `formats_v2` is on; with it on,
     protect takes a v2 genesis only (2.4, 4.1, 4.1.1, 4.3, 4.4.1, 4.9). Amended by #218
     (the flag governs only entry into v2) and #222 (any salt over v1).
190. DECISION (S2-W0), S2-D1b (O-20; closes R24):
     `text_group_id_v2 = hex(SHA-256(field("sloga-text-group-v2") || field(channel_id) || u64_be(g) || field(salt)))`
     over 91 bytes, the salt being the signed list's `group_salt`. A group's derivation is
     fixed by the list format the channel holds when it is created; a channel moving from v1
     to v2 with an open v1-id group needs a successor (dev data only). The B47 eviction
     tests the v2 id of its own (channel, generation). Generation cap 65535 (1.1, 1.3, 3.1,
     3.1.1, 5.8). Amended by #217 (salt source of the eviction), #218 and #223 (the v1-id
     group is superseded).
191. DECISION (S2-W0), S2-D2 (RR#S2-2b): the channel authority (12 lines, at most 3072
     bytes, largest valid 2786; 13 lines and 2836 since #215) and its rules. Format rules on
     both sides; the server checks structure, version + 1, `prev` and a signature by the
     PUT's signer device listed in `owner_devices`; native accepts a new authority only from
     the pin, a held `owner_devices` entry or a same-user-confirmed signer, at a higher
     version (`prev` checked only for a contiguous version). S2a gives effect to
     `owner_devices` only; `delegates` and `successors` are parsed, validated and carried
     with no effect. New residual R27 (1.3, 2.4, 4.3, 4.4.1, 4.10). Amended by #215
     (`signer_device_id`, distinct keys, named-entry eligibility), #216 (R27 rewritten,
     detection), #225 and #227.
192. DECISION (S2-W0), S2-D5 [S2b]: the succession statement, format only (11 lines, at most
     1024 bytes, largest valid 429, signed by the successor's device); S2a never emits,
     appends or walks it (3.12.1, 4.11).
193. DECISION (S2-W0), S2-D3, S2-D8: AD v2 is the v1 layout under the v2 context, then
     `field(authority) || field(authority signature)` (both empty when the list names none).
     The exact worst case is 14062 bytes (14112 since #215) (the plan's "<= ~14350" put the
     authority at its parse limit). Every write that changes an AD input refuses a result
     over 16383 bytes (`FailedValidation`), a backstop no valid input reaches. The S2
     vectors (5.8) were computed by two independent programs and agree byte for byte
     (3.12.1, 3.12.3, 5.8, 13). Amended by #215 (every S2 vector recomputed by both
     programs).
194. DECISION (S2-W0), S2-D6 (plan audit PA-12; closes R21): the Text join payload
     `sloga-text-join-v1` (9 lines, including `channel_id`, `generation` and `issued_at`),
     required on Text intents while `formats_v2` is on. Carriers: `DataMlsJoinIntent`,
     `MlsJoinIntent`, `EventV1::MlsJoinRequested`, `MlsRejoinIntentInfo`,
     `MlsEnvelopeRejoinIntent`, `join_requests` and the native wire structs. Native picks
     the payload by the carrier and accepts the S1 payload only while it holds a v1 list;
     the `issued_at` rule is staging-only (#214) (1.3, 3.12.3, 3.13). Amended by #218 (keyed
     on the channel's list format) and #219 (rollout).
195. DECISION (S2-W0), S2-D7 (RR#S2-4): `removed_reasons` gains `pending_device` and [S2b]
     `idle` (code enum `MlsRemovalReason`). The planner priority CHANGES from B48's
     `pending_removal > off_list > revoked > own_user > rejoin` to
     `pending_removal > rejoin > own_user > pending_device > revoked > idle > off_list`:
     memory now follows a `pending_removal` label, and a label native can check must not be
     hidden by one it cannot. The route-time-view caveat (#178) stays (REPLACED by #222: the
     labels are stamped inside the transaction); a label can only add memory, never widen
     what a client accepts (1.3 R8, 6.1). Amended by #219 (`Unknown` catch-all) and #222.
196. DECISION (S2-W0), S2-D17a to S2-D17c (plan audit PA-4, PA-13): Remove rule 3a (any
     committer removes a pending device, never the signer's); Add-clears-pending (one commit
     removes every pending device and user and then adds; a partial clear stays refused);
     the added-identity lookup and Mongo claim inside the commit transaction; the cap counts
     (route, transaction and native `_admit`) exclude pending and identity-less devices
     (CORRECTED by #212: only the join-intent route excludes, and only pending devices); a
     pending device entry clears when the device leaves (1.3 R23, 2.5, 3.12.2, 6.1, 6.2,
     7.3).
197. DECISION (S2-W0), S2-D15, S2-D17d (plan audit PA-3, PA-5; RR#S2-1, RR#S2-3): the
     release primitives never queue the list signer's user or device and set
     `MlsGroup.signer_lost` instead. While it is set, sends (and Adds other than the signer
     user's) answer `owner_device_lost`, the lost device leaves the cap count (CORRECTED by
     #212: it still counts), the replacement device is recovery-gated, and a signer-USER
     device may create the recovery successor. It clears in the seat-list write when another
     device signs a list carrying a higher authority that omits the lost device, which then
     becomes a pending device. New residual R28 (1.3, 2.5, 4.3, 6.1, 6.3, 7.3, 7.6, 9.2).
     Amended by #212, #213 (copied into successors; widened recovery condition; dialog
     first), #222 (only `device_revoked` stored; typed refusal; signer read inside the
     transaction) and #224 (the lost device is queued only if it is a member).
198. DECISION (S2-W0), S2-D22, S2-D27 (plan audit PA-2; RR#S2-2, RR#S2-2a, RR#S2-8): ONE
     protected-device definition on both sides, the newest stored (server) or adopted
     (native) list's signer device; `owner_devices` grants signing eligibility only;
     adopting such a list moves the pin (new source `owner_device`); W3's
     `Step6Input.owner_device` contract becomes "the newest adopted list's signer device";
     recovery through `_seat_list_sign(recovery: true)` behind "Take over signing #channel
     on this device", which members confirm with the S1 same-user dialog. R12 updated (1.3,
     3.12.3, 4.4.1, 4.5, 4.7, 4.8, 4.9, 6.3, 8.2, 8.3). Amended by #213 and #215.
199. DECISION (S2-W0), S2-D7 (RR#S2-4), rewriting W3 D26: forced-removal memory is recorded
     when (1) the user is on the newest list, (2) its last leaf is removed, and a removed
     device of that user carries a `pending_removal`, missing or unknown label (a checkable
     label native finds false counts as unknown), even when a rejoin intent verifies; there
     is no memory for a `rejoin` or `own_user` native verified itself, nor for
     `pending_device`, `revoked` or `idle`. This follows the plan over the contract's "(1)
     to (4) otherwise unchanged" (#210 (b)) (1.3 R8, 6.2). Amended by #219 (an `Unknown`
     label counts as unknown).
200. DECISION (S2-W0), S2-D17a (closes R23 with #196): native may stage a Remove of a device
     the bridge reports in `pending_device_removals` (a new `_remove` argument). Native
     verifies only that the target is a current leaf, not this device and not the rule-g
     device; the claim only ever removes (the worst case is a hostile DS evicting a live
     device, which rejoins). Revoked-only Removes outside the pending list stay unstaged
     (6.2, 8.3).
201. DECISION (S2-W0), S2-D9 to S2-D14, S2-D16 (O-4): the reconciler. One access predicate
     shared with `GET .../seats`; the per-channel `seated_at` CAS release with cause
     `AccessLost` and the 14-day cooldown; the eight hook routes with the kept-result shape;
     the post-claim recheck on the seat PUT and protect; the crond sweep, independent of
     both flags and of the entitlement state, which is also the revocation repair path;
     regaining access never re-seats. 6.4 replaced (1.1, 2.3, 6.3, 6.4). Amended by #222
     (the signer user is skipped).
202. DECISION (S2-W0), S2-D13 (as amended, plan audit PA-3), S2-D17a, S2-D17c (RR#S2-9): a
     device revocation runs the pending pass, the identity delete, then the pending pass
     again; a failure fails the route closed; the sweep repairs identities bound to a dead
     or superseded session; suspension, disable and scheduled deletion keep the seat while
     every leaf goes. R17 replaced (1.3, 6.3). Amended by #219 (the hook runs only while
     `formats_v2` is on) and #222.
203. DECISION (S2-W0), S2-D28 to S2-D32 (O-12, O-16): async Text join (`join_requests`, 24 h
     windows, re-broadcast backoff, never red on silence); stored Welcomes
     (`MlsCommit.welcome`, never in a commit fetch; the DEPTH exemption) and
     `GET /mls/groups/:id/welcome` with unknown-group parity; the catch-up pager; native
     `CatchUpLeafUnresolvable`; the recovery gate (available plus `allows_text_traffic`) for
     a rejoin, a `rejoin_readd` re-Add and its claim, the successor of an existing group and
     the `signer_lost` replacement. R5 closed, R9 updated, 7.2's "no Welcome refetch"
     replaced (1.3, 2.5, 6.1, 6.3, 7.1, 7.2, 8.4, 9.1). Amended by #213, #214 and #220.
204. DECISION (S2-W0), S2-D33 (plan audit PA-7): generation cap 65535 on both sides;
     `as_of_generation` in `GET .../seats`; the successor rate limit
     `successor_rate_per_day` (10 per 24 h, `InSlowmode`), with the forcing committer
     reported to the owner. Plan sections 6 and 7 tag `as_of_generation`, the generation
     cap, `successor_rate_per_day` and `_seat_list_verify(as_of_generation)` [b], but S2-D33
     moved to [a] (PA-7), so they are S2a here (#210 (f)) (2.5, 3.1, 6.1, 6.3, 7.1, 7.2,
     8.3).
205. DECISION (S2-W0), S2-D18 to S2-D21 (O-2, O-3; plan audit PA-10, PA-21, PA-22; RR#S2-7):
     `ProtectedChannelChanged { id, scope }` on the channel topic; the removal duty and its
     10-minute escalation, with no clearing on a timer; `RemovalReasonRequired` for every
     kick and ban in a server with a protected channel and every seat PUT that releases
     someone (a header, checked after the byte-identical return); the audit actions
     `ProtectedSeatsUpdate` and `ProtectedSeatRelease`; an unused seat frees at once
     (`keys_received_at`, `DeviceNeverJoined`, the pre-S2 fallback through `member_added`).
     New residual R26 (1.3, 2.3, 4.3, 6.3, 7.5, 7.6, 9.2). Amended by #221 (audit
     visibility).
206. DECISION (S2-W0), plan sections 5 and 6: the S2 data model (`ChannelSeat.release_cause`
     and `keys_received_at`, `SeatList.authority`, `MlsGroup.pending_device_removals`,
     `signer_lost` and `rejoin_readd`, `MlsCommit.welcome`, `MlsJoinIntent.generation` and
     `issued_at`); the indexes-only migration block (`<= 78` / 79 in the steward's chain of
     2026-11-02, 2.7; index names chosen here); the config keys `formats_v2`,
     `reconcile_sweep_secs`, `text_rejoin_window_secs` and `successor_rate_per_day`; the
     route table; `formats_v2` in the root advert (not in the plan, #210 (h)); the Welcome
     route's response shape; the errors `RemovalReasonRequired` and [S2b]
     `ProtectedHandoverRequired`, and the `owner_device_lost` reason (2.3, 2.4, 2.5, 2.7,
     7.1, 7.2, 7.6). Amended by #216, #218, #221 and #222.
207. DECISION (S2-W0), plan section 7: the native surface. `mls_text_authorities`; widening
     the pin-source and generation CHECKs (still narrow at W3a `da03abc`; `owner_device` was
     not in W3 D26's list); the command changes (`_seat_list_sign` format, authority and
     recovery; NEW `e2ee_text_authority_sign`; `_seat_list_verify(as_of_generation)`; the
     Text join payload in `_join` and `_admit`; `_remove(pending_device_targets)`; reasons
     and `CatchUpLeafUnresolvable` in `_process`; the recovery create); `SeatListRejection`
     gains `immutable_changed` and `authority_invalid`; `SeatListRollback` on the AD path
     (8.2, 8.3, 8.4).
208. DECISION (S2-W0), S2-D35 to S2-D44: the `capacity` shield state (after `not_seated`,
     before step 6, only from the bridge's recorded join refusal); step 6d replaced (silence
     is never red); the re-securing policy with escalation, red only for verification
     failures; S2a keeps the disabled composer; the new copy (owner device lost, account
     unavailable, reason required, the capacity screen, the successor rate limit, removal
     waiting, the account-deletion warning, role-editor copy); the owner seat UI, the reason
     prompt, the owner-change review, the server settings page and stoat.js typing (9.1,
     9.2).
209. S2-W0 residual maintenance: R5, R8, R9, R11, R12, R13, R16, R17, R21, R23 and R24
     annotated; R21, R23 and R24 closed while `formats_v2` is on (R5 closed in S2a); new
     R26, R27 and R28 (the plan's S2-R1, S2-R3 and S2-R4; S2-R2 belongs to S2b and is
     written when S2b lands); section 10 rewritten: S2a specified, the S2b list kept, the
     deferrals named (1.3, 10). Amended by #216 (R27 rewritten), #219 (R23 open until the
     flag flip) and #222 (R24's remains).
210. OPEN for the S2-W0 audit (each also written where it applies). (a) Numbering: the
     contract said the index ran to 180; it ran to 186, so S2 starts at #187 (resolved;
     recorded). (b) Forced-removal memory: plan S2-D7 ("ONLY `pending_removal`") against the
     contract's "local rules (1) to (4) otherwise unchanged". This document follows the plan
     (6.2), because D26's rules (3) and (4) would record memory for a revoked single-device
     user removed under `pending_device`. (c) `signer_lost.cause = account_unavailable`: the
     pinned `add_pending_device_removal(user_id, device_id, now)` has no cause, and the plan
     leaves `accounts/model.rs` untouched, so the primitive cannot tell a suspension from a
     logout. Recommended: `GET .../text_group` derives `account_unavailable` at read time
     from the signer user's account flags, and only `device_revoked` is stored; the
     alternative is a cause parameter (a change to the pinned signature). The S2-W1 addendum
     decides. (d) A channel whose first v2 list replaces a v1 list while a v1-id group is
     open needs an owner-created successor (3.1.1); accepting both derivations was rejected
     (dev data only). (e) Server-side authority eligibility: RR#S2-2b says "the server
     likewise". The server here checks structure, version + 1, `prev` and the signer
     device's listing and signature, and leaves eligibility (the pin or a held
     `owner_devices` entry) to members, because it must accept the same-user recovery list
     from a device no held authority lists. A tighter rule (an unlisted signer only while
     `signer_lost` is set, say) would block an owner whose old device is dead but not
     revoked. (f) Plan sections 6 and 7 tag `as_of_generation`, the generation cap,
     `successor_rate_per_day` and `_seat_list_verify(as_of_generation)` [b] while S2-D33 is
     [a]; treated as S2a. (g) The plan's "B47's Call-branch refusal recomputes v2 ids for g
     <= current_generation + 2": the landed B47 (`4206add3`) is a Text-side eviction that
     tests one (channel, generation), with no Call-side refusal and no loop; 3.1.1 applies
     the v2 derivation to that one test. Confirm nothing else was meant. (h) `formats_v2` in
     the root advert and a format argument to `_seat_list_sign` are not in the plan; native
     needs them because it cannot read the server's configuration. (i) "Native refuses a
     rejoin intent whose `issued_at` is older than the Add it observed" compares the
     joiner's clock with this device's local record of the Add. On the commit path a refusal
     is the POISONED path, so clock skew could poison a group under an honest server. S2-W3
     must define the comparison and its tolerance, or the audit should confine the rule to
     `_remove` (staging) rather than step 6. **Fix round:** (c) CLOSED by #222 (only
     `device_revoked` is stored; `account_unavailable` is derived at read time); (i)
     RESOLVED by #214 (staging-only). **Planner rulings agreed by the wave audit:** (b)
     RESOLVED: follow the plan; forced-removal memory only for `pending_removal` labels
     (missing and unknown included), 6.2. (d) RESOLVED: on the switch to v2 the v1-id group
     is superseded by an owner-created successor (superseded, not poisoned, #223); no dual
     derivation. (e) RESOLVED: the server accepts a recovery list from a registered,
     session-bound device of the server-owner user without authority eligibility, and
     members decide through the same-user dialog (the S1 4.7 exposure, noted). (f) RESOLVED:
     `as_of_generation`, the 65535 cap and `successor_rate_per_day` are S2a. (g) RESOLVED:
     no "g <= current_generation + 2" bound; B47 as landed is a Text-side eviction, and with
     v2 ids a non-viewer cannot compute ids. (h) RESOLVED: `formats_v2` in the root advert
     and a `format` argument to `_seat_list_sign` are accepted. (a) stays as recorded.
211. S2-W0 index maintenance: S1 entries that S2 extends or replaces are left as written and
     are superseded by: #14 and #41 (the generation cap) by #204; #33 (no new events) by
     #205; #43 (owner device loss freezes) by #197 and #198; #147 (R17) by #202; #168 (R21)
     by #194; #169 (B48 reasons and the D26 memory rule) by #195 and #199; #170 (no Welcome
     refetch) by #203; #171 (R23) by #196 and #200; #172 (`v:2` owned by S2) by #189; #178
     (R24) by #190.

Added in the S2-W0 fix round (wave audit PASS WITH FIXES, 2026-10-26; items HIGH 1 to 3,
MEDIUM 4 to 10, LOW L1 to L7 and the NITs).

212. DECISION (S2-W0 fix), HIGH 1: the device cap. The commit transaction, native `_admit`
     and every receiver count EVERY post-commit leaf of the user, with no exclusion
     (receivers cannot see `signer_lost` or the server's pending lists; W3 `checks.rs` step
     6 (h) at `da03abc`); an exclusion there would let the DS sequence an Add that members
     refuse. The join-intent route alone excludes devices in `pending_device_removals`
     (Add-clears-pending removes them in the same commit). While `signer_lost` is set and
     the replacement Add would exceed the cap, recovery goes through the signer-user
     successor `g + 1`. Corrects #196 and #197 (1.3 R23, 3.12.3, 6.1, 6.2, 6.3, 8.3, 11).
213. DECISION (S2-W0 fix), HIGH 2: `signer_lost` cannot wedge. (a) It is copied into every
     successor created while it is set; only the 4.3 step-7 seat-list write clears it. (b)
     The recovery exception (Text create, join intent, KeyPackage claim) also holds when the
     newest stored list's signer device has no registered identity, a fact the server
     derives itself. (c) The native "Take over signing" dialog runs in
     `_seat_list_sign(recovery: true)` BEFORE the successor create (exempt from
     `SignerLeafMissing`, like genesis). A replacement device that dies between the create
     and the PUT strands nothing (2.5, 4.9, 6.1, 6.3, 8.3, 11).
214. DECISION (S2-W0 fix), HIGH 3: the rejoin-intent `issued_at` rule is deleted from the
     receiver commit path (3.12.3), where a refusal is the poisoned path and clock skew
     could poison a group under an honest server; it is STAGING-only: this device does not
     stage an eviction or a re-Add citing an intent older than its local record of that
     device's latest Add (6.2 `_remove` and `_admit`). It narrows R14 for staging only.
     Resolves #210 (i) (3.12.3, 6.2, 8.3, 11).
215. DECISION (S2-W0 fix), MEDIUM 4: the authority gains a `signer_device_id:` line (13
     lines; still a free format bump) and refuses a duplicate identity key in
     `owner_devices`; eligibility is judged on the named signer entry only, whose key must
     verify (no other key is tried), so an authority listing {pinned D1, X} signed by X is
     refused. Every S2 vector was recomputed by both programs: the authority, the seat list
     v2 (its `authority:` hash), AD v2 (1744 bytes) and the worst case (authority 2836
     bytes, AD 14112 bytes; the construction now uses two extra seeds for distinct keys).
     The group ids and the Text join vector are unchanged (3.12.1, 4.3, 4.4.1, 4.10, 5.8,
     11).
216. DECISION (S2-W0 fix), MEDIUM 5: R27 is rewritten (a thief with a listed owner device
     and a live session can seat attackers with no member dialog, and can sign an authority
     dropping the owner's other devices so the owner's recovery list looks like the thief's
     to members; a revoked listed non-signer device stays eligible in members' natives until
     the owner re-signs; an honest server blocks it at the directory, a hostile one does
     not). S2a detection: `GET .../seats` reports `revoked_owner_devices` to the owner,
     whose UI prompts "Re-sign your signing devices"; owner-user devices alert when a held
     authority drops this device and note when another owner device changes it (1.3, 4.4.1
     rule 9, 7.2, 9.2).
217. DECISION (S2-W0 fix), MEDIUM 6: the B47 squat eviction's v2 derivation takes the salt
     from the channel's stored seat-list row, read inside the create transaction;
     `is_derived_text_group_id(group)` derives from group fields only today and cannot
     compute a v2 id. Test: a viewer's Call squat at a v2 id is evicted (control: the v1
     derivation in the database layer) (3.1.1, 11).
218. DECISION (S2-W0 fix), MEDIUM 7: `formats_v2` governs only ENTRY into v2 (a new v2
     genesis, a v1-to-v2 upgrade); a channel already on v2 keeps working whatever the flag
     says (seat PUTs including removal-only ones, commits, successors, the Text join
     payload, v2 ids). The format-dependent rules are keyed on the channel's list format,
     not the flag. Flag-off rows added to the 7.1 table (1.1, 1.3 R21 R24, 2.5, 3.1.1, 3.13,
     4.1.1, 4.3 step 1, 7.1, 7.2, 11).
219. DECISION (S2-W0 fix), MEDIUM 8: "S1 desktops keep working until the flag flips" was
     false and is corrected: (a) the revocation hook (both pending passes and `signer_lost`)
     and the sweep's revocation repair run only while `formats_v2` is on, so R23 stays open
     until the flip; (b) `MlsRemovalReason` gains `#[serde(other)] Unknown` on the server
     (database model and v0) and in the native wire type, and native treats an unknown value
     as `pending_removal` for memory. Landing constraint: the native catch-all ships on
     every protected desktop before the flip; the server catch-all lands with S2-W1 (1.3 R17
     R23, 2.5, 3.13, 6.1, 6.2, 6.3, 7.1, 8.4, 11).
220. DECISION (S2-W0 fix), MEDIUM 9: gating tiers aligned with S5 plan section 7. A new
     seat: the growth flag and `allows_new_seats()`. A new device of a seated member (join
     intent, KeyPackage claim, Add) and a first Text group create: the growth flag and
     `allows_text_traffic()`. Recovery: the available gate and `allows_text_traffic()`, no
     growth flag (6.1, 6.3 "Recovery gates", 7.1).
221. DECISION (S2-W0 fix), MEDIUM 10: `servers/audit_log_fetch.rs` returns
     `ProtectedSeatsUpdate` and `ProtectedSeatRelease` entries only to readers with
     ViewChannel on the entry's channel, so a hidden channel and its seat holders never leak
     through the audit log. Test with a ViewAuditLog holder who cannot view the channel.
     (This route is not in the plan's file-overlap table: an S2-W2 lane must own it.) (6.3,
     7.2, 7.5, 11).
222. DECISION (S2-W0 fix), LOW L1 to L7: (L1) R24's remains are listed (a viewer learns the
     generation count), and `GET .../text_group` serves `pending_device_removals`,
     `signer_lost` and `join_requests` to SEATED callers only; (L2) only
     `signer_lost.cause = device_revoked` is stored ([S2b] `user_removed`),
     `account_unavailable` is derived at read time from the account flags, closing #210 (c);
     (L3) any salt is accepted when the stored or held list is v1; (L4) `removed_reasons`
     are stamped inside the commit transaction, replacing #178's route-time view for them;
     (L5) the reconciler never releases the current list signer user; (L6) the revocation
     pass reads the signer inside its claimed transaction, and while `signer_lost` is set a
     list from another device without a qualifying authority is refused
     `ProtectedChannelResecuring { reason: "owner_device_lost" }`; (L7) native
     `_seat_list_sign` refuses `format: 1` while it holds a v2 list (1.3, 2.5, 4.3, 4.4.1,
     4.9, 6.1, 6.3, 7.2, 11).
223. S2-W0 fix-round maintenance and rulings: the S1 text at 2.5 commit-transaction step 2
     ("Adds refused while non-empty"), 3.12.3 "Welcome during a pending unseat" and the 6.1
     "Commit with `added`" row is marked "S2 replaces" (Add-clears-pending); ruling on #210
     (d): members that adopt the first v2 list over v1 treat the v1-id group as SUPERSEDED,
     never poisoned; R24's "(flag off, dev data)" reworded; amendment notes added to #189 to
     #191, #193 to #199, #201 to #203, #205, #206, #209 and #210 (2.5, 3.1.1, 3.12.3, 6.1).

Added in the S2-W0 second fix round (targeted re-review NEEDS CHANGE, 2026-10-26).

224. DECISION (S2-W0 fix 2), HIGH: a recovery successor must not freeze. The 4.3 step-7
     write queues the lost device into `pending_device_removals` ONLY IF it is a current
     member of the open group, otherwise it only clears `signer_lost`. One clearing rule,
     both drivers: drop every pending device entry whose device is not a member, in every
     seat-list write and after every won commit; so every entry names a removable leaf and
     no entry blocks sends for good. Covers the cap-1 owner (`g + 1`) and the D3-dies,
     D4-creates-`g + 2` path (2.5, 4.3, 6.1, 6.3, 11). Amends #197 and #213.
225. DECISION (S2-W0 fix 2), MEDIUM: 4.3 step 3b checks `signer_device_id` = the PUT's
     signer device only for an authority that DIFFERS from the stored one; an unchanged
     authority carried by another listed owner device's list is accepted (matches 4.4.1 rule
     6 and 6.3). Amends #215 (4.3, 11).
226. DECISION (S2-W0 fix 2), MEDIUM: following a successor is recovery. The join intent,
     KeyPackage claim and Add of a device that held a leaf in the predecessor generation
     (found through the channel's closed Text group at generation - 1, which the create's
     `supersedes` named) pass the available gate and `allows_text_traffic()` with no growth
     flag, for recovery, poisoned-epoch and v1-to-v2 successors. A 7.1 flag-off row is
     added. Amends #203 and #220 (6.3, 7.1, 11).
227. DECISION (S2-W0 fix 2), MEDIUM: R27 detection extended: adopting ANY list signed by
     ANOTHER owner device raises a notice on the owner's devices, at least when the seat set
     grows ("Your other device X seated Y"). Amends #216 (1.3 R27, 4.4.1 rule 9, 9.2).
228. DECISION (S2-W0 fix 2), LOW: `GET .../text_group` also reports `signer_lost` to a
     signer-USER caller when the newest list's signer device has no registered identity and
     no flag is stored (derived at read time; the authority-less solo owner and a flag-off
     revocation), so its UI can offer recovery. Server send gating still reads the stored
     flag only (7.2).
229. DECISION (S2-W0 fix 2), LOW: the staging-only `issued_at` rule compares against the
     `issued_at` of the join intent the device's latest Add consumed (the same remote
     clock), never a local time; when this device never saw that intent the rule does not
     apply. Amends #214 (6.2).
230. DECISION (S2-W0 fix 2), LOW: remove-then-admit is two commits in S2a natives
     (`_remove`, then `_admit`; no new argument); the DS accepts one commit or two (6.1,
     6.2).
231. DECISION (S2-W0 fix 2), LOW: `revoked_owner_devices` also reports an `owner_devices`
     entry whose listed key differs from the directory key. Amends #216 (1.3 R27, 7.2, 9.2).
232. DECISION (S2-W0 fix 2), NIT: a recovery list keeps the held list's format; on a v1
     channel the recovery successor has a v1 id and the v2 upgrade is a later ordinary list
     (one successor). Chosen over a v2-id recovery successor (the server verifies a create's
     id against the stored list, which on a v1 channel has no salt) and over "g + 1 then g +
     2" (4.9).
233. DECISION (S2-W1 wave audit F-1): re-seating a seat that is still cooling keeps it
     keys-received (`keys_received_at` kept, or set to the release time when the release
     cooled on the `member_added` fallback alone), so its next release cools 14 days.
     Clearing the stamp let one slot rotate among any number of key-receiving users, each
     second unseat freeing it at once as `DeviceNeverJoined`. A re-seat after a no-cooldown
     release or after the cooldown expired is a new slot use and clears the stamp. Amends
     #205, #206 (2.3).

Added in the S2-W3 native doc pass (desktop `feat/protected-s2-native` `876c034`,
2026-11-12). Each records what the native code does; the code was read, not the notes.

234. DECISION (S2-W3, S3-N0): native decodes envelope v2 (S3 plan 2.3) with no v2 send
     path; `v` is peeked before the strict decode, so outer `encrypted.v` 2 to 255 and
     envelope `v` 3 to 255 are `UnsupportedEnvelopeVersion { v }` (grey, never red); `fk`
     present under outer v1 refuses; every v2 file is reported `failed` / `unsupported`
     with no key, blob id or digest leaving native; the 3.7 signature is unchanged;
     pointer to S9's F1 version table; vectors native-only. Residual: a hostile server can
     grey a message by editing the unauthenticated outer `v` (withholding-equivalent)
     (3.6.1, 3.9, 8.3, 8.4, 9.2, 11).
235. DECISION (S2-W3): the native command and storage surface as built:
     `_process(catch_up_tip)`, `_commit_won(rejoin_intents, removed_reasons)`,
     `_group_create(recovery, supersedes_generation)`, `_seat_list_verify` with
     `as_of_generation` and `authority`, `_authority_sign(owner_devices)`, `owner_notice`
     on verdicts and outcomes, `owner_alert` on the state, `TextDecrypted.files`; verdict
     `ok` needs a group that is active AND not superseded; `TEXT_PROTOCOL = 2` with the
     protocol floor's server half in S4 and client half in S2-W4 (pair landing);
     `issued_at` accepted as an integral float across napi; NEW
     `mls_text_admitted_intents` and `mls_text_owner_alerts`; the CHECK widening detected
     by the stored DDL text, no marker; the add-device split wipes the owner alerts; error
     append order S2, S3, S4, S9 (8.2, 8.3, 8.4).
236. DECISION (S2-W3; W3 wave audit finding 1, re-review items 1 and 3): 4.4.1 as
     built. The native mirror of #225 checks a NEW authority's `signer_device_id` against
     the list signer only at the held list version + 1 (a skipper or a first sight is held
     to the carried authority by signer acceptance instead); a wrong `prev` at the next
     authority version is `authority_invalid`; under a carried authority the chain walk
     keeps or hands over the pin only to its `owner_devices` entries; rule 9 is one notice
     (dropped > changed > seated) and `dropped_this_device` is a stored flag, set in the
     adoption's transaction and cleared when this device is pinned or listed again; the
     sign side refuses what members would refuse (4.9). R27 gains its as-built detection
     and the version-skipping residual (1.3 R27, 4.4.1, 4.9, 8.2, 9.2, 11).
237. DECISION (S2-W3; W3 wave audit findings 2 and 4, re-review item 2; planner ruling
     2026-11-11): #223 as built. One superseded predicate (a recorded successor, or an id
     that is not the held list's derivation) for `_encrypt` and `_state`; decrypt
     unchanged, live in the newest group until the successor is held; the `GET`-path
     upgrade recomputes with the candidate salt after every check and does not catch up,
     leaf-check or record the v1 group; commits drained in a v1-id group under a held v2
     list are judged with the v1 rules, rule g on the AD list's signer only while that
     device is still an owner device; two known exceptions to "never poisoned" are
     recorded; the member recovery order is join, verify, confirm, Welcome (3.1.1, 3.9,
     3.12.3, 4.4, 8.3).
238. DECISION (S2-W3): 6.2 and 6.3 as built. The staging-only `issued_at` record is
     written by `_admit` at stage time from the intent its own Add consumes (no record from
     join-request events or others' Adds), and an equal `issued_at` is allowed;
     `CatchUpLeafUnresolvable` needs a `catch_up_tip` above the commit's epoch and covers
     added leaves only, while an embedded list's revoked or unpinned signer still poisons
     (W3 wave audit item (b), accepted); the Text intent window is 24 h and a 23 h 59 m
     Welcome joins under a simulated clock (O-12 not proven by it) (6.2, 6.3, 8.4, 11).
239. DECISION (S2-W3): release note. An S1 core reopening a store an S2 core opened reads
     an `owner_device` pin and a held v2 list as `StoreCorrupt` and cannot derive a group
     id past generation 63, so rolling back past S2 is unsafe (8.2).

Added in S4-W0 (the S4 document and vectors lane; contract `protected-s4-W0-addendum.md`, base
S2 `977472e5` plus S2's W2 doc round 2, plan `protected-s4-history-plan.md`, approved
2026-10-25). Written as `S4-n` placeholders and renumbered after S2's last entry at the splice.

240. DECISION (S4-W0): S4 is added as marked text ("DECISION (S4-W0)", "S4 replaces", "S4
     extends", "[S4b]"); S4a moves history sharing, protecting an existing channel, the opt-in
     wipe and text tables in key backup out of "Out"; the flag `history_setting` joins
     `formats_v2` for rollout (header, 1.1).
241. DECISION (S4-W0), S4-D1: three new literals, `sloga/text/history/v1`,
     `sloga-text-history-link-v1` and `sloga-text-history-link-sig-v1`; none renamed; the
     store seal label `sloga-text-history-key` is a local constant (0.4).
242. DECISION (S4-W0): the trust model gains the injected-plaintext-at-or-below-B row, the
     link row and the signed-boundary row (1.2).
243. S4-D2b (S4-PA-3, S4-RR-7): R1 and R3 are widened by visible history (an injected or
     compromised current device, or a compromised backup with history keys, reads all visible
     history); mitigations are the marker, the owner copy and [S4b] O-17 (1.3).
244. S4-D10: R4 closed once the backup text section ships, with its remains (1.3).
245. S4-D5 (S4-PA-16): R7 amended; imported rows feed step 9 through the MIN signed
     `observed_at` or the backed-up `first_seen_at` (1.3, 3.9). Amended by #288.
246. S4-D9: R9 amended; a pruned gap fills through the chain when it was visible; a link
     cannot be written once its commit is pruned (1.3).
247. S4-D12: R15 amended; a stray at or below B is truthful pre-protect plaintext and is
     served; a stray above B is dropped as before (1.3).
248. S4-D15, S4-D17 (S4-PA-15): R19's reasoning replaced; the query-level filter and
     empty-page-only paging (1.3, 7.5, 9.5).
249. S4-R1 and S4-R2 written as R29 (ids minted by the server; the 2-minute window; several
     owner-only geneses) and R30 (R11 extends to the history setting, narrowed by the
     two-list visibility rule) (1.3). The fix round adds R31 to R33 (#295, #298,
     #297).
250. DECISION (S4-W0), S4-D14: `Channel.protected_history { boundary, wipe }` with the
     internally tagged `HistoryWipe`; written only by protect, the wipe route and the job;
     informational for clients (2.1).
251. DECISION (S4-W0), S4-D2 (S4-PA-4, S4-PA-5): `MlsCommit.history_visible` from the commit
     AD (v1 counts hidden), never on the wire; `MlsGroup.history_visible_at_create` for the
     bridge (2.5). Amended by #287 (set on every create).
252. DECISION (S4-W0), S4-D6, plan section 5: migration block `<= 80` / `LATEST_REVISION` 81
     (assigned by the steward 2026-11-11) creating `mls_history_links` and the index
     `history_links_by_holder`; the collection's fields, the three driver functions, the
     per-user first-write rule (S4-RR-1), five candidates, the in-transaction caps, the
     never-split paging, retention for the group's lifetime (O-6), the Reference lock place
     (2.7, 2.8). The block also creates `server_legal_holds` (2.9, #292).
253. DECISION (S4-W0), S4-D1 (O-1): the exporter-keyed backward link chain;
     `hist_key(G, e)` with the 3.3 context and its own label, derived at every point an epoch
     key is; removal is MLS's (3.3, 3.14, 3.14.1).
254. DECISION (S4-W0), S4-D4, S4-D5: decrypt with imported keys: the predecessor group row,
     `oldest_held` derived-only, `UnknownEpoch.removed_self`, step 9 unchanged in form (3.9).
     Amended by #288 (timing informational), #290 (membership run) and #291.
255. DECISION (S4-W0) (S4-PA-20): `mls_text_history_keys` with `history_visible` and
     `source`; the seal AAD binding visibility and provenance; fork-checked inserts; `source`
     kept here, not on `mls_text_epoch_keys` (ruled (a); backfill #294) (3.14.2).
256. S4-D1, S4-D2 (S4-PA-4, S4-RR-6): the per-epoch visibility record, visible only when
     the embedded list AND the newest held list say visible, written once at derivation;
     builders never consult the held list (3.14.3). Amended by #287 (both epochs).
257. S4-PA-5, S4-RR-6: holder (G', e') addressing; the bridge at e' = 0 carries the
     creator's newest derived epoch of G; the joiner's v2 derivation check; no bridge into a
     v1-id group (3.14.4).
258. DECISION (S4-W0), S4-D1 (S4-PA-21): the link plaintext JSON (key order; round 1
     carried a `roster`, replaced by `added` and `removed` in #296), the 176-byte AD,
     XChaCha20-Poly1305 with a random nonce, the 9-line signature payload with the writer ids,
     `HistoryLinkWire`; the link size cap (3.14.5; 40 KiB since #300; over-cap links
     refused, #296).
259. DECISION (S4-W0), S4-D1 (S4-PA-2, S4-RR-1): writer duty (the committer through
     `_commit_won`, the successor creator's bridge, every other member after a
     `leaf_index x 2 s` stagger with a native comparison); derived rows only; at most five
     candidates, one per writer user; the contest is loud (carrier revised by #293) (3.14.6).
260. DECISION (S4-W0), S4-D1 (S4-PA-2, S4-PA-16, S4-RR-2): joiner verification in order
     (AEAD and shape, vouching under the holder roster, identity pins with the directory
     retry, the exact roster diff from the commit declarations, key evidence with a probe,
     the hidden stop); MIN `observed_at` over matching candidates; the anchor rule
     (per-candidate refusal, loud stop when none matches) (3.14.7). Amended by #285
     (backtracking), #286 (`roster_diff_mismatch`) and #296 (roster by difference).
261. DECISION (S4-W0), S4-D3, S4-D8, S4-D9: the lazy walk, its stop reasons, the
     one-transaction import (with a `left` row for a bridged predecessor), the floor; what
     history covers; S3 interplay; [S4b] O-17 (3.14.8, 3.14.9). Amended by #285 (staged
     import) and #290 (trigger and resume point).
262. DECISION (S4-W0), S4-D3, S4-D11, S4-D20 (S4-PA-1, S4-RR-3, O-2, O-3, O-9): the
     semantics of `history:`, `history_boundary:` (no future B: the 2-minute sign tolerance,
     `issued_at := max(now, time(B))`, parsers refuse `time(B) > issued_at`) and
     `pre_history:`; the flag-off refusal is `FailedValidation` (4.1.1). Amended by #289
     (`issued_at` with the held value) and #299 (canonical ULIDs).
263. DECISION (S4-W0), S4-D11 to S4-D13, S4-D20 (S4-PA-6, S4-PA-7, S4-PA-9, S4-PA-10): server
     validation: the future-boundary parse rule; the protect probe and `ProtectHistoryMoved`;
     the server's 2-minute clock rule (ruled (e)); the owner-only boundary genesis enforced by
     the server; the wiped genesis from the signed line with `wipe_history` cross-checked and
     the legal hold; the wipe write as `SeatListWriteKind::Wipe` with every other line equal
     (4.3).
264. DECISION (S4-W0), S4-D11, S4-D16 (S4-PA-1): native verify refuses a future boundary on
     both paths; `kept -> wiped` takes effect; the earliest verified `issued_at` per channel
     as `history_time_limit` (4.4.1).
265. DECISION (S4-W0), S4-D13, S4-D20 (S4-PA-10, S4-PA-18, S4-RR-3 to S4-RR-5, O-10): the
     boundary arguments of `_seat_list_sign`; the automatic `ProtectHistoryMoved` retry (at
     most 5, a strictly larger B, no dialog); every signed genesis kept, any match on
     read-back landed; the native wipe dialog and the short-lived wipe consent (4.9).
     Amended by #289 and #299 (consent for version-1 geneses only).
266. DECISION (S4-W0): the 5.9 vectors under the `tv4:` marker, computed by two independent
     programs, byte-identical (5.9, 13).
267. DECISION (S4-W0), S4-D2, S4-D6: the Delivery Service rules of the two history-link
     routes (order, gates, membership, visibility, bridge rules, directory-key signature
     filter), `history_visible` at commit submit and create; both routes in the oracle matrix
     (6.1). Amended by #287 (both commits), #293 (`?contest=true`) and #298.
268. S4-D1, S4-D4, S4-D5: the native rules (derive, build, import, `removed_self`, keys
     never deleted) (6.2). Amended by #285 to #287 and #291.
269. DECISION (S4-W0), S4-D11 to S4-D13, S4-D18 to S4-D21 (S4-PA-19): the flows: protecting
     an existing channel with a client-side preflight, the walk, the writer duty, the later
     wipe, the history setting (6.3).
270. DECISION (S4-W0), S4-D6, S4-D22 (S4-PA-9, S4-PA-17, S4-RR-1, O-15, O-18): the config
     keys, the per-user split (ruled (d)), the legal-hold stub (revised by #292), the
     gates, the root advert, the flag-off rows (7.1).
271. DECISION (S4-W0), S4-D12, S4-D19, S4-D20: the route table; protect with a boundary
     (the four places change together, the flag-write filter dropped); who can protect; the
     wipe route; the history-link routes and the GET shape (7.2).
272. S4-D18 (S4-PA-14, S4-PA-19): the carried-over state table, with S3's attachment
     wording (7.4).
273. DECISION (S4-W0), S4-D15, S4-D19, S4-D21, S4-D22 (S4-PA-9, S4-PA-13, S4-PA-15,
     S4-PA-21): `ProtectedReadView` and `is_servable` in one atomic lane, the query filter,
     the `history_wipes` job, the purge, the audit actions `ChannelProtect` and
     `ChannelHistoryWipe` (requested and done), the cascade (7.5). Amended by #292 and
     #293.
274. S4-D13, S4-D6: errors `ProtectHistoryMoved` and `HistoryLinkExists` (409); no other new
     server variant (7.6).
275. DECISION (S4-W0), S4-D1, S4-D4: the native tables `mls_text_history_keys`,
     `mls_text_membership` (named `mls_text_removed_self` in round 1, widened by #290 and
     #291) and `mls_text_history_state`; no ALTER (8.2). Amended by #294 and #297.
276. DECISION (S4-W0), S4-D7: the command changes, the two new commands with their extended
     arguments (`candidates`; the import steps with commits and a probe), `TextChannelState`
     fields, registration (8.3). Amended by #285, #288, #293 and #296.
277. S4-D7: `HistoryLinkInvalid { group_id, epoch, reason }` with the plan's six reasons;
     `UnknownEpoch.removed_self` (8.4). Amended by #286 (seventh reason, per-candidate) and
     #299 (`future_boundary`).
278. DECISION (S4-W0), S4-D10 (S4-PA-11, S4-PA-12, S4-PA-14, O-7, O-8): the key-backup
     text section: `Option<Value>` with a fallible typed parse, its contents, the
     never-restored set re-derived with S2's and S4's tables, restore as `left`, the 2 MiB
     budget with the drop-whole-section rule, zeroize, the refresh trigger, `RestoreReport`,
     the two replaced `store.rs` tests (8.5). Amended by #294 and #297.
279. S4-D4, S4-D8, S4-D16: the markers and the 9.2 rows (9.2, 9.3).
280. DECISION (S4-W0), S4-D16, S4-D17, S4-D21, S4-D23, S4-D2b: the row policy (the time arm,
     the "Checking..." state, `never`), the divider, paging, the purge, the copy (9.4, 9.5).
281. S4 section 10: S4a specified; S4b kept (O-4, O-17); out of S4 (O-5, O-10, O-11, O-12)
     (10).
282. S4 verification obligations from plan section 6 and the audit-driven list (11).
283. Raised OPEN for the S4-W0 audit and ruled by it (rulings at the end). (a) `source`
     lives on
     `mls_text_history_keys` (an epoch-key row without a history-key row counts as derived),
     although the plan's S4-D5 and section 5 name `mls_text_epoch_keys`; its S4-PA-20 fold
     moved the history key off that table to avoid an ALTER, so this document does the same
     for `source` (3.14.2). (b) The contest event has no carrier in the plan; recommended: a
     client-claimed `contest: true` on the PUT, an `AUDIT` line, a
     `ProtectedChannelChanged { scope: ["history"] }` and an owner notice (3.14.6, 7.5). (c)
     A failed roster diff maps to `roster_identity_mismatch`, because the plan's reason list
     is closed; a `roster_diff_mismatch` value would be clearer (3.14.7). (d) The
     per-writer-user byte budget is the group cap divided by the five slots (13421772 bytes
     by default); the plan states no split (7.1). (e) The server accepts `ulid_time(B)` up to
     2 minutes after its own clock (delta instances' clocks differ); the plan says "not in the
     future" (4.3). (f) `seat_list_version` is defined as the version of the list in the
     commit that created (G, e), informational; the plan gives no semantics (3.14.5,
     3.14.7). (g) The legal-hold stub is a config list of server ids; the plan names no
     storage (7.1). Recorded, not open: the plan's migration expectation `<= 78` / 79 is
     superseded by the steward's `<= 80` / 81; O-7 is taken as S4a because the contract's
     S4b list names only O-4 and O-17. **Rulings (crypto-lens audit, PASS WITH FIXES):** (a)
     kept, with the backfill of #294; (b) REVISED by #293; (c) REJECTED, see #286; (d),
     (e) and (f) kept; (g) REVISED by #292.
284. S4-W0 index maintenance: S2 entries S4 extends, left as written: #189 (the v2 lines;
     S4 gives them effect, 4.1.1), #139 and #155 (stray drop; extended by the read rule,
     7.5), #128 and #134 (N3; amended for the retry loop, 4.9), and the S1 decision that
     protect needs an empty channel (7.2), replaced for a boundary genesis.

Added in the S4-W0 fix round (crypto-lens audit PASS WITH FIXES, 2026-11-11; HIGH F1 to F3,
MEDIUM F4 to F9, LOW F10 to F15).

285. DECISION (S4-W0 fix F1, HIGH): acceptance is recursive with backtracking. A candidate is
     accepted only when its subtree reaches evidence (a probe opens at that or a lower epoch,
     an anchor matches both keys, or the walk ends at `genesis` or `hidden`), depth-first over
     at most five candidates per holder, memoized by (holder, history key); a probe is
     required whenever the bridge's paged history holds a message of that epoch; imports are
     staged and committed only once anchored. The round-1 sentence that an unprobed bottom
     candidate "decrypts nothing that another candidate could" is withdrawn: a forged first
     link two levels above an empty epoch could decide the whole chain (3.14.7, 3.14.8, 8.3,
     11). Superseded by #301 and #302 (the level-by-level search with qualifying probes).
286. DECISION (S4-W0 fix F2, HIGH): every `HistoryLinkInvalid` reason refuses only that
     candidate, each refusal logged loud; the walk stops, with the loud notice, only when no
     candidate of the holder is accepted. Ruling (c) rejected: new native-only reason
     `roster_diff_mismatch` (3.14.7, 8.4, 9.2).
287. DECISION (S4-W0 fix F3, HIGH): a link `W(e)` is built, stored and accepted only when
     BOTH epochs e and e + 1 are visible: native checks both per-epoch records (a bridge, the
     creator's records of (G, e) and (G', 0)); the server PUT checks `history_visible` on
     commits e' and e' - 1 (for e' = 1, `history_visible_at_create`, now set on every create);
     the joiner stops at a hidden commit on either side. The epoch current at a hidden ->
     visible switch is never shared, so "messages sent from now on" is exact (2.5, 3.14.3,
     3.14.4, 3.14.7, 6.1, 11).
288. DECISION (S4-W0 fix F4, planner ruling): a removed-sender time verdict that rests on a
     `history_link` row is informational (`timing_unverified`, the grey "Timing of this message
     can't be verified"), never red; the MIN `observed_at` feeds only that check; derived and
     backup rows keep the red verdict. The tradeoff is stated in R7 (1.3, 3.9, 3.14.7, 8.3,
     9.2, 9.3).
289. DECISION (S4-W0 fix F5): "`issued_at` never decreases" (not an S2 rule) is withdrawn;
     every builder on a channel with a boundary sets `issued_at := max(local_now,
     ulid_time(B), held.issued_at)`; a second list signed on a slow clock is accepted (4.1.1,
     4.9, 11).
290. DECISION (S4-W0 fix F6): the walk runs for ANY missing epoch below `current` not covered
     by `removed_self`, and for epochs of a closed or `left` group above its last held epoch;
     `oldest_held` is the first epoch of the device's current membership run (`joined_epoch`);
     the walk resumes from the lowest held sealed history key, any source (3.9, 3.14.8, 8.2).
291. DECISION (S4-W0 fix F7): `removed_self_epoch` (in `mls_text_membership`) is cleared by
     a Welcome that re-admits the device, and otherwise applies only to epochs above it while
     the group is `left` (3.9, 6.2, 8.2, 11).
292. DECISION (S4-W0 fix F8; ruling (g) revised): the legal-hold stub is the database
     collection `server_legal_holds { _id: server_id, set_at, set_by, note }` (both drivers,
     admin-only writes, `_id` only), created in the S4 migration block and read by the wipe
     route, by protect with `wiped` and before each wipe batch; the config list is dropped
     (2.7, 2.9, 4.3, 7.1, 7.2, 7.5).
293. DECISION (S4-W0 fix F9; ruling (b) revised): `contest` is a query parameter of the PUT,
     not a `HistoryLinkWire` field; the `history` event is limited to one per group per 5
     minutes; the owner notice fires only after the owner's native confirms a signed mismatch
     under its own keys, and names the writer of the mismatching candidate (3.14.6, 6.1, 7.2,
     7.5, 8.3, 9.2).
294. DECISION (S4-W0 fix F10): the `ensure` step backfills a provenance-only
     `mls_text_history_keys` row (`derived`, key NULL) for every existing epoch-key row; a
     restore writes a `backup` provenance row; a missing provenance row is `StoreCorrupt`
     (3.14.2, 8.2, 8.5).
295. S4-W0 fix F11: new residual R31 (a hostile server plus a member of epoch e + 1 can
     forge `roster(e)` through the unsigned declarations; beyond retention a lying writer
     alone); survivors compare as full entries (1.3, 3.14.7).
296. DECISION (S4-W0 fix F12): a link carries `added` and `removed` full entries instead of a
     full roster, so `roster(G, e) = (roster(G', e') - added) + removed` exactly; both programs
     recomputed the 5.9 vectors; the largest commit change is 35379 bytes, and #300 raises the
     cap to 40 KiB so it fits; a link over the cap is refused `too_large` and the owner is told
     (3.14.5, 3.14.7, 5.9, 9.2).
297. DECISION (S4-W0 fix F13): the 8.5 classification: `mls_text_history_state` carried
     (`earliest_issued_at` only), `mls_text_membership` and S2-W3's schema marker never
     restored; `TEXT_TABLES` and `has_text_tables` list S4's three tables; zeroize walks the
     `Value` tree; the budget is `min(2 MiB, cap - headroom - fixed)`; new residual R33 (replay
     dedupe resets on restore) (1.3, 8.2, 8.5).
298. DECISION (S4-W0 fix F14): the server refuses a writer whose `member_added` epoch is
     above e'; new residual R32 (five colluding seated users can fill every slot) (1.3,
     6.1).
299. DECISION (S4-W0 fix F15): the AD is rebuilt from the EXPECTED holder and (G, e), never
     from wire fields; `ulid_time` accepts only uppercase canonical ULIDs whose first character
     is `0` to `7` (server and native); the wipe consent covers version-1 geneses only; the
     anchor at a held pre-S4 row compares the text key and roster only, and no transition
     before S4 has a link; `SeatListRejection.future_boundary` with its 9.2 row (3.14.1,
     3.14.5, 3.14.7, 4.1.1, 4.3, 4.9, 8.4, 9.2).
300. DECISION (planner ruling after the S4-W0 fix round): the history-link size cap is 40 KiB
     (40960 bytes of decoded ciphertext), up from 24 KiB, so the largest link one commit can
     produce (99 leaves removed and 99 added at 100 leaves, 35379 bytes) is storable and a
     legitimate mass seat change never cuts history; the `too_large` refusal and the owner
     notice stay for anything above, which honest traffic cannot reach. 5.9 gains
     `worst_link_within_cap` (35379 <= 40960, asserted by both programs), and
     `link_entries_within_cap` becomes 229 (2.8, 3.14.5, 5.9, 6.1, 7.1, 7.2, 9.2, 11).

Added in the S4-W0 fix round 2 (targeted re-review NEEDS CHANGE, 2026-11-11; HIGH 1 and 2,
MEDIUM 3 and 4, LOW 5 to 8, NIT).

301. DECISION (S4-W0 fix round 2, HIGH 1): evidence by probe. A probe that fails to open is
     no evidence, never a refusal; a probe counts only when its author is not the writer user
     of any candidate carrying the same keys; the bridge supplies up to 3 probes from distinct
     authors; two states with different keys that both have evidence stop the walk
     `conflict` (loud; the owner learns through the contest path); new residual R34 (two
     colluders split writer and probe) (1.3, 3.14.7, 3.14.8, 8.3, 9.2, 11).
302. DECISION (S4-W0 fix round 2, HIGH 2): the joiner's search goes level by level over
     states (holder, carried history key), replacing first-in-stored-order acceptance and the
     (holder, key) memo of #285; a state's roster is the merge of its candidates', the union
     when they disagree (that epoch imported as `history_link_disputed`, its senders
     unverifiable, logged loud); at most five states per holder, a sixth stops `conflict`;
     the work is at most 25 AEAD opens and 25 signature checks per holder (plus at most 3
     probe opens per state), linear in the depth; nothing relies on key commitment, which
     XChaCha20-Poly1305 lacks. R31 and R32 amended (1.3, 3.14.2, 3.14.7, 6.2, 9.2).
303. DECISION (S4-W0 fix round 2, MEDIUM 3): a middle gap is walked from the bottom of the
     held run just above the missing epoch down to the first held epoch below it, which anchors
     it (held 0 to 50 and 100 upward: walk 99 to 51, anchor 50). Amends #290 (3.14.8).
304. DECISION (S4-W0 fix round 2, MEDIUM 4): a walk is one session of import calls that keeps
     asking for pages (at most 200 link rows each) until a level has evidence or a stop is
     reached; at most 2000 holders or 64 MiB of candidate bytes per session, else the loud
     `stopped: "unanchored"`, staged states discarded and retried later (3.14.8, 8.3, 9.2).
305. DECISION (S4-W0 fix round 2, LOW 5): a candidate's `observed_at` is capped at the stored
     commit's `created_at` (it feeds only the grey check); an honest member contests a matching
     candidate whose `observed_at` is more than 5 minutes after its own `first_seen_at`
     (3.14.6, 3.14.7).
306. S4-W0 fix round 2, LOW 6: `hidden` and `genesis` are stop conditions only, never
     evidence (3.14.7).
307. DECISION (S4-W0 fix round 2, LOW 7): the server requires `member_added < e'` for the
     writer of a link held at e' >= 1. Amends #298 (6.1).
308. DECISION (S4-W0 fix round 2, LOW 8): `removed_self_epoch` is r, the epoch the removing
     commit establishes, and the marker applies to `epoch >= r`. Amends #291 (3.9, 8.2).
309. S4-W0 fix round 2, NIT: a change of `history` is followed at once by the switching
     device's self-Update commit, so "messages sent from now on" counts from that commit; a
     recovery successor of a channel dormant past commit retention finds G's `prev_epoch`
     commit pruned and gets no bridge link, and history before it stays only on the devices
     that hold it (3.14.3, 3.14.4, 6.3).

Added in the S4-W2 backend doc pass (2026-11-21; planner rulings of the S4-W1 wave audit's
fix round and of W2, and what the W1 and W2 lanes built).

310. DECISION (planner ruling F1, W1 wave audit H1): with `history_setting` off only what
     would introduce history is refused (a genesis boundary or `wiped`, the wipe write,
     `kept -> wiped`, a new boundary); a seat PUT carrying the stored lines lands, so turning
     the flag off never wedges a channel; the wipe route answers `FeatureDisabled { feature:
     "protected_history" }` (4.1.1, 4.3, 7.1).
311. DECISION (planner ruling F2, W1 wave audit M1 and M2; R2, R3 and L2 of its re-review):
     the history-link refusals are answered before any transaction and only a fitting insert
     claims the holder group; the Mongo-only sums `history_link_bytes` and
     `history_link_user_bytes.<user>`; a failed precheck read falls through to the
     transaction; the cascade deletes links inline; R32 gains group-cap exhaustion (1.3, 2.5,
     2.8, 7.1).
312. DECISION (planner ruling F3, W1 wave audit L1): the wipe deletes are bounded by the
     STORED boundary (`delete_messages_by_ids(channel, B, ids)`); the job never takes a client
     value (7.5).
313. S4-W2 as built: the minimum text protocol (the S4 plan's 2026-11-11 appendix) on
     `join_intent`, Text `groups_create`, an Add in `commits_submit` and `welcome_fetch`,
     `ProtectedClientOutdated { min }` (400), unconditional and client-claimed; rulings
     R-REJOIN (`rejoin_readd` entries keep the consumed intent's `protocol`) and R-WELCOME
     (`MlsCommit.added_protocols`, never served) (2.5, 6.1, 7.2, 7.6, 8.3).
314. DECISION (planner ruling R-WIPEJOB, amended): the `history_wipes` job runs under the
     `history_wipe_leases` lease (2.10; no migration, `count` a lower bound), writes `Done`
     only over `requested`, clears mentions per batch, resets `last_message_id` only while it
     is at or below B, and the channel cascade deletes the lease (2.1, 2.7, 2.10, 7.5). As
     built and ruled ACCEPTED: polls and sheets of wiped rows are deleted, never closed; a
     gone or no-longer-`Requested` channel's lease is deleted, not released; the steps after
     `Done` are best effort; a batch that deletes nothing is a stall (`HISTORY_WIPE_STUCK`),
     handled as a poisoned row. Follow-up (audit F7): a partial index for the job's scan at
     the next migration bump.
315. S4-W2 as built, routes: every route that serves a poll or sheet refuses an unservable
     parent (planner ruling for `softres_lookup`; the bulk fetches), and no broadcast carries
     one (planner ruling R-FANOUT: `publish_sheet_update`, protect's closes); `poll_unvote` and
     `softres_unreserve` refuse with their siblings; the answers that moved; the wipe route's
     answers and the 4.3 steps it skips (its own copy of the route checks, planner fix-round
     decision (a); a `Wipe` arm in `validate()` is a follow-up); the protect hold placement
     and the closes on N3;
     `next_before` on every non-empty page (2.9, 4.3, 6.1, 7.2, 7.4).
316. S4-W2 as built (plan S8-O4): the generic protected push; `from_with_hosts` flags the
     channel copy, uses the logo icon and drops the image; pushd forwards only the message and
     channel ids. Amends #140 and #155 (7.2, 7.5). Amended by the fix round (F6): the source
     also blanks the author name and the channel copy's name, description and icon; the
     author id stays for the mass-mention author-skip.

Added in the S4-W3 native doc pass (2026-11-23; native `feat/protected-s4-native` at
`b688f121`, rulings R-W3-1 to R-W3-35 of the W3 addendum, its wave audit and re-review).
Nothing of S4 is landed or enabled.

317. S4-W3 as built, storage: `mls_text_history_keys` gains `list_version`, `roster` and
     `candidates` with their CHECKs and two seal suffixes; one writer per kind of write puts
     both rows in the caller's transaction; a derive over an identical link import replaces
     it (wave-audit m4); 18 text tables; the add-device split deletes `mls_text_membership`;
     rolling back past S4 is unsafe. CORRECTED: a provenance-only row's `source` is not
     sealed, so relabelling one is not detected (wave-audit m2); a sealed marker is a
     follow-up (3.14.2, 8.2).
318. S4-W3 as built, the record and the builder: the visibility record fails closed to
     hidden and is stored with its list version; the builder needs its own leaf in the
     holder roster and answers `not_derived` for an epoch it does not hold; the committer's
     link is also built on a `duplicate` `_commit_won`, and a build error never fails the
     commit; the contest comparison counts only member-signed candidates (3.14.3, 3.14.6,
     6.2, 8.3).
319. S4-W3 as built, decrypt: a disputed epoch takes the sender leaf from the recorded or
     any candidate roster and never verifies it; the hard time clause is applied to the
     first `derived` or `backup` epoch without the leaf past link-sourced ones, and
     `timing_unverified` is set only when that does not fire (wave-audit m1); `UnknownEpoch`
     always serializes all five fields (1.3 R7, 3.9, 8.4). Amends #288.
320. DECISION (W3 wave audit M2 and its re-review N1 to N5; ruling R-W3-34): the merged
     roster of #302 is replaced by per-candidate roster variants (vouch with the union,
     derive from each variant, prune by probe, collapse, rank by fewest writers against,
     caps of 5 kept and 25 built, sticky after a restore). Also as built: at most 3 probes
     per step (more is an argument error) and the bridge's duty to pick them; the pin rules
     of step 3; `seat_list_version` is log-only; the importer does not check the bound list
     of an epoch 0 (ruling R-W3-30); a session continues below a commit (1.3 R34, 3.14.7,
     3.14.8, 8.3). Amends #301, #302 and #304.
321. S4-W3, residual R31 as it stands, and what must close before `history_setting` is
     turned on: the backup text section carries a disputed epoch's candidate rosters (R31
     (a)); the degrade of an unopenable carried row to a backup without the section (8.5);
     a sealed marker for provenance-only rows (3.14.2); an explicit confirmation token and a
     monotonic clock for the wipe consent (4.9); every device on an S4 build (8.3). Accepted
     as residual: R31 (b) to (d) (1.3).
322. S4-W3 as built, seat-list sign: a `history` input; `pre_history` on a later list (the
     wipe list, identical otherwise, the `authority` line included); a boundary genesis
     seats only the signer natively too; the `issued_at` max rule only under a boundary; the
     S4 argument checks run before the signer rules; the wipe dialog's copy variants; growth
     dialog then wipe dialog; the consent is granted by the commit after the dialog (4.4.1,
     4.9, 8.3, 9.5). Amends #265.
323. S4-W3 as built, key backup: `source` per epoch and the restore mapping (wave-audit
     M1: link provenance is kept, `derived` restores as `backup`, an unknown source is
     skipped alone); `state` on groups; no section when nothing is carried; the ordering;
     `text_skipped`'s two meanings; `BackupBundle.text_truncated`; an unopenable carried row
     fails `backup_create` (ruling R-W3-26); candidate rosters and keyless imports are not
     carried (3.14.2, 8.5). Amends #278.
324. S4-W3 lane W3-BE as built: `MlsCommitInfo.created_at`, integer milliseconds, last,
     always served, optional for old bodies; the native reader refuses a negative value, a
     fraction and a value above `2^53 - 1` (6.1, 8.1, 8.3).
325. S4-W3 as built, the command surface: the `_seat_list_sign` arguments, the two history
     commands (async, their argument errors, 4 sessions in memory), `TEXT_PROTOCOL` stays 2
     (ruling R-W3-15) (8.3, 8.4).

Added in the S3-B0 design-doc wave (2026-11-27; branch `feat/protected-s3` at acutest
`9fae0181`; the S3 plan, D-1 to D-13, and the backend addendum's pinned names). Nothing of
S3 is landed or enabled.

326. S3 scope: encrypted channel files replace "attachments (refused)"; the plaintext
     `attachments` field and plaintext uploads stay refused forever; slices S3a, S3b, S3c
     (D-1); the `attachments` flag stays off until every protected device carries N0 and S9's
     franking guard allows it (1.1, 10).
327. DECISION (S3-B0): `Message.blob_ids: Option<Vec<String>>`, protected rows only, 1 to 5
     ULIDs without duplicates, `Some([])` refused; a malformed list is `ProtectedBlobInvalid`;
     refused on every non-protected row (on the send: `ProtectedFieldRefused { field:
     "blob_ids" }`) and on the scheduled, webhook, interactions, import, forward and
     crosspost routes; served on v0 and the bridge, excluded from push and search (2.6, 7.3).
     (B4: interactions, import, forward and crosspost refuse nothing, they cannot carry it,
     #369.)
328. S3 envelope: outer `encrypted.v` stays 1 and no AAD or signature change; v2 is sent when
     `files` is non-empty or franking is on; the decrypt command takes `blob_ids`; refs outside
     it show as unavailable; the stored `idx` is the ref's position and the scope cap is
     checked at ingest; `digest` before use; S9's `sha256` check is an ask to S3 (3.6.2).
329. S3 data: `protected_channel_blobs` (`ProtectedChannelBlob`, `ProtectedBlobState`,
     `ProtectedBlobDeletedReason`), `protected_channel_storage`, the stored `path`
     `e2ee_pc/{channel_id}/{blob_id}`, stored raw, `held` reserved for S9 and skipped by every
     delete, arm, sweep and purge; `rekey_files` keeps `e2ee_pc/*` (a regression test)
     (7.7.1).
330. DECISION (S3-B0): the upload and fetch check order with exact answers; the second flag
     answers `FeatureDisabled { feature: "protected_attachments" }` and gates fetch too (the
     plan's steps 1 to 5); steps 3 to 5 are one 404 through S2's `seat_holder_lacks_access`; a
     missing entitlement refuses (`ProtTankFrozen`), unlike the send gate's helper; the send,
     the reconciler and the purge read no flag; `FileTooSmall` / `FileTooLarge { max }` reused
     for the size step; a stream failure is `Deleted { Aborted }`; the root advert carries
     `attachments`; open for B2a: how the length is declared before streaming; gap: no pinned
     per-row delete for `Aborted` / `Orphan` (7.1, 7.7.3, 7.7.8). (B2: the length
     declaration is closed, #344; BE-FR2: "S2's predicate" is not the send's, #345. BE-FR3:
     the advert is the effective value with its two limits, #359.)
331. DECISION (S3-B0): the claim runs inside the driver's `insert_message` with the id from
     `create_from_api_with_id`, after slowmode and `consume_nonce`; the CAS predicate; all or
     nothing; `ProtectedBlobInvalid` on any miss (7.3, 7.7.4). (B3: the route calls
     `create_from_api`; the insert comes first, then the claim, #353.)
332. DECISION (S3-B0): fast paths (`Message::delete` best effort, the channel cascade in its
     transaction) plus the crond `prune_protected_blobs` arms (a) orphans after
     `blob_orphan_hours`, (b) the anti-join after `blob_reconcile_grace_minutes`, (c) the
     sweep, store object first then row, (d) the recount; the S5 purge marks blobs `Purged`
     before deleting messages; S4's wipe never touches blobs (7.7.5). (BE-FR1: B0's "and
     zeroes the storage doc" is dropped, #339. BE-FR3: a message delete marks before the row
     and fails hard, #355; the channel cascade marks after its transaction, #356; arm (b)
     also reads the channel and its entitlement, #358. B4: the arms as built, #361 to #365.
     BE-FR4: ages, caps, breaker, timeout, #372 to #375.)
333. DECISION (S3-B0): `server_legal_holds` pauses only the destructive sweep arm, read per
     server per tick, a failed read deletes nothing; a channel already deleted has no server
     to read and is swept (residual R36) (1.3, 2.9, 7.7.6). (BE-FR1: the last clause is
     superseded by the row's `server_id`, #342. BE-FR4: "per server per tick" is superseded,
     #374.)
334. DECISION (S3-B0): allowance `storage_per_slot_bytes * slot_cap + extra_bytes` with
     checked i64 math; the share cap `allowance * storage_max_share_pct / 100`, rounded down;
     refuse over quota and never prune (D-2); `StorageLimit` unwritten; no developer bypass;
     the configuration keys and their validation (7.1, 7.7.7).
335. S3 stages: Launching none; Active and Grace upload and download; Frozen refuses both with
     `ProtTankFrozen` while device copies still open; Settling, Deleted and Terminated purge
     (7.7.8).
336. S3 size limits (D-13): S3a and S3b use the one-shot route with an exact per-slice cap,
     DMs stay 20 MiB; S3c reads the `[features.e2ee_attachments]` tiers under the 256 GB
     compiled ceiling; channel files still need pool room (7.7.9).
337. S3 errors and migration: `ProtectedStorageFull { used, allowance }` 409 and
     `ProtectedBlobInvalid` 400, appended; Frozen reuses `ProtTankFrozen`; the block
     `if revision <= 83`, `LATEST_REVISION = 84`, after passkeys, indexes only (2.7, 7.6).
     (B4: the state index ends in `_id`, #366.)
338. S3 residual R35 (metadata incl. per-device fetch timing and exact sizes; removed members
     keep opened files; D-12) and the seams with S2, S4, S5b, S9 and S3c (1.3, 7.7.2,
     7.7.10).
339. S3 BE-FR1 (wave audit M1, overturns part of #332): the S5 purge no longer zeroes the
     storage doc; the mark already releases what it moves, a zero forgets `held` rows and
     lets a later or racing release drive a counter negative, which over-admits (fails
     open), and it bypasses the `version` CAS; a reservation that reads a negative counter
     recounts from the rows in the same transaction or lock; overflow refuses; the driver
     adds the in-transaction `extra_bytes` (7.7.5, 7.7.7).
340. S3 BE-FR1 (m1): `ProtectedStorageShareFull { used, max_share }` 409, appended, for the
     uploader's share (`used` = their live bytes before this upload); `ProtectedStorageFull`
     keeps only the channel allowance (7.6, 7.7.3, 7.7.7).
341. DECISION (BE-FR1, M2): the per-channel daily egress budget: `protected_channel_egress`
     (`<channel_id>:<yyyymmdd>`, UTC, TTL `expires_at` = day end + 2 days),
     `add_protected_channel_egress` (atomic add-if-fits, `false` over budget),
     `channel_egress_bytes_per_day` (50 GB, `> 0`); fetch step 7b charges the bytes to serve
     before the first byte, never refunded; over budget `InSlowmode { retry_after }` 429 until
     the next UTC day, nothing deleted; the per-user hourly fetch budget lives in the autumn
     rate limiter (2.7, 7.1, 7.7.3, 7.7.12). (BE-FR2: the hourly budget was never built; a
     per-member share of the daily budget replaces it, and step 7b now runs after the
     object is opened, #347, #348.)
342. S3 BE-FR1 (m8): `server_id` on the blob row, set at reservation, never empty; the sweep
     reads the legal hold of the row's `server_id`, so a hold survives a channel delete; R36
     amended: only a server delete (which deletes the hold row) ends it (1.3, 7.7.1,
     7.7.6).
343. S3 BE-FR1 (m3, m6): drift fixed: the 7.7.3 gap closed by `mark_protected_blob_deleted`;
     the full 7.7.1 trait list; the 7.1 configuration block with
     `channel_egress_bytes_per_day` and all five bounds; the Reference lock order ends
     `-> protected_channel_blobs -> protected_channel_storage -> protected_channel_egress`
     (after `prot_store_cursors`), in the doc and as the tail of both code lists (7.1,
     7.7.1, 7.7.3).
344. S3 B2 as built (closes "open for B2a" of #330; replaces `201 { id, size }` and step
     9's `FailedValidation`): the upload needs the header `x-blob-length` (the exact
     ciphertext length, decimal digits) and the multipart field `file`, and answers
     `201 { "id" }`; a missing or malformed header, and any body that is not exactly that
     length, are `ProtectedBlobInvalid`; a digit string past u64 is `FileTooLarge`; the S3a
     cap is 20 MiB plaintext, 20,971,852 ciphertext bytes; fetch takes one strict `Range`
     (416 otherwise), serves `HEAD` uncharged and sends `nosniff` (7.6, 7.7.3).
345. S3 BE-FR2 (B2 audit MINOR 1, 2): upload step 5b `MissingPermission { permission:
     "SendMessage" }` 403, after the 404 steps and before Frozen; step 6b answers
     `ProtectedChannelResecuring { reason: "owner_device_lost" }` for a lost signer before
     `pending_removal`; corrected: ViewChannel is read inside step 4's
     `seat_holder_lacks_access`, which the send route does not call (7.7.3).
346. S3 BE-FR2 (B2 audit M2): the reservation and the stream run in a spawned task;
     `UPLOAD_IDLE_TIMEOUT` 30 s (the field header too; only waiting on the client counts)
     and `UPLOAD_TOTAL_TIMEOUT` 10 min, enforced by the body stream yielding an error; a
     late body is `ProtectedBlobInvalid` and `Deleted { Aborted }`; the store helper opens
     its multipart upload at the first non-empty chunk and must never be cancelled (7.7.3).
347. DECISION (BE-FR2, B2 audit M1; replaces the per-user hourly budget of #341, never
     built): a per-member share of the channel's daily egress,
     `channel_egress_user_share_pct` (25, `1 ..= 100`, fails at load otherwise),
     `user_budget` = budget * pct / 100 rounded down, 0 allowed;
     `add_protected_channel_egress_for_user` (validate; an oversized request writes
     nothing; the member's counter; then the channel's, whose refusal keeps the member's
     charge); the per-member document; both refusals are the same `InSlowmode`; the request
     buckets `protected_upload` 10 per 10 s and `protected_fetch` 100 per 10 s (7.1, 7.7.3,
     7.7.12).
348. S3 BE-FR2 (B2 audit MINOR 3): fetch order probe, open, charge, stream; a row whose
     object is missing is the one 404 with nothing charged; a `HEAD` never reads the store,
     so it still answers 200 for such a row (7.7.3).
349. S3 sentences owed from BE-FR1, and the re-key rule: step 8 is
     `insert_protected_blob_reserved(blob, allowance, max_share_pct)` with `allowance` =
     `storage_per_slot_bytes * slot_cap`; a percentage outside `1 ..= 100` is
     `InvalidOperation`; the channel refusal wins when both limits are broken; channel
     blobs are never re-keyed only because `rekey_files` never reads
     `protected_channel_blobs`, so no protected row may live in a collection that tool
     reads; open for S3c: `upload_sessions` (7.7.1, 7.7.3, 7.7.7, 7.7.10).
350. S3 accepted residuals: multipart uploads left by a restart or a task panic are
     invisible to the reconciler (the store's stale-upload expiry; a possible B4 sweep
     under `e2ee_pc/`); response timing can tell a non-member that an id is a protected
     channel; an over-budget fetch opens one store GET that is dropped (7.7.13). (B4: no
     sweep of multipart uploads, #367.)
351. S3 client-facing answers of the file routes: status, type and client rule (7.7.14).
352. S3 B3 as built, the send's answers: every malformed `blob_ids` is
     `ProtectedBlobInvalid`; off protected channels `ProtectedFieldRefused { field:
     "blob_ids" }`, malformed or not; files need `UploadFiles`, checked after steps 0 to 7
     and before slowmode; no flag is read on the send (2.6, 7.3).
353. S3 B3 as built (amends #331): `insert_message` inserts first and claims second in one
     transaction (Mongo), or checks the nonce, claims and stores under its locks (Reference),
     so a replayed nonce is `DuplicateNonce` before any claim; the claim reads author and
     device from the stored message (`encrypted.sender_device_id`); the route calls
     `create_from_api`; on Reference only the claim holds an S3 map with an earlier one
     (7.3, 7.7.1, 7.7.4).
354. DECISION (B3 audit ruling): a `held` blob is claimable; a claim destroys nothing, and a
     refusal would reveal the hold (7.7.1, 7.7.4).
355. DECISION (B3 audit ruling, amends #332): `Message::delete` and `Message::bulk_delete`
     mark `MessageGone` BEFORE the row delete and fail hard, one call
     `mark_protected_blobs_deleted_for_messages` per delete (7.7.5).
356. S3 BE-FR3 (B3 audit M2, amends #332): `delete_protected_channel_data` marks
     `ChannelDeleted` after its transaction commits, outside any transaction and with no map
     held, and before its callers remove the channel row; a failed mark is an error and the
     retry re-runs both (7.7.1, 7.7.5).
357. S3 BE-FR3 (B3 audit M1, m8): the bulk marks run in pages of 500 rows, one transaction
     per page, ending on a short page, safe to re-run, and return the rows moved; one
     unbounded transaction could make a purge fail forever (7.7.1, 7.7.5).
358. DECISION (B3 audit ruling, m5; amends #332): reconciler arm (b) treats as gone a missing
     message, a missing channel, a Deleted entitlement and an existing channel with no
     entitlement; ban, prune and account deletion leave their blobs to it, so the flag waits
     for B4; residuals: a send that commits after the marks, the storage document of a
     deleted channel, held blobs (7.7.5, 7.7.13). (B4: built; the order and the reasons are
     in #362. BE-FR4: the one reason `Reconciled` and a day's wait, #372; marks in ban, prune
     and account deletion are owed before the flag, #377; made in #383.)
359. S3 BE-FR3 (B3 audit m1, replaces the advert of S3-B0): the root advert's `attachments`
     is `e2ee_enabled` AND the configured flag, never ANDed with `enabled`, by the server or
     by a client; `attachment_max_size` (20,971,520) and `attachments_per_message` (5), both
     absent while it is false (7.1).
360. S3 BE-FR3 (B3 audit m4), client rules of a send with files: after
     `ProtectedBlobInvalid` never the same `cid`, always a new one; `UploadFiles`; `blob_ids`
     off protected channels; never retry a 429 before `retry_after` (7.7.14).
     (BE-FR4: only on the first attempt under a `cid`, its answer received, #376.)
361. S3 B4 as built: crond's `prune_protected_blobs`: four arms in order every 10 minutes,
     pages of 200, 5,000 rows per arm per tick, cursors kept in memory across ticks; a
     failing row, page or arm never stops the next arm; no lock between replicas; no flag
     read; the recount covers every channel with a storage document (7.7.5). (BE-FR4: the
     sweep's own caps and the database breaker, #373.)
362. DECISION (BE-FR3 re-review ruling; amends #358): arm (b) reads the message first, and a
     message that exists but does not list the blob, or is in another channel, is a mismatch
     and never gone (left, logged, counted); a failed read is never gone; rows are read one
     at a time, judged again right before the mark, and marked only by message id, at most 20
     per call (a failed call again one id at a time, until 5 marks in a row have failed); a
     row not judged gone keeps its siblings on its page; reasons: no message
     `MessageGone`, no channel or no entitlement `ChannelDeleted`, Deleted entitlement
     `Purged` (7.7.5, 7.7.13). (BE-FR4: every cause marks `Reconciled`, one call per batch,
     #372; the 5 failures are per page and the order rotates, #373.)
363. S3 B4 (amends #332): the grace no longer covers a claim-to-insert window, since insert and
     claim are one transaction; it outlasts stale reads around an election and clock skew
     between delta and crond (7.1, 7.7.5).
364. S3 B4 as built, the sweep: the path guard, then the legal hold (read once per server per
     tick; a failed read or an empty `server_id` keeps the row), then a re-read that must
     equal the listed row, then the object, then the row; 25 failed object deletes without a
     swept row between them pause the arm for the tick (7.7.5, 7.7.6). (BE-FR4: the age comes
     first, #372; the hold is read per page and again, #374; the object delete has a timeout,
     #375.)
365. S3 B4 (lane B4-1): a listed row that does not decode (an `updated_at` that is not an Int64
     included) is logged, read past, never written and never deleted by the reconciler, and
     takes no place in the page; the marks read strictly (7.7.5, 7.7.13). (BE-FR4: an unknown
     `deleted_reason` is such a row, #372; the strict marks must go before the flag, #377.)
366. S3 B4: `fetch_protected_blobs_to_sweep` and `fetch_stale_protected_blobs` take an
     `(updated_at, _id)` cursor; `fetch_protected_storage_channels_page` is new; both drivers
     compare whole milliseconds; the attached page is hinted to `_id`; the index
     `protected_channel_blobs_state_updated_id` on `{state, updated_at, _id}` replaces
     `protected_channel_blobs_state_updated` (2.7, 7.7.1). (BE-FR4: the attached page is
     explained by the test too, #378.)
367. DECISION (B4; closes "a possible B4 sweep" of #350): no app-side sweep of unfinished
     multipart uploads; autumn's bucket-wide 3-day rule where the store takes it, MinIO's
     `stale_uploads_expiry` (72 h), R2's own expiry, to be confirmed (7.7.13, 7.7.15).
368. DECISION (B4): the flag-on checklist: B4 deployed, crond's store credentials reach the
     bucket, R2's expiry confirmed, no secondary `readPreference` (1.1, 7.7.15). (BE-FR4:
     extended by #377.)
369. S3 B4 (corrects #327): the scheduled, webhook and forum-post routes can carry `blob_ids`
     and refuse it; forward, crosspost, interactions and import cannot carry it (2.6).
370. S3 B4 (from #360), the 9.2 rows and the 3.10 exception: a send answered
     `ProtectedBlobInvalid` stored nothing and is retried once under a new `cid`; a
     `DuplicateNonce` for that `cid` is not "possibly delivered"; after a LOST answer it is,
     and the bridge refetches and sends nothing again on its own (3.10, 9.2). (BE-FR4: narrowed
     to the first attempt with a received answer; after a lost one any refusal is "possibly
     delivered", #376.)
371. S3 B4, drift left from BE-FR3: the blob marks in the delete cascades (7.5); the list of
     tests that exist and what is still untested (7.7.11). (BE-FR4: the gaps closed, #378.)
372. DECISION (BE-FR4, B4 audit M3; amends #332, #358, #362, #364; the 24 hours confirmed by the
     owner, #381): arm (b) marks every cause `Reconciled` (a new
     `ProtectedBlobDeletedReason`), the cause is logged; the sweep destroys an object only once
     its row has been `Deleted` for 15 minutes (any reason) and 24 hours (`Reconciled`, or no
     reason), from the clock read at the start of the tick; an unknown reason does not decode
     and is kept; one alert per run when at least 100 rows and at least a tenth of those judged
     are gone, no hard brake (a ban or an account deletion can empty a page) (7.7.1, 7.7.5).
373. S3 BE-FR4 (B4 audit L1, L2, ruling 3; amends #361, #362): held and too young rows take
     nothing from the sweep's 5,000 actions, 50,000 listed rows per tick; arms (a), (b) and (c)
     stop for the tick after 10 failed database calls in a row, reads and writes apart, arm (d)
     has no breaker; the 5 failed marks are per page and the order rotates with every completed
     walk (7.7.5, 7.7.13).
374. DECISION (BE-FR4, B4 audit M1; amends #333, #364): the legal hold is forgotten at every
     page, checked before the row is read again and again last before the object delete, an
     answer 30 seconds old is read again, a failed read is held; a server delete under a hold
     still marks the files and clears the hold (R36), for an owner / S9 decision before
     flag-on (1.3, 7.7.6, 7.7.15).
375. S3 BE-FR4 (B4 audit M2; amends #364): 30 seconds for the object delete and for no other
     call; a timeout counts toward the 25; dropping the call is safe (7.7.5).
376. DECISION (BE-FR4, B4 audit L5; amends #360, #370): "nothing was stored" holds for a send's
     `ProtectedBlobInvalid` only on the first attempt under that `cid`, its answer received;
     after a lost answer any later refusal under that `cid` is "possibly delivered" and the
     client never posts again on its own (3.10, 7.3, 7.7.4, 7.7.14, 9.2).
377. DECISION (BE-FR4; amends #368): the flag-on checklist gains the owner's word on the delays
     (the 24 hours given, #381) and on a server delete under a hold; bulk marks that take a
     malformed row (ruling 2), judge and sweep reads pinned to primary and majority (ruling 4),
     marks in ban prune and account deletion (L1), L3 and L4 again; never crond on a restoring or
     cloned database; the rollback floor: no service that reads blob rows below the build with
     `Reconciled` once the flag was on (7.7.15).
378. S3 BE-FR4 (B4 audit L3, L4, L6, rulings 11 and 13; amends #366, #371): every delete path
     end to end through the real sweep to the store, the 54 reconciler tests, the total upload
     deadline and concurrent fetches over HTTP, the attached page explained; residuals: the
     quota released at the mark, what the recount does not see (7.7.1, 7.7.5, 7.7.11, 7.7.13).
379. DECISION (S3 B5; plan 2.7): `GET /channels/:id/protected_storage` answers `used`,
     `reserved`, `allowance` and `share_limit` in bytes, for the channel as a whole, to seated
     members from a device in the Text group; gates, checks, order and answers are those of the
     blob fetch, the files flag and the bound device included; a corrupt counter is an error,
     never a number; the limits come from one implementation, shared with the reservation; its
     own rate bucket (7.7.16). Flag-on: the same flags on delta and autumn (#382, 7.7.15).
380. DECISION (S3 B5, owner: "include it now"): `GET /channels/:id/protected_storage/members`
     answers the live bytes per uploader, at most 100, to the server owner who also passes the
     checks of #379, seat and device included; everyone else gets the one 404 (7.7.16).
     **Amended by #382:** sent files (`Attached`) only, a row that cannot be true left out and
     counted (`partial`), a time limit on the read.
381. OWNER DECISION (2026-12-01, "Yes, 24 hours"): a `Reconciled` row waits 24 hours before its
     object is destroyed; #372 is no longer provisional for it (7.7.5, 7.7.15).
382. OWNER DECISION (2026-12-02, "Yes, sent files only"; S3 B5-FR, B5 audit F1 to F6; amends
     #380): the owner's list counts `Attached` rows only (sent files, held or not), never
     `Reserved`, `Uploaded` or `Deleted`; the share check and the meter still count every live
     row. A row that cannot be true, or an uploader's total of 2^53 or more, is left out and
     counted, logged at warn, and the answer carries `"partial": true` (absent otherwise); never
     an error. The read runs under `maxTimeMS` 2 s, a timeout answers `InternalError`. Tests: a
     staff owner, a second session of the same user, the explain run first. Flag-on: the same
     `[features.protected_channels]` on delta and autumn (7.7.15, 7.7.16).
383. S3 pre-flag round (B4 audit rulings 2 and 4, L1, L3, L4; final audit; amends #332, #345,
     #348, #358, #365, #377, #378; no migration): an upload needs `UploadFiles` after
     `SendMessage`; a fetch's budget is checked by a read before the store is asked, the
     atomic charge unchanged; a bulk mark marks a row that does not decode and leaves its
     bytes to the recount; the judge's three reads and the sweep's two are sent to the primary
     with read concern `majority` (`*_majority`); the ban prune and account deletion mark
     their files `MessageGone` once the rows are gone; the recount answers what it did, repairs a
     storage document that does not decode, and a channel that gives up twice in a row
     alerts. Left as built, for the owner: the quota is released at the mark (7.7.1, 7.7.3,
     7.7.5, 7.7.7, 7.7.11 to 7.7.15).
384. S3c as built in Phase 4 slice 2 (OD-R5-1, OD-R5-12; amends #349, #350, #367): the
     `ProtectedChannel` session kind in `upload_sessions`, which `rekey_files` skips by kind;
     the chunked check order with 1c (`[features.e2ee_attachments]`, the one 404, skipped by
     abort) and 7a (the daily release cap); `reserved_until` with the 2 h idle window and the
     extend before assembly (N3); a release counter charged by every release but the uploader's
     own; the owner's `release_pending` on delta, which skips 1c and step 6; a multipart sweep
     over `e2ee_chunked/` and `e2ee_pc/`; autumn, crond and `rekey_files` deploy together and
     the flag stays off until they do; a bad block turns the feature off with an ERROR and a
     Sentry event. Open: the hold loop, a slice-3 exit gate (7.7.1, 7.7.3, 7.7.5, 7.7.9,
     7.7.10, 7.7.13, 7.7.14, 7.7.16, 7.7.17).

---

## 13. How the vectors in section 5 were checked

The values were generated by one script and then recomputed by a second, independent
implementation that parses this document (the `tv:inputs` block and every `tv:*` block) and
rebuilds each value from the prose rules above: canonical builders, SHA-256, the AAD layout,
HChaCha20 + ChaCha20-Poly1305 (itself first validated against draft-irtf-cfrg-xchacha-03
sections 2.2.1 and A.3.1), and Ed25519 sign and verify. The checker was shown to fail on a copy
of this document with a single altered byte before it was run on the real file. W1 and W3
must reproduce the vectors in Rust; they are the parity test, not this checker.

**S2 vectors (5.8, S2-W0, #193).** The `tv2:` values were computed by two programs written
independently for this purpose: a Python one (`hashlib`, the `cryptography` package's
Ed25519, f-string line builders and `struct` packing) and a node one (`node:crypto`, a
Buffer byte builder over label and value tables) that takes every input by PARSING this
document (`tv:inputs`, the 5.4 handover and `tv2:inputs`) and also checks every `tv2:`
block, and the stated AD byte counts, against its recompute. Their outputs were
byte-identical; after the fix round's `signer_device_id` line (#215) both programs were
updated and every vector recomputed, and the outputs were again byte-identical. The node
checker was shown to fail on a copy of this document with one altered `tv2:` byte before it
was run on the real file. The S1 document checker freezes every `tv:` block against the S1
baseline and refuses unknown `tv:` names, which is why S2 uses its own marker; W1 and W3
reproduce the S2 vectors in Rust, and those tests are the parity test.

**S4 vectors (5.9, S4-W0, #266).** The `tv4:` values were computed by two programs written
independently for this purpose: a Python one (`hashlib`, the `cryptography` package's Ed25519
and IETF ChaCha20-Poly1305 under its own HChaCha20, f-string builders and `struct` packing),
which first checks its HChaCha20 against draft-irtf-cfrg-xchacha-03 section 2.2.1 and
reproduces the 5.6 ciphertext, the 5.2 owner key and the 5.8 v2 group ids before it emits
anything; and a node one (`node:crypto`, its own HChaCha20, Buffer builders over label and
value tables, `JSON.stringify`) that takes every input by PARSING this document
(`tv:inputs`, `tv2:inputs`, `tv4:inputs`, and the 5.6 blocks for its own self-test) and checks
every `tv4:` block against its recompute. Their outputs were byte-identical. In S4-W0 both
checkers ran on a trial splice of this chapter into the S2 document, and each was shown to
fail on a copy of that trial with one altered byte (a `tv4:` byte for the node checker); the
splice re-runs both on the real file. After the S4-W0 fix round (the `added`/`removed` link
format, F12, and the stricter `ulid_time`, F15) both programs recomputed every `tv4:` value and
again agreed byte for byte. The S1 checker freezes every `tv:` block and refuses unknown `tv:` names, which
is why S4 uses its own marker; W1 and W3 reproduce the S4 vectors in Rust, and those tests are
the parity test.
