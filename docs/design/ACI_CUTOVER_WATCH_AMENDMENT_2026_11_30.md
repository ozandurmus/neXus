# ACI cutover watch (design step 2a) - amendment

## Status

DRAFT -- 2026-11-30, ready for PO freeze. Not implementation authority (AGENTS.md "Contract-status law").

Drafted by the contract-draft lane the PO accepted on 2026-11-30 15:10 (B18: "ACI step 2a: Opus amendment first, then
the build lane"). It amends delivery row 2a of `ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md` (DRAFT; sections 5,
7, 9, 11) within the answers of `PO_DECISION_RECORD_2026_11_14_ACI_SEGMENTATION_SUPPORT.md` (RATIFIED: Q4, Q5, Q7,
Q9). Written from repository source only: no device, APIC or host contact, no code, no migration, no gate row. It
proposes no device or API command and no counter-read literal; step 2b stays undecided until one real cutover has been
watched (PO record decision 2). Synthetic values only: `SEG-ALPHA`, `FW-TANGO-04`, `192.0.2.0/24`, `198.51.100.0/24`.

## 1. Verified repository facts

Read on 2026-11-30 from `main` at 17c22029. Paths are relative to `ui2/` unless they start with `docs/`.

| # | Fact | Where |
| --- | --- | --- |
| F1 | A segment is table `cutover_segment` (opaque text id, name 1..64, `revision`, `blocks` and `peer_blocks` JSONB arrays of 1..4096). Every write is audited by a trigger that refuses any action id other than `cutover_assessment_write` and requires `revision = OLD.revision + 1`. | `service/src/main/resources/db/migration/V217__cutover_assessment.sql:4-14`, `:53-82` |
| F2 | An assessment is immutable (`cutover_assessment_immutable` on UPDATE), cascades with its segment, and its `summary` JSONB has a CHECK that refuses the keys `rows`, `raw`, `file`, `files`, `csv`, `mapping`, `mappings`, `headers`. Flow rows (at most 50,000 tuples) carry the same kind of CHECK and a guard trigger. | `V217__cutover_assessment.sql:16-38`, `:42-50`, `:84-125` |
| F3 | Segment name, both block lists and the assessment summary are registered tier 2 in `audit_redaction_policy`. The three tables are owned by the `service` module role (SIUD). | `V217__cutover_assessment.sql:131-144`; `V261__module_role_security_definer_triggers_and_views.sql:477-479` |
| F4 | Routes: `GET/POST /api/v2/cutover/segments`, `GET/PUT/DELETE /segments/{id}`, `POST /segments/{id}/assessments` (multipart: a `spec` JSON part first, then one `file` part per mapping), `GET /assessments/{id}`, `GET /assessments/{id}/flows`, `DELETE /assessments/{id}`. | `service/.../api/CutoverAssessmentController.java:56-188` |
| F5 | Route map: reads need `cutover_assessment_read`, writes `cutover_assessment_write`. | `service/.../security/SecurityWebMvcConfig.java:141-149` |
| F6 | `cutover_assessment_read`: security_admin plus compliance_admin, onboarding_admin, viewer, replay_viewer. `cutover_assessment_write`: security_admin plus onboarding_admin. The controller also refuses a replay viewer any write (`canManage`). | `service/.../security/ActionRegistry.java:33-39`, `:418-421`; `CutoverAssessmentController.java:206-209` |
| F7 | Every cutover response of a replay viewer goes through `CutoverPrivacy.mask` (an allowlist by field name; addresses through the subnet-preserving masker; anything not named is withheld as "Withheld in AIView"). | `CutoverAssessmentController.java:213-216`; `service/.../policy/CutoverPrivacy.java:8-38` |
| F8 | One CSV read at a time (`Semaphore(1)`) on the policy bulkhead; file limits 100 MB per file, at most 8 files per assessment. | `CutoverAssessmentController.java:48`, `:104-114`; `service/.../policy/CutoverAssessment.java:26-29` |
| F9 | The generic CSV mapping: fields `source`, `destination`, `port`, `protocol` (required), `time`, `action`, `sourceZone`, `destinationZone`, `rule`, `count` (plus binding fields `layer`, `device` read only by the rule binder); each field must name a different existing header. Limits 100,000,000 bytes, 2,000,000 rows, 256 columns. | `service/.../policy/OfflineCsv.java:12-20`, `:127-145` |
| F10 | The browser proposes a mapping from header aliases (`detectMapping`) and remembers a confirmed mapping per header digest in the browser only (`nx.ruleUsage.mappings`); the server never stores a mapping. | `frontend/src/screens/offlineCsv.ts:3-12`, `:41-92`, `:99-109` |
| F11 | The assessment reads `action` with the closed generic vocabulary `drop`, `deny`, `reject`, `block`; any other value than these and `accept`, `allow`, `permit` is counted as `ACTION_VALUES_UNRECOGNISED`. The `rule` column is compared with the old-path policy. No column is read as a one-sided or out-of-state signal today. | `CutoverAssessment.java:61-63`, `:352-415` (`:404-408`) |
| F12 | Row time must be ISO-8601 with an offset (or `Z`) or epoch seconds/milliseconds; anything else is an invalid row. No local-time guessing. | `service/.../policy/OfflineAnalysis.java:260-268` |
| F13 | Flow retention: `CutoverFlowRetention` runs hourly, removes flow rows of assessments older than 90 days, at most 50 assessments and 50,000 rows per pass, switched off with `ui2.cutover.flow-retention.enabled=false`; the assessment row and counts stay. Watch records do not exist. | `service/.../policy/CutoverFlowRetention.java:14-28`, `:43`, `:57` |
| F14 | Reports R1 export of an assessment: template `ACI-01`. | `V285__reports_cutover_assessment.sql:22-23`; `service/.../report/CutoverImpactReportBuilder.java` |
| F15 | CLI parity exists for segments, assessments, flows and the export (`cutover-*`). | `cli/src/main/java/com/securityexpert/nexus/ui2/cli/CutoverCli.java:29-37` |
| F16 | Trace caveat (Q9) is implemented: a Trace whose source or destination lies in a stored segment's blocks carries `FABRIC_REDIRECT_NOT_MODELLED`; unreadable segments add the warning `CUTOVER_SEGMENTS_UNREADABLE`. | `service/.../pathanalysis/query/CutoverSegmentCaveat.java:24-26`; `service/.../pathanalysis/query/PathQueryService.java:40-42`, `:188-193` |
| F17 | Packet Analysis case: table `packet_analysis_case` (text `case_id`, a random UUID; `title` 1..120; `created_by`; `state` in `OPEN`, `QUEUED`, `ANALYZING`, `ANALYZED`, `FAILED`); a CHECK pins `expires_at = created_at + 7 days`, and a pruner deletes the case and everything derived from it at expiry. The `service` module role holds SIUD on it. | `V154__packet_analysis_shell.sql:15-27`; `service/.../api/PacketAnalysisController.java:158-167`; `worker/.../packetanalysis/PacketAnalysisRetentionPruner.java:16`; `V261__module_role_security_definer_triggers_and_views.sql:766-767` |
| F18 | Packet Analysis rights: `packet_analysis_read` and `packet_analysis_run` for operator, operation_admin, security_admin and replay_viewer; `packet_analysis_raw_view` security_admin only. aiview always gets the masked projection and changes only cases it created. | `ActionRegistry.java:253-267`, `:577-581`; `PacketAnalysisController.java:66-77` |
| F19 | The Palo Alto read `<show><config><effective-running/></config></show>` is gated (`pan_configuration_effective_running`, CLASS_0 read, SIGNED_OFF, 120 s, once per device per run) and stored encrypted in the artefact store; the zone sets of V229 were added as a parse-scope extension of this same read. | `capability-registry/src/main/resources/capabilities/gate_registry_fixture.yaml:900-915`; `docs/design/PAN_CONFIGURATION_API_ROUTE_GATE_ENTRIES.md` entry 3; `persistence/.../device/PanVsysZoneRepository.java:8-12`; `docs/design/PAN_VSYS_ZONE_UNIVERSE_2026_11_15.md` sections 3 and 6 |
| F20 | No source file, gate row or test names a Palo Alto zone protection profile, `tcp-reject-non-syn` or `asymmetric-path` (repository search 2026-11-30). | `git grep`, excluding `*.md` |
| F21 | Vendor presets: "Each vendor preset cites its measurement record; no preset exists without one" (ROU-9). | `docs/design/RULE_OBJECT_USAGE_CONTRACT.md:33-36`, `:122` |
| F22 | Wording guard: the cutover screens forbid "safe", "ready", "pass", "passed", "healthy", "symmetric". | `frontend/src/screens/cutover/cutoverWording.ts:12-13` |

UNKNOWN, kept UNKNOWN:

- U1: which column and value of any vendor's traffic-log export marks an out-of-state or one-sided drop. Design 5.1
  rates the Check Point and FortiGate log signals LOW, the Palo Alto one UNKNOWN, and only ASA `%ASA-6-106015` HIGH;
  none is corroborated by a sample (`aci_segmentation_step1__bank_inputs` is still planned).
- U2: whether the stored Palo Alto effective-running holds zone protection profiles and the device-wide TCP settings,
  and at which path (F20).
- U3: whether out-of-state drops reach the traffic log at all on each target (design 5.1: Check Point UNKNOWN,
  FortiGate only with `log-invalid-packet`, LOW).

## 2. The watch record

**What it is.** One watch is one segment's cutover window: the operator types the time the fabric change was made
(`cutoverAt`, start) and the end of the window (`windowEnd`); neXus cannot observe either. The default window in the
form is 4 hours, the maximum 24 hours (design 5.4). State: `OPEN` (uploads and links accepted) or `CLOSED` (read-only).
Optional at opening: the target firewalls the operator expects (at most 8 enrolled device ids) and the pre-cutover
assessment it compares against (`baselineAssessmentId`; default the segment's newest assessment).

**Relations.**

- A watch references a segment and records the segment revision at opening. It never writes the segment or an
  assessment (its triggers accept only its own tables).
- A segment edit after opening makes the watch `STALE` (`SEGMENT_CHANGED`) and further uploads are refused
  (`409 WATCH_SEGMENT_CHANGED`): the watch attributes with the blocks of the revision it was opened on, and the segment
  table keeps only the current blocks. The operator closes it and opens a new watch.
- The baseline assessment is a plain reference (no foreign key, because an assessment may be deleted); the view
  reads its readiness and age at read time, and a missing one shows `BASELINE_NOT_FOUND`, never a verdict.
- Deleting a segment that has an `OPEN` watch is refused (`409 SEGMENT_HAS_OPEN_WATCH`); `CLOSED` watches go with the
  segment, as assessments do (F2).
- `cutoverAt` and `windowEnd` can be edited only while the watch has no upload (counts would otherwise mix windows).

**Storage (one migration; its number comes from `reserve-migration.sh` at build time, not now).**

| Table | Columns (shape) | Guards |
| --- | --- | --- |
| `cutover_watch` | `watch_id` TEXT PK (random UUID); `segment_id` FK `cutover_segment` ON DELETE CASCADE; `segment_revision`; `baseline_assessment_id` TEXT NULL; `cutover_at`, `window_end` TIMESTAMPTZ; `state`; `target_device_ids` JSONB; `revision`; `created_by/at`, `updated_by/at`, `closed_at` | CHECK `window_end > cutover_at AND window_end <= cutover_at + interval '24 hours'`; CHECK `state IN ('OPEN','CLOSED')` and `(state = 'CLOSED') = (closed_at IS NOT NULL)`; CHECK `target_device_ids` array of 0..8; unique partial index `(segment_id) WHERE state = 'OPEN'`; audited trigger as F1 (revision + 1, actor match) |
| `cutover_watch_upload` | `watch_id` FK ON DELETE CASCADE; `ordinal` (0..31); `target_device_id`; `uploaded_at`; `actor`; `content_digest` (SHA-256 hex of the streamed bytes); `marker_state`; `marker_digest`; `period_start/end`; `counts` JSONB | PK `(watch_id, ordinal)`; unique `(watch_id, content_digest)`; CHECK `marker_state IN ('MAPPED','NOT_MAPPED')` and `(marker_state = 'MAPPED') = (marker_digest IS NOT NULL)`; `counts` CHECK object, required keys, and the F2 refused-keys list; immutable; audited insert/delete |
| `cutover_watch_tuple` | `watch_id`, `target_device_id`, `direction`, `source`, `destination`, `protocol`, `port`, `rows`, `candidate_rows`, `unknown_rows`, `first_seen`, `last_seen` | PK over the tuple key; at most 50,000 rows per watch (enforced by the service before any write); guard trigger as F2 (writes only under the watch action, never updated outside an upload) |
| `cutover_watch_case_link` | `watch_id` FK ON DELETE CASCADE; `case_id` TEXT (no FK, F17 7-day expiry); `linked_by`, `linked_at` | PK `(watch_id, case_id)`; CHECK UUID shape; at most 16 per watch; audited insert/delete |

Nothing raw is stored: no log row, header, column name, marker value, mapping or file content (same rule as F2). The
marker is kept only as a digest (section 3). Address columns (`source`, `destination`) and `counts` are registered
tier 2 in `audit_redaction_policy`; every other column is classified as in V217's comment. Grants: `ui2_app` and the
`service` module role SIUD (F3 pattern).

**Retention (Q7: 90 days for watch records).** A watch whose `window_end` is more than 90 days old is deleted with its
uploads, tuples and links, by a bounded hourly pass in the style of F13 (at most 50 watches and 50,000 tuple rows per
pass, one transaction per watch, own on/off property). The delete is audited under a system actor and a retention
action id that the triggers accept for DELETE only.

**Limits.** One `OPEN` watch per segment; at most 100 watches per segment; 8 targets; 32 uploads and 50,000 tuples per
watch (an upload that would exceed either is refused whole and nothing of it is stored, ACI-7); 16 case links; file
limits of F9 (gzip as F9); one CSV read at a time shared with the assessment upload (F8).

## 3. Post-cutover upload attribution by operator-named marker

The bank's header sample and the phase 2 date are open inputs (design 9; `aci_segmentation_step1__bank_inputs`). The
watch does not wait for a vendor preset.

**Upload.** `POST /api/v2/cutover/watches/{id}/uploads`, multipart as F4 with one file: the spec carries the generic
mapping of F9 (with `time` required here: a row must be placed in or out of the window), the `targetDeviceId` the
export comes from, and an optional `marker` = one column name and 1 to 4 values (each 1..64 printable characters).
The marker column may be any header, also one already mapped (for example `action`). Exactly as step 1 lets the
operator map the `rule` column, the operator names which column and value mean "out-of-state or one-sided drop" for
that export; neXus does not decide it.

**Matching.** A row is a one-sided candidate when its marker cell, whitespace-stripped, equals one of the marker
values, whitespace-stripped, case-sensitively (a representation-only transformation applied to both sides; no other
normalisation). An empty marker cell is an UNKNOWN row, not a non-candidate. The `action` vocabulary of F11 is not a
one-sided signal: a rule deny is not a state drop.

**Unmapped marker.** Without a marker every one-sided count of that upload is UNKNOWN (sent as `null` with the reason
`MARKER_NOT_MAPPED`), never zero, and the target's state is `NO_SIGNAL_SOURCE`.

**Vendor presets.** A preset only pre-fills the marker column and values, and is added only with its own measurement
record cited in the preset (ROU-9, F21). No preset is part of step 2a.

**Counts the screen may show** (per watch, per target and summed over the watch; each label says what it counts; row
counts are weighted by the `count` column when it is mapped, as in step 1):

| Count | Counts |
| --- | --- |
| `rowsRead`, `invalidRows` (by parse reason) | log rows read; rows refused by the row checks of F12 and step 1 |
| `rowsOutOfScope` | rows that are not segment-to-peer or peer-to-segment (scope rule of step 1) |
| `rowsBeforeCutover`, `rowsAfterWindow` | in-scope rows timed before `cutoverAt` or after `windowEnd`; not attributed |
| `ipv6Rows` | in-scope candidates not evaluated (IPv4 only, as step 1) |
| `tuplesSeen` | distinct (direction, source, destination, protocol, port) in scope and in the window, over all uploads |
| `candidateRows`, `candidateTuples` | in-window, in-scope rows (tuples) whose marker matched; UNKNOWN without a marker |
| `baselineCandidateRows` | rows timed before `cutoverAt` whose marker matched (pre-cutover baseline, design 5.4 item 3); UNKNOWN without a marker |
| `unknownRows` | in-window, in-scope rows whose candidacy cannot be judged (no marker, or an empty marker cell) |

**Evidence age.** Per target: the newest in-window row time over its uploads ("evidence up to"), its age at read
time, and the upload time beside it. An age is never the upload time alone.

**States per target** (design 5.4, unchanged words): `NO_SIGNAL_SOURCE` (no upload, or no upload with a marker),
`NO_ONE_SIDED_SIGNAL_SEEN` (a marker was mapped and no candidate row was found; always with its coverage: period,
uploads, setting), `ONE_SIDED_SIGNAL_SEEN` (at least one candidate row). `SIGNAL_SOURCE_FAILED` is reserved for 2b and
not produced in 2a. While the state-handling setting is `UNKNOWN` (every target in 2a, section 5),
`NO_ONE_SIDED_SIGNAL_SEEN` is shown as "no evidence either way" (ACI-15).

**Coverage items** on every watch: `MARKER_DEFINED_BY_OPERATOR` (the marker is the operator's reading of the export,
not a vendor-verified signal), `LOGGING_OF_STATE_DROPS_UNKNOWN` (U3), `STATE_SETTING_UNKNOWN` (section 5),
`UPLOAD_PERIODS_OVERLAP` when two uploads of one target overlap in time (the same log row may be counted twice; a
byte-identical file is refused by `content_digest`), `FABRIC_REDIRECT_NOT_MODELLED` (F16).

## 4. Packet Analysis link

- A watch holds case references only: the `case_id` of an existing `packet_analysis_case` (UUID shape), checked to
  exist at link time. No foreign key: a case expires after 7 days (F17) while a watch is kept 90 days; at read time a
  missing case shows `CASE_EXPIRED_OR_DELETED`, never "no findings".
- Who may link or unlink: a caller holding `cutover_assessment_write` and `packet_analysis_read`, on an `OPEN` watch,
  for any existing case. A replay viewer never links (F6).
- What the watch shows: per link the case id, the case `state` (F17), who linked it and when, and a link to the
  Packet Analysis screen. Readers without `packet_analysis_read` (viewer, compliance_admin) see the number of links
  only. aiview (which holds `packet_analysis_read`, F18) sees the case id and state; the case title is never copied
  into the watch, so the Packet Analysis screen's own masked projection applies when aiview follows the link.
- What a link never does: the watch reads no capture, report, flow, finding or telemetry of the case, starts no
  analysis, changes no case and keeps it no longer than its own 7-day expiry.

## 5. State-handling setting from collected Palo Alto configuration

- The read is already approved: `<show><config><effective-running/></config></show>` (F19). Reading zone protection
  settings from the stored, encrypted artefact uses the same command, session, timeout and frequency, so it is a
  parse-scope extension, not a command addition (AGENTS.md "Network action taxonomy"; V229 is the precedent).
- The load-bearing semantics are not settled: the XML path of the profile and its values in the bank's effective-running
  is UNKNOWN (U2, F20); the value `global` defers to device-wide settings whose location is LOW confidence (design 5.1);
  and which zone's profile applies to the redirected interfaces is operator-typed (Q3) and is not known in routed-path
  mode.
- Decision of this amendment: **deferred as its own child** `aci_segmentation_step1__step2a_pan_state_setting`, to start
  only after a measurement record of one sanitized effective-running excerpt (profile path, the two values, the
  device-wide settings), read through the masked path, and an official documentation citation of each value's meaning.
  Until then every target's setting is `UNKNOWN` and the watch carries `STATE_SETTING_UNKNOWN`. Check Point, Cisco ASA
  and FortiGate settings stay `UNKNOWN` (design 5.3, row 2a-4). No new command is proposed here.

## 6. Rights, masking, audit, data classes

- **Actions.** Reuse: reads `cutover_assessment_read`, writes (open, edit, close, upload, link, delete)
  `cutover_assessment_write` (F5, F6); a Packet Analysis link also needs `packet_analysis_read` (section 4). No new
  action is created. Proposed only, for Q-W1: `cutover_watch_write`.
- **Routes (proposal).** `GET/POST /api/v2/cutover/segments/{id}/watches`; `GET/PUT/DELETE /api/v2/cutover/watches/{id}`
  (PUT: times while no upload, or `state=CLOSED`, with the expected `revision`); `POST /api/v2/cutover/watches/{id}/uploads`;
  `GET /api/v2/cutover/watches/{id}/tuples?candidate=&page=`; `PUT/DELETE /api/v2/cutover/watches/{id}/cases/{caseId}`.
  Each gets its route-map row (F5).
- **aiview projection.** Every watch response of a replay viewer passes `CutoverPrivacy.mask` (F7) extended by the new
  field names: tuple addresses masked, device ids pseudonymised as today, states and coverage as closed vocabularies,
  counts and times as numbers and timestamps; any field not named is withheld.
- **Audit rows.** `cutover_watch` insert/update/delete (watch id, segment id, state, revision); `cutover_watch_upload`
  insert/delete (watch id, ordinal, target device id, marker state); `cutover_watch_case_link` insert/delete (watch id,
  case id); tuple rows have no audit row of their own (F2 pattern). No address, marker or count in an audit row.
- **Data classes (`PRIVACY_AND_DATA_HANDLING.md`).** The uploaded export: CLASS 2, read once in memory, never stored.
  Stored tuples (real addresses): CLASS 2, local-only, tier 2 redacted. Counts, states, coverage, digests: CLASS 1
  (aggregate counters). The aiview projection: CLASS 1. Test fixtures: CLASS 0, synthetic only.

## 7. Acceptance criteria and build children

| ID | Criterion | Proving test (proposed name) |
| --- | --- | --- |
| ACIW-1 | A second `OPEN` watch on one segment, a window over 24 hours or not after its start, and more than 8 targets are refused by the database | `CutoverWatchRepositoryDatabaseTest` |
| ACIW-2 | Watch, upload and link writes without the write action id or with a mismatched actor raise `audit_context_missing` / actor mismatch; each write leaves one audit row with no address, marker or count | `CutoverWatchRepositoryDatabaseTest` |
| ACIW-3 | `counts` with any F2 refused key, and an upload row with `marker_state` and `marker_digest` disagreeing, are refused by CHECK | `CutoverWatchRepositoryDatabaseTest` |
| ACIW-4 | A watch never changes `cutover_segment` or `cutover_assessment` rows; a segment edit makes the watch `STALE` (`SEGMENT_CHANGED`) and refuses uploads with `409 WATCH_SEGMENT_CHANGED` | `CutoverWatchServiceTest` |
| ACIW-5 | Deleting a segment with an `OPEN` watch answers `409 SEGMENT_HAS_OPEN_WATCH`; times cannot change once an upload exists | `CutoverWatchControllerTest` |
| ACIW-6 | Write routes refuse a replay viewer and roles without `cutover_assessment_write`; read routes follow `cutover_assessment_read` | `CutoverWatchControllerTest`, route-map test |
| ACIW-7 | Retention deletes watches with `window_end` older than 90 days in bounded passes, audited, and can be switched off | `CutoverWatchRetentionTest` |
| ACIW-8 | Every watch route has a CLI equivalent (ACI-16) | `CutoverCliParityTest` extended |
| ACIW-9 | Without a marker every one-sided count is `null` with `MARKER_NOT_MAPPED` and the target state is `NO_SIGNAL_SOURCE`; never 0 | `CutoverWatchAttributionTest` |
| ACIW-10 | Marker matching is exact after whitespace stripping on both sides; case differs means no match; an empty cell is an `unknownRows` row | `CutoverWatchAttributionTest` |
| ACIW-11 | Rows are split into before-cutover, in-window and after-window by row time; a row without a valid time is invalid; the `time` field is required | `CutoverWatchAttributionTest` |
| ACIW-12 | An upload that would pass 50,000 tuples or 32 uploads is refused whole and stores nothing; a byte-identical file is refused; overlapping periods add `UPLOAD_PERIODS_OVERLAP` | `CutoverWatchAttributionTest`, database test |
| ACIW-13 | Stored watch data holds no row, header, column name, marker value, mapping or file content (CHECKs plus a test that scans stored JSON for the uploaded header and marker strings) | `CutoverWatchRawEvidenceTest` |
| ACIW-14 | No vendor preset exists for the marker; the upload code has no vendor-specific column or value literal | `CutoverWatchAttributionTest` (source scan) |
| ACIW-15 | The view shows per target the state, the counts of section 3 with their labels, the evidence age from the newest in-window row time, and "no evidence either way" while the setting is `UNKNOWN` | `CutoverWatch.test.tsx` |
| ACIW-16 | No watch text uses a F22 forbidden word or a green state; UNKNOWN counts print "UNKNOWN", never 0 | `CutoverWatchWording.test.ts` |
| ACIW-17 | Capped tuple lists print "+N more"; each tuple links to Trace in the standard view | `CutoverWatch.test.tsx` |
| ACIW-18 | aiview receives masked addresses and pseudonymised devices on every watch route; unknown fields are withheld | `CutoverPrivacyTest` extended, controller test |
| ACIW-19 | A link needs `cutover_assessment_write` and `packet_analysis_read` and an existing case; a replay viewer cannot link | `CutoverWatchCaseLinkTest` |
| ACIW-20 | An expired or deleted case shows `CASE_EXPIRED_OR_DELETED`; readers without `packet_analysis_read` see the link count only | `CutoverWatchCaseLinkTest` |
| ACIW-21 | Linking or reading a watch issues no Packet Analysis read beyond `packet_analysis_case` id and state (repository call pinned by a mock) | `CutoverWatchCaseLinkTest` |

Build children (P1, in order; each its own lane):

| Child | Scope | Criteria | Tier |
| --- | --- | --- | --- |
| `aci_segmentation_step1__step2a_watch_storage` | Migration (number from `reserve-migration.sh`), repository, service, watch routes without uploads and links, retention, CLI | ACIW-1..8 | opus (migration) |
| `aci_segmentation_step1__step2a_marker_attribution` | Upload route, attribution by operator-named marker, counts, coverage, CLI upload | ACIW-9..14 | sonnet |
| `aci_segmentation_step1__step2a_watch_view` | Standard view only (no Estate work): watch list per segment, open/close form, per-target states, counts, tuples | ACIW-15..18 | sonnet |
| `aci_segmentation_step1__step2a_pa_link` | Link routes, view card, CLI | ACIW-19..21 | sonnet |
| `aci_segmentation_step1__step2a_pan_state_setting` | Deferred (section 5): starts after its measurement record | - | - |

Storage comes first; attribution and the Packet Analysis link follow it; the view follows attribution.

## 8. Open questions for the PO

| # | Question | Recommended | Others |
| --- | --- | --- | --- |
| Q-W1 | Who opens a watch and uploads at night? | A. Reuse `cutover_assessment_write` (security_admin, onboarding_admin). Pro: no new right, same people as step 1. Con: an operator on shift cannot upload. | B. New `cutover_watch_write` adding operator and operation_admin. Pro: the person at the cutover can act. Con: a new action, wider write surface. |
| Q-W2 | How is the marker kept? | A. Digest only; the browser may remember the marker column's position per header digest, never its values (F10 pattern). Pro: nothing typed is stored. Con: no reader can print the marker text later. | B. Store column and values, tier 2 redacted, withheld from aiview. Pro: every reader sees what was counted. Con: operator-typed text on the server. |
| Q-W3 | State-handling setting in 2a | A. `UNKNOWN` for every target until section 5's child. Pro: fail-closed, ACI-15 holds literally. Con: "no evidence either way" on every target. | B. Operator-declared value labelled `OPERATOR_DECLARED`. Pro: uses the team's knowledge (design 9). Con: configuration intent typed by hand is shown beside evidence. |
| Q-W4 | What does retention keep after 90 days? | A. The whole watch is deleted (Q7 "watch records" read literally). Pro: simple, matches Q7. Con: no record that a cutover was watched. | B. Keep the watch row and its upload counts; delete tuples and links only (assessment pattern, F13). Pro: history stays. Con: extends Q7. |
| Q-W5 | Segment delete while a watch is open | A. Refuse (`409`). Pro: evidence is not lost mid-cutover. Con: an extra step. | B. Cascade as assessments do. Pro: uniform. Con: deletes a running watch. |

## Cross-references

- `docs/design/ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md` (DRAFT) sections 5, 7, 9, 11
- `docs/design/PO_DECISION_RECORD_2026_11_14_ACI_SEGMENTATION_SUPPORT.md` (RATIFIED)
- `docs/design/RULE_OBJECT_USAGE_CONTRACT.md` (FROZEN) ROU-9
- `docs/design/PACKET_ANALYSIS_PORT_CONTRACT.md`, `docs/design/PO_DECISION_RECORD_2026_10_18_AIVIEW_PACKET_ANALYSIS_RUN.md`
- `docs/design/PAN_CONFIGURATION_API_ROUTE_GATE_ENTRIES.md`, `docs/design/PAN_VSYS_ZONE_UNIVERSE_2026_11_15.md`
- `PRIVACY_AND_DATA_HANDLING.md`
