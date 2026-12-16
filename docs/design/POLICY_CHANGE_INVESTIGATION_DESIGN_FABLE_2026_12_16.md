<!-- Fable consultation 2026-12-16T07:15:15Z, model claude-fable-5-2; unaltered output -->

# Policy Change Investigation: design consultation (Fable 5.2, 2026-12-16)

Status: DRAFT design input. Not a contract and not implementation authority.

## SESSION START

- **Role and movement:** ENGINEER acting as architect; `READ_ONLY_AUDIT` + `ARCHITECTURE`.
- **Baseline:** `CURRENT_STATE.md` is a checkpoint of 2026-11-26 (schema V273), 20 days old. The working tree is a detached HEAD at `b21a689da7` with only untracked docs and relay files.
- **Queue:** a search of `project/QUEUE.md` for change, history and actor terms returned nothing, so I found no queued item for this capability.
- **Scope in:** stored policy history, actor evidence, masking, RBAC and report reuse.
- **Scope out:** code, device commands, production data, project state, Graphify.
- **Not loaded:** `docs/history/**`, `project/*.json`, runtime data, the PAN mapper, chunk garbage collection (V262), the Reports R2 body.
- **Invariants:** opaque identifiers, intent is not runtime truth, UNKNOWN over invented certainty, AIView masking.
- **Tier:** High for this design; Normal (strong) for slice 1 once a contract is frozen.
- **Git lane and deployment:** none; local read only.

## 1. Evidence table

| # | Claim | Source | Confidence and limit |
|---|---|---|---|
| E1 | Only the latest parsed snapshot per policy is stored; there is no snapshot version table. | `V115__management_policy_snapshot.sql:2-7`; migration search for version/archive tables found none | High |
| E2 | History is written by a trigger that diffs each publication against one stored baseline per policy. | `V120__policy_rule_history.sql:18-21`, `V150__…renumbering.sql:44-99` | High |
| E3 | A publication with any entry in `failures` is not diffed and does not replace the baseline; nothing records the skip. | `V150:51` | High. `PolicySnapshot.ruleComplete()` (`PolicySnapshot.java:49`) tolerates advisory failures, the trigger does not; whether advisory failures reach the stored row is UNKNOWN |
| E4 | A rule key seen more than once on either side is skipped with no history row. | `V150:69-70` | High; this is an unrecorded gap |
| E5 | The rule key is `uuid:<vendor uid>`, or a `name:` fallback of source, section and rule name, flagged `identity_fallback`. | `V132__…bounded_memory.sql:19-20`, `V150:91` | High |
| E6 | A diff holds only the changed fields. Cells are stored as `{id, name}` references; object type, members and values are not stored. | `V121__policy_hit_counts.sql:12-27`, `V150:84-87` | High. A change inside an object produces no row; an object rename does |
| E7 | An added row carries the full after-state and a removed row the full before-state. | `V150:84-87` (the other side is NULL, so every key differs) | High |
| E8 | `changed_on` and `changed_by` come from the after-rule only, so a removed row has neither. | `V150:94-95` | High |
| E9 | Only Check Point supplies per-rule time and modifier: `last-modify-time` (posix milliseconds or minute-precision ISO, stored as a UTC instant) and `last-modifier`. | `CheckPointPolicyMapper.java:198-200, 220-235`; a search of the worker tree found no other writer | High for the code; vendor meaning of "last modifier" is not established by documentation in this repository |
| E10 | The modifier and time fields are excluded from the diff. | `V121:19` | High; they describe the rule object at collection, not the diff |
| E11 | Report time is the vendor time when it parses as a zoned instant, otherwise the collection time; the range is already half-open. | `V145__…indexes.sql:2-13`, `PolicyChangeRepository.java:68, 218` | High |
| E12 | A renumber-only change is suppressed and the first capture is marked `initial_capture`. | `V150:16, 83` | High; stored position can be stale |
| E13 | Layer context in history is the section source, section name and parent rule id; the layer's own id is not stored. | `V132:16-17`; `CheckPointPolicyMapper.java:196` | High; a layer filter today is a label match |
| E14 | Policy, container, source and target are opaque ids; targets carry `deviceId`; the Check Point package-to-device binding compares `install_on_ref` by exact equality. | `PolicySnapshot.java:146-166, 213-217`; `V185__…target_binding.sql:1-45` | High |
| E15 | Palo Alto actor comes from joining history rows to Panorama config-log entries, with states MATCHED, AMBIGUOUS, UNKNOWN. | `V208__policy_change_actor_link.sql:44-58`; `PolicyChangeActorResolver.java:28-51` | High for the code. The design doc is DRAFT under a ratified decision; one trial source is configured (`deploy/ui2/57-policy-deployment.yaml:159`) |
| E16 | That join reads device-local wall-clock times in a hard-coded `Europe/Istanbul` zone, resolves only rows up to 14 days old, and looks back 30 days. | `PolicyChangeActorResolver.java:47-51`; `V163__policy_completeness.sql:146-147` | High; the device zone is assumed, not evidenced |
| E17 | Check Point session evidence (`show-changes`) stores session uid, publish time in UTC, an admin HMAC, counts and a capped list of `{uid, type, op}`. It is off unless a trial domain is set, and its response shape is unmeasured. | `V163:133-160`; `CpShowChangesReader.java:42-62` | High for the code; I found no trial-domain setting in `deploy/` |
| E18 | The existing Policy Changes API has list, CSV and actor-candidates routes under `policy_read`; aiview gets the masked projection and a 403 on candidates. | `PolicyChangesController.java:15-52`; `SecurityWebMvcConfig.java:155-157`; `ActionRegistry.java:410-411` | High |
| E19 | The actor filter is a case-insensitive substring match on the projected value. | `PolicyChangesService.java:117-121` | High; this is search, not identity equality |
| E20 | Masking is fail-closed: actor becomes a pseudonym, comments are withheld, unknown fields are withheld. | `PolicyPrivacy.java:7, 118-124, 191-193` | High |
| E21 | I found no audit write for reading or exporting policy changes. Reports R1 audits one row per generate and per download and stores MASKED or RAW projection. | Search of `ui2/service` for export audit found only `ReportService.java`; `V190__reports_r1_report_run.sql:14-31` | Medium; a generic request audit elsewhere is UNKNOWN |
| E22 | Install evidence is one latest row per device: policy name text and install time. | `V60__device_policy_install.sql:6-13`; `PolicyInstallMonitoringService.java:23-66` (P1 contract FROZEN) | High; no install history, and the policy name is a label |
| E23 | ASA, FortiGate and local Palo Alto policy is derived on read from stored configuration and never enters `policy_snapshot`. | `LocalFirewallPolicyService.java:77, 129, 178` | Medium; inferred from the queries, write path not traced |
| E24 | No code prunes `policy_rule_history`; rows and their actor links cascade when the policy snapshot row is deleted. | `V120:4`, `V208:46`; search found deletes only in tests | Medium; whether V262 garbage collection deletes snapshot rows is UNKNOWN |

## 2. What current data can and cannot support

**Supported today**
- Rule-level added, removed and modified rows per policy, with changed fields and the object names as they were at capture.
- Check Point event time per rule; collection time for every row.
- Check Point last-modifier at collection; Palo Alto matched or ambiguous actor on the trial source.
- Masked and raw projections, CSV export, filtering by policy id and target device id.

**Not supported today**
- Proof that a named person made each difference (E8, E10): a modifier value says who last touched the rule object before collection.
- Actor or event time for a removed rule (E8).
- Object membership, protocol or port as of the change (E6); only the current snapshot's object definitions exist (`PolicySnapshot.java:205`).
- Detection of a change inside an object (E6).
- A complete-coverage statement (E3, E4): skipped publications and ambiguous keys leave no trace.
- Install state at change time, or any enforcement evidence (E22).
- Anything for ASA, FortiGate or local Palo Alto (E23).

**A defect-class finding worth its own ticket:** when a diff arises without the rule itself being edited (for example a referenced object is renamed), the row is filed under the rule's old vendor timestamp and old modifier (E6, E8, E11). A query for the day it was observed misses it, and the row names someone who did not make that change.

## 3. Feature draft

### 3.1 Workflow and filters

1. **Scope picker, by identity.** The user picks management source, then container, then policy; or starts from a target device and gets the policies bound to it (E14). Text search only produces a candidate list. More than one candidate means the user must choose; nothing is joined on a label.
2. **Time.** Local start and end plus an IANA zone, converted once to instants; the interval is `[start, end)`. A local time that does not exist is rejected; an ambiguous one requires the offset.
3. **Administrator.** A picker of the exact actor values present in scope and range. Free text returns candidates; several candidates are never merged. The report prints the exact selected set.
4. **Other filters.** Vendor, layer (labelled "layer name as recorded", E13), change type, changed field, attribution grade, time basis.

**Time rules**

| Case | Behaviour |
|---|---|
| Vendor instant present | Row is in range when the instant is in `[start, end)`. Time basis `VENDOR_LAST_MODIFIED` |
| No vendor instant (removed rules, Palo Alto) | The change happened somewhere before `collected_at`. Row is included when `collected_at` is in `[start, end + allowance)`, marked `TIME_UNCERTAIN`. The allowance is shown and defaults to 24 h |
| Vendor date without zone | Shown as text, never used as an instant; treated as the row above |
| Vendor time later than collection | `TIME_INCONSISTENT`; both shown; placed by collection time |
| Vendor time older than an earlier diffed batch of the same policy | `STALE_VENDOR_TIME`; placed by collection time; actor not attributed |
| Device-local time with assumed zone (E16) | Shown with `zone: ASSUMED` |

### 3.2 Attribution grades

| Grade | Meaning | Source |
|---|---|---|
| `AUDIT_MATCHED` | One administrator's audit entries name this rule in the commit window | Link state MATCHED (E15) |
| `AUDIT_AMBIGUOUS` | Two or more administrators; count shown, names only to non-aiview roles | Link state AMBIGUOUS |
| `LAST_MODIFIER_ONLY` | The identity was the rule's last modifier at collection. It does not prove authorship of each difference | Check Point `changed_by` (E9) |
| `NOT_ATTRIBUTABLE` | A modifier exists but is stale, or the rule was removed | E8 and the stale rule above |
| `UNKNOWN` | No evidence | Everything else |

A report for one administrator always carries a second count: changes in the same scope and range graded `AUDIT_AMBIGUOUS`, `NOT_ATTRIBUTABLE` or `UNKNOWN`. Without it, absence reads as completeness.

### 3.3 Report content

Per row:
- Policy, container, source and targets by opaque id with masked or raw label.
- Layer and section as recorded; rule key, with a flag when it is a name fallback; position "as last recorded".
- Change type, event time with basis, collection time.
- Actor and grade.
- Before and after for source, destination, service, action, enabled; each field marked `CHANGED` or `UNCHANGED`.
- Context status for unchanged fields:
  - `REPLAYED`: rebuilt forward from the rule's added or initial-capture row through later diffs, and it agrees with a backward replay from the current snapshot.
  - `FROM_CURRENT_SNAPSHOT`: no starting row exists (rule predates history).
  - `INCONSISTENT`: the two replays disagree; both are shown.
  - `UNAVAILABLE`.
- Object status per reference: `NAME_AT_CAPTURE` always; `DEFINITION_NOW` with type, protocol and port only when the current snapshot resolves the same id; `GONE_NOW`; `UNRESOLVED_AT_CAPTURE`. A definition is never labelled as historical.
- Three independent statuses:
  - Configuration: `EVIDENCED_AT_COLLECTION`.
  - Installation: the P1 monitoring state as of now, with "at change time: UNKNOWN".
  - Enforcement: `NOT_EVALUATED`.

A removed row shows its before-state and an explicit "after: rule absent; actor and time UNKNOWN". A rule whose first row is an initial capture shows "before: not captured".

**Coverage panel**
- Policies in scope, and for each the last complete collection time and the current snapshot's failure list.
- Whether a history batch exists in range.
- Count of name-fallback rows and of initial-capture rows hidden.
- The 500-row batch bound, if hit.
- The standing limits: object-content changes not detected; skipped publications and ambiguous keys not recorded (E3, E4); history start date per policy.

### 3.4 Related changes (hypothesis view)

- **Candidates:** within one policy, one collection batch and one section group, a removed or modified rule R and added rules A1..An.
- **Match:** by exact object-reference id only. For each of source, destination and service, A's ids are a subset of or equal to R's before-ids; same action and enabled state.
- **Output:** per cell, `REFS_RETAINED`, `REFS_DROPPED`, `REFS_INTRODUCED`.
- **Confidence:** HIGH when every cell is a subset, the action matches and positions are adjacent; MEDIUM when one cell introduces ids; otherwise not shown.
- **Not evaluated:** negated cells, "any", groups and name-fallback rows give `NOT_EVALUABLE`; a batch over a fixed row budget gives `NOT_EVALUATED`.
- **Labelling:** "Possible split, reference-level hypothesis. Not attribution. Not a traffic delta: rule order, overlapping rules and object contents are not evaluated."
- **Isolation:** it never merges rows and never changes counts.

### 3.5 Authorization and privacy

- Reuse `policy_read`, the `PolicyPrivacy` projection and the candidates rule (E18, E20). All filters are typed parameters; there is no browser-supplied SQL.
- An aiview user picks actors by pseudonym only; the actor text search runs on projected values, as today.
- Audit one row per report run and per export, storing filter ids and the actor selection as an HMAC, not a name.
- **Unresolved, not decided here:**
  - Whether naming an administrator needs a stricter action than `policy_read`.
  - Whether aiview may filter by actor at all.
  - Whether audit of this read is required (E21).

### 3.6 Coverage matrix

| | Check Point (management) | Palo Alto (Panorama) | ASA, FortiGate, local Palo Alto |
|---|---|---|---|
| Rule history | Yes | Yes | No (E23) |
| Rule identity | Vendor uid | Uid when supplied, else name fallback (mapper not inspected) | n/a |
| Event time | UTC instant, millisecond or minute | None; collection time | n/a |
| Actor | Last-modifier only | Audit join on trial source | n/a |
| Audit events | Session-level, off, shape unmeasured | Config log, per rule reference | n/a |
| Removed-rule actor | UNKNOWN | Possible through a delete entry | n/a |
| Install evidence | Latest install time per gateway | Commit entries only; no push proof | Saved-state relation (ASA) |

**Synthetic examples**

| Case | Expected report |
|---|---|
| Split into two narrower rules | Row 1 modified, rows 2 and 3 added; related-changes HIGH; each row graded on its own |
| Removed rule, no actor | Before-state shown; actor UNKNOWN; `TIME_UNCERTAIN` |
| Several edits between snapshots | One modified row with the net diff; `LAST_MODIFIER_ONLY`; note "net of all edits since the previous baseline" |
| Unresolved service object | Name at capture shown; protocol and port UNKNOWN |
| Edited 23:50, collected 00:10 | In the 15th's report by vendor time; collection time shown separately |
| Incomplete snapshot | Coverage panel flags the policy; no "no changes" statement for it |

### 3.7 Sample synthetic report

```
Policy Change Investigation   range [2026-12-15T00:00, 2026-12-16T00:00) Europe/Istanbul
Scope: POLICY-A (policy 7c1e…), POLICY-B (policy 91af…)   Actor: USR-0412 (exact, 1 value)
Coverage: POLICY-A complete at 2026-12-16T00:10+03:00; POLICY-B LAST COLLECTION INCOMPLETE
Attributed rows: 3    Same scope, not attributable to anyone: 2

#1 POLICY-A / layer "Network" (as recorded) / rule uuid:…a1 / pos 14 (as last recorded)
   modified   event 2026-12-15T23:50+03:00 VENDOR_LAST_MODIFIED   collected 2026-12-16T00:10+03:00
   actor USR-0412   grade LAST_MODIFIER_ONLY
   source       UNCHANGED  NET-SYN-10 (DEFINITION_NOW 192.0.2.0/24)        context REPLAYED
   destination  CHANGED    {SRV-SYN-1, SRV-SYN-2} -> {SRV-SYN-1}
   service      UNCHANGED  svc_syn_a (NAME_AT_CAPTURE; protocol/port UNKNOWN: GONE_NOW)
   action       UNCHANGED  Accept     enabled UNCHANGED true
   config EVIDENCED_AT_COLLECTION | install now: OUT_OF_DATE, at change: UNKNOWN | enforcement NOT_EVALUATED
#2 POLICY-A / rule uuid:…b7   added   (same event time)   USR-0412 LAST_MODIFIER_ONLY
   destination {SRV-SYN-2}   service {svc_syn_b: DEFINITION_NOW tcp/443}
   Related (hypothesis, HIGH): possible split of #1; destination REFS_RETAINED SRV-SYN-2
#4 POLICY-A / rule uuid:…c3   removed   event UNKNOWN (TIME_UNCERTAIN, collected 00:10)
   actor UNKNOWN   before: full state shown   after: rule absent
```

## 4. Gaps, UNKNOWNs and Product Owner decisions

| Priority | Gap or UNKNOWN | Decision needed |
|---|---|---|
| 1 | Completeness cannot be stated: skipped publications and ambiguous keys are unrecorded (E3, E4). | Approve a capture ledger (schema) |
| 2 | Removed rules have no actor or time (E8). | Approve storing the before-rule's modifier, labelled "last modifier before removal" (schema, trigger) |
| 3 | No object definitions at change time (E6). | Approve storing definitions of objects referenced by changed cells (schema, privacy review) |
| 4 | Stale vendor time misfiles rows (section 2). | Treat as a fix inside slice 1 at read time, or as a trigger change |
| 5 | Check Point has no audit-grade actor. Session evidence exists but is off, unmeasured, and may lock the management server (E17). | Whether to run the measurement; any other audit read is a new command and unapproved |
| 6 | Palo Alto actor join covers one source, 14 days, assumed zone (E16). | Rollout and the zone source |
| 7 | Layer id not in history (E13). | Add to capture context (schema, trigger) |
| 8 | Audit of report access and a stricter action (section 3.5). | Three authorization decisions |
| 9 | Whether V262 deletes snapshot rows and their history (E24). | Engineer check, then a retention statement |
| 10 | Vendor meaning of Check Point "last modifier" (E9). | Vendor documentation research before any contract cites it |
| 11 | ASA, FortiGate, local Palo Alto have no history (E23). | Out of scope, or a separate build |

## 5. Smallest-first proposal

**Slice 1: investigation view on retained data.** No schema change, no command, no new path. It needs a short FROZEN contract because it defines evidence grades; the `LAST_MODIFIER_ONLY` wording is blocked on gap 10's vendor documentation research.

- `PolicyChangeRepository`: add the uncertain-time inclusion and the stale-vendor-time test; add a replay read by `(policy_id, rule_key)` using the existing `policy_changes_rule_revision` index.
- New `PolicyChangeInvestigationService` beside `PolicyChangesService`: grades, time basis, replay, current-snapshot object lookup, coverage panel.
- `PolicyChangesController`: one typed GET route plus CSV, mapped in `SecurityWebMvcConfig` to `policy_read`.
- `PolicyPrivacy`: closed vocabularies for the new enum fields, fail-closed.
- Frontend: an investigation tab on the Policy Changes screen; `tests/fixtures/uitest/` updated.
- **Focused tests:**
  - Boundaries: rows at `start`, at `end`, a DST gap and overlap.
  - Time: removed rule collected after midnight; vendor time later than collection; stale vendor time not attributed.
  - Replay: forward and backward agree; a broken chain gives `UNAVAILABLE`; initial capture gives "before: not captured".
  - Objects: `GONE_NOW` gives no protocol or port; an address-like name gives no semantics.
  - Actors: an exact selection never merges two values; ambiguous names withheld from aiview; candidates stay 403.
  - Coverage: an incomplete snapshot blocks the "no changes" statement; the 500-row bound is reported.
  - Masking sweep added to the existing Aiview sweep tests.
  - Existing `PolicyChangeReportSchemaTest` and `PolicyRuleHistorySchemaTest` stay green.

**Later slices**
- **Slice 2 (schema, needs contract and approval):** gaps 1, 2, 3, 7; audit row for run and export.
- **Slice 3 (collection approvals):** gaps 5 and 6.
- **Slice 4:** related-changes view; a Reports template, which needs an R1 contract amendment because the template list is a closed check (`V190:28`).

**Validation gates.** Automated tests prove the logic on synthetic fixtures. Real-environment evidence is separate: one PO-attended run under aiview on a known change day, reporting counts and grades only.

## SESSION CLOSE

- **Completed:** read-only audit and design draft, delivered as this reply.
- **Inspected:**
  - Migrations V115, V120, V121, V132 (head), V145, V150, V163, V185, V190 (head), V208, V60 (head).
  - `PolicyChangeRepository`, `PolicyChangeActorRepository`, `PolicyChangesService`, `PolicyChangesController`, `PolicyPrivacy`, `PolicySnapshot`.
  - Parts of `CheckPointPolicyMapper`, `PolicyChangeActorResolver`, `CpShowChangesReader`, `PolicyInstallMonitoringService`.
  - Search results in `ActionRegistry`, `SecurityWebMvcConfig`, `LocalFirewallPolicyService`.
  - The start of `CURRENT_STATE.md` and the header of the untracked Neon review.
- **Changed:** nothing. No source, project state, Git, deployment, device or production data was touched; no tests were run; no memory was written.
- **Tests and privacy gate:** not run; no artifact was created. This text uses only synthetic labels.
- **Reported, not reconciled:** the trigger and `ruleComplete()` disagree on advisory failures (E3); the V185 comment says snapshots are never deleted while V262 was not inspected (E24); `CURRENT_STATE.md` predates today by 20 days.
- **State updates:** none. `AI_HANDOVER.md` was not rewritten because this consultation forbids edits.
- **Next:** PO decisions on section 4 rows 1 to 8, then a `CONTRACT` movement for slice 1 at High tier, in a fresh session. A queue item needs adding through `tools/delivery/project_queue.py`.
- **Merge decision:** not applicable; nothing to commit.
- **UI effect:** none.


<!-- stderr -->
Warning: this sign-in can end at any time from now until 2026-12-19. Renewing it does not move that date. Run claude auth login now, or use claude setup-token for unattended jobs.
