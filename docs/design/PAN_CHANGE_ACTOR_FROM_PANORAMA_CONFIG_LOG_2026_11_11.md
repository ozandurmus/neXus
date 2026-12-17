# Palo Alto policy-change actor from the Panorama config log — design

**Status: DRAFT (2026-11-11; PO decisions D1-D7 ratified 2026-11-12 in
`PO_DECISION_RECORD_2026_11_12_PAN_CHANGE_ACTOR_FROM_CONFIG_LOG.md`).** The design stays DRAFT: its vendor semantics
(section 8) are not yet established and are not frozen by the decision record. Phase 1 is built under the decision
record, failing closed on every UNKNOWN. This version was written as docs only: no code, no migration, no gate row, and no
device command is added or sent by this document. The Product Owner approved starting this design on 2026-11-11
("Tasarımı başlat"). Every vendor semantic that official Palo Alto Networks documentation could not establish is marked
`UNKNOWN` (vendor semantics law) and is settled by the partial-first measurement of §9 before anything freezes. All
examples use synthetic names (`admin-a`, `DG-EXAMPLE`, `Rule-EXAMPLE`); no real host, address or administrator name
appears here.

## 1. The problem in one paragraph

The policy-changes screen shows `UNKNOWN (observed by collection)` as the actor of every Palo Alto rule change. For
Check Point the actor is a field the vendor's rulebase answer already carries. A Palo Alto rule in the running
configuration carries no "last modified by" field, so neXus has nothing to copy. The administrator's name does exist in
a different place: the Panorama **configuration log** records, for every configuration command, who ran it, when, and
on which configuration path. This design reads that log through the transport and gate rows neXus already has, and
joins its entries to the detected rule change. When the join is not certain, the screen says so (`UNKNOWN` or
`AMBIGUOUS`), never a guess.

## 2. What the code does today (finding 1)

| Step | Where | What it does |
|---|---|---|
| Collection | `ui2/worker/.../policy/PanoramaPolicyCollector.java` and `ui2/platform-core/.../policy/PanoramaPolicyMapper.java` | Reads the shared scope and each device group with `type=config&action=show&xpath=…` (running configuration; `PanPolicyGates.COMMANDS`). Maps each rule to a `Rule`; the rule's `uuid` attribute is kept when present. The mapper sets **no** `last-modified` and **no** `last-modifier` extra. |
| Snapshot | `PolicySnapshotRepository.save`, table `policy_snapshot` | One JSON snapshot per policy per collection. |
| Diff | DB trigger `fn_capture_policy_rule_history` (V120, replaced in V122/V132/V150) on `policy_snapshot` | Compares the new snapshot with `policy_rule_history_baseline`, writes one `policy_rule_history` row per added/modified/removed rule with the field diff in `changes`. **`changed_by` is copied from `rule.extras['last-modifier'][0]`; `changed_on` from `extras['last-modified'][0]`** (V150 lines 94-95). Rows are written inside the snapshot transaction; history is not modified afterwards (`PolicyChangeRepository` header comment). |
| Read | `PolicyChangeRepository` → `PolicyChangesService` (`out.put("changedBy", row.actor() blank ? UNKNOWN_ACTOR : row.actor())`, line 98; constant `UNKNOWN_ACTOR`, line 17) | `UNKNOWN_ACTOR` is shown whenever `changed_by` is null or blank. This is the Palo Alto case today. |
| Time | `fn_policy_change_time(changed_on)`; `observedAtCollection` | With no `changed_on` the screen shows the collection time and says "time observed at collection, not the change time". |
| Feed | `ChangeFeedService.policyRuleHistory` (actor from the same `changedBy`), `ChangeFeedService.evidence` (rows of `policy_change_evidence`), `ChangeFeedService.panConfig` (chunks of the firewall config log) | The note on the history source already says "the actor is the vendor's last-modifier where stored, else UNKNOWN". |
| Masking | `PolicyPrivacy` line 150: `changedBy` → `names.maskPolicyName("last-modifier", text)`; `EstateNameCatalog` line 374 classes `last-modifier` as a USER name | Any administrator name that reaches `changedBy` is already pseudonymized for aiview and masked views. |

### Comparison with Check Point (finding 1, second half)

| | Check Point | Palo Alto today |
|---|---|---|
| Actor source | `meta-info.last-modifier` and `last-modify-time` inside each rule of the `show-access-rulebase` answer (`CheckPointPolicyMapper` lines 186-187) | none in the rule |
| Where it lands | the rule's `extras` → trigger → `policy_rule_history.changed_by` / `changed_on`, plain text, masked at presentation | `changed_by` null → `UNKNOWN_ACTOR` |
| Extra evidence | `CpShowChangesReader` stores published-session summaries in `policy_change_evidence` with an admin **HMAC** only | `PanoramaConfigLogReader` stores config-log entries in the same table with an admin **HMAC** only, off by default |

So Check Point needs no join: the vendor puts the name on the rule. Palo Alto needs a join, and the one existing Palo
Alto reader stores the admin as a keyed hash, which cannot be shown as a name. That is the gap this design closes.

### What already exists for Palo Alto and is reused (not new)

- `PanoramaConfigLogReader` (`ui2/worker/.../diagnostic/`): reads the Panorama config log incrementally by
  `receive_time` cursor (seed once, then forward pages), redacts with `PanLogRedactor`, stores one
  `policy_change_evidence` row per entry (seqno, device-local time, admin HMAC, shape-checked command and result class,
  path HMAC, opaque device-group ref when the xpath names one). Off by default; reads only the one Panorama named by
  `UI2_POLICY_PAN_CONFIG_LOG_TRIAL_SOURCE` (PO partial-first rule, `PO_DECISION_RECORD_2026_10_18_POLICY_COMPLETENESS.md`
  §4). Whether the trial has run on the live system is a runtime fact this design did not read: UNKNOWN.
- The three gate rows `pan_policy_config_log_seed` (P-3), `pan_policy_config_log_enqueue` (P-2) and
  `pan_policy_log_job_get` (P-4): `SIGNED_OFF`, CLASS_0 read, scope `panorama`, created by migration V163 under the PO
  approval of 2026-10-18.
- For firewalls, the same literals under scope `pan_firewall` (`pan_syslog_collect_config_seed`,
  `…_config_enqueue`, `…_job_get`; V160, PO 2026-10-17) feed the stored `pan_config` chunks that
  `PanConfigEvents` turns into change events. The measurement of 2026-10-17 saw the field `admin` on all 39 firewalls.
- The ChangeFeed already has a source for them; what is missing is the link from an entry to a rule change.

## 3. Proposal in short

1. **Phase 1 — Panorama (device-group and shared rules).** Widen the existing Panorama config-log reader from one trial
   Panorama to the Panorama sources the PO names, with **no new command literal**: P-3, P-2, P-4 exactly as signed off.
   Add to what the reader keeps: the administrator's name for **configuration-change** entries only, and a keyed hash
   of the rule the entry's path names. Add a resolver step that links `policy_rule_history` rows to entries. The screen
   reads the resolved actor.
2. **Phase 2 — direct firewalls (rules local to a firewall).** No new literal either: the firewall config log is already
   collected (V160 rows). The same resolver reads the stored chunks. Limited by the measurement that `path` was present
   on only 6 of 39 firewalls (§8). Designed here, built after Phase 1 is measured.
3. **No new device command is required.** One optional narrower query is described in §7.4 and is **not** requested now.

## 4. How a log entry is joined to a detected change (finding 2)

### 4.1 Why the join is anchored on commits, not on collection time

The collector reads the **running** configuration (`action=show`). A rule appears changed in the next snapshot after the
**commit** that activated it. The administrator's `edit`/`set`/`delete` entry is written when the command is run against
the **candidate** configuration, which can be hours or days before the commit. A window of "since the previous
collection" would therefore miss the edit and, worse, could pick an unrelated later edit. The window is anchored on the
commit entries instead.

### 4.2 Algorithm (per `policy_rule_history` row H that is not an initial capture)

Inputs: H (container = the rule's section source, i.e. `shared` or a device group; phase pre/post; rulebase kind;
rule name; change type) and collection time C, the previous collection time P of the same policy (the baseline the
trigger compared against; how the resolver reads P is an implementation detail — UNKNOWN until built).

1. **Commit boundary.** Pair each `Submitted` `commit` entry (`command_class = commit`, `result_class = Submitted`) with
   its later completion (`Succeeded` or `Failed`) entry in the collected config log (by job reference when both carry one,
   else by the same administrator in log order). Exclude any commit whose outcome is `Failed`. Take the remaining
   (`Succeeded` or still-pending `Submitted`) commits of the same Panorama with device time in (P − margin, C + margin].
   None → the row is **deferred** (reason `NO_COMMIT_SEEN`) (also the outcome when the reader reported `BACKLOG` for that
   run: the log was not read up to C).
2. **Edit window.** From the previous non-failed `commit` entry before the first commit of step 1 (call its time B) up
   to the last commit of step 1 (call it E). If no earlier commit is stored (evidence floor later than P), the window
   start is not covered, or lies more than 30 days before E: the row is **deferred** (reason `WINDOW_NOT_COVERED`).
   A deferred row gets **no link**: it stays pending and the next run tries it again, until it is 14 days old (fix of
   2026-11-13: phase 1 stored these reasons as final answers, which the first measurement showed to be wrong). Only the
   outcomes of the table in step 4 and `RULE_REF_UNAVAILABLE` are stored. A partial window never produces a name.
3. **Candidates.** Entries in (B, E] from the same source with: `result_class = Succeeded`; a configuration-change
   command class (`add`, `clone`, `delete`, `edit`, `move`, `rename`, `set` — the documented `cmd` values); a rule
   reference equal to H's rule reference (§4.3); a command compatible with H's change type:

   | H change type | compatible commands |
   |---|---|
   | added | `set`, `add`, `clone`, `edit` |
   | removed | `delete` |
   | modified | `edit`, `set`, `move`, `rename` |

   `rename` carries two names (before/after) and neither is stored, so a rename can only match when the path names the
   old or new name; otherwise it is simply not a candidate.
4. **Outcome.**

   | Candidates | Outcome | Shown as |
   |---|---|---|
   | none | `UNKNOWN` (reason `NO_ENTRY`) | `UNKNOWN (observed by collection)` — as today |
   | one or more, all by the same administrator X, covered by a `Succeeded` commit | `MATCHED` | that administrator's name (masked by the existing privacy layer) |
   | one or more, all by the same administrator X, covered only by an uncompleted `Submitted` commit | `MATCHED` (outcome pending; re-evaluated on later runs) | `submitted by X, outcome pending` (X masked by the existing privacy layer) |
   | two or more different administrators | `AMBIGUOUS` | `AMBIGUOUS (n administrators before the commit)`; candidate names are **not** shown on the list (D6) |

   The commit's own administrator is a different fact (who activated the change) and is not used as the editor.

### 4.3 The rule reference (path → rule)

The entry's `path` (documented, up to 512 bytes) is a configuration path. Panorama's own policy reads use the same
path grammar (`…/device-group/entry[@name='DG-EXAMPLE']/…`), and `PanoramaConfigLogReader.DEVICE_GROUP_PATH` already
extracts the device group from it. For a rule edit the expected form (UNKNOWN until measured on Panorama, §8) is:

```text
/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='DG-EXAMPLE']/pre-rulebase/security/rules/entry[@name='Rule-EXAMPLE']
/config/shared/post-rulebase/security/rules/entry[@name='Rule-EXAMPLE']
```

The reader computes the reference **in memory** from the path and keeps only
`HMAC(domain "policy-change-rule-v1", container-ref | phase | rulebase-kind | rule-name)`; the resolver computes the same
value from H and compares. A path deeper than the rule (an edit of one field of the rule) still resolves to the rule
entry. A path that is cut at 512 bytes before the rule entry, names no rule, or names an object outside
`pre-rulebase`/`post-rulebase` (an address, a service) gives **no reference** and is not a candidate. Rule **names**
are the join key because the log path names the rule by `@name`, not by `uuid`; a rule renamed inside the same commit
window is therefore the weakest case (§4.2 step 3).

### 4.4 Time basis

`receive_time` is the device wall clock without a zone (Phase B §4.7); the feed reads it as `Europe/Istanbul` for
ordering (`PanConfigEvents.ORDERING_ZONE`). The window arithmetic above stays **inside** the device clock (commit
entries to commit entries), so a wrong zone does not shift the edit window. The comparison of the commit entries with C
and P does cross clocks; it uses a margin of 5 minutes, and a commit entry that falls outside it is not used. The
sub-second field `high_res_timestamp` (PAN-OS 10.0 and later, ISO-8601 style; whether it carries a zone offset is
UNKNOWN) could remove the zone assumption; the measurement of §9 checks it.

## 5. Frequency, timeout and result size (finding 2)

Unchanged from the signed-off rows; the proposal adds **no** call:

- Runs inside the policy job, which is admitted by `JobWindowPolicy` (windows 00/06/12/18, Europe/Istanbul) and shares
  the six-hour `policy_collection_domain` throttle: at most one run per Panorama per six hours for automatic jobs.
- Per run: seed (P-3) only the first time; otherwise at most 4 pages of `nlogs=1000` (P-2), each page followed by P-4
  polls every 2 s, at most 30 per page. Serial, one Panorama API key already held by the policy job.
- Timeout 30 s per call, no retry. Result bound 8 MiB per page; `nlogs` bound 5000 (the documented maximum; the reader
  uses 1000). At most 4000 entries per run; more is reported `BACKLOG` and the newest changes stay `UNKNOWN` until the
  next run catches up.
- Failure is closed: an API error, an unfinished job or an unreadable answer is `UNKNOWN`, the cursor does not move and
  collection continues without the actor.

Volume: the 2026-10-17 firewall measurement found about 92 percent of config-log entries were `commit-all` and about
60 KB per day for the fleet. Panorama volume is UNKNOWN; if 4000 entries per six hours proves too small, §7.4 is the
remedy.

## 6. What is stored (finding 2)

| Item | Stored | Notes |
|---|---|---|
| Administrator name, change-class entries only | **new**: column `policy_change_evidence.admin_name`, nullable | Only for `add`, `clone`, `delete`, `edit`, `move`, `rename`, `set` with result `Succeeded` and a rule reference. Commits, validations, failed commands and other commands keep the HMAC only. Shape-checked (length ≤ 128, no control characters) else NULL = `UNKNOWN`. Needs a PO decision: it reverses, for this one column, the "HMAC, never names" rule of 2026-10-18 (D2). |
| Administrator HMAC | existing `admin_ref` | unchanged; still the correlation key |
| Rule reference | **new**: `rule_ref_hmac` (64 hex), nullable | §4.3 |
| Commit marker | existing `command_class = commit`, `result_class` | needed by §4.2; commit rows are already stored |
| Link | **new** table `policy_change_actor_link(revision_id → evidence_ids, state MATCHED/AMBIGUOUS/UNKNOWN, reason, resolved_at)` | One row per history row; written by the worker (it holds the fingerprint key; the service does not need it). `policy_rule_history` is **not** modified. |
| Not stored | raw entries, `before-change-detail`, `after-change-detail`, `before/after-change-preview`, raw path, rule names, comments | as today (`PanLogRedactor` rule set) |

Presentation: `PolicyChangesService` reads the link; `MATCHED` puts the name into `changedBy`, which `PolicyPrivacy`
already masks as a `last-modifier` USER name for aiview and masked views (§2). `AMBIGUOUS` is a fixed string without
names. The new columns and table need entries in the audit presentation allowlist (`AuditPresentationAllowlist`) and
the privacy tests; the Check Point `changed_by` precedent (plain text, masked at presentation) is the model. **Retention (PO D5,
2026-11-12): the name lives as long as the policy history row it explains.** Implementation: a link row references the
evidence rows and cascades with its `policy_rule_history` row; the resolver clears `admin_name` from evidence rows that
no link row references once they are older than the 30-day edit lookback (§4.2 caps the edit window at 30 days, so such a
row can no longer explain a change). Neither `policy_rule_history` nor `policy_change_evidence` has a retention job today.

## 7. Command literals and the network-device command gate (finding 3)

Gate fields from `docs/AI_DEVELOPMENT_PROTOCOL.md` ("Network-device command gate"): 1 why, 2 class, 3
vendor/platform/shell/context, 4 timeout, 5 retry, 6 maximum frequency per endpoint, 7 session reuse, 8 unsupported
behavior, 9 secret-bearing output risk, 10 safe telemetry. Transport for all: `PAN_XML_API`, HTTP `POST` to the XML API
with the form parameters shown, the policy job's own API key sent as the existing transport already does for the
policy reads (`PanoramaApiRoutes.KEY_HEADER_NAME`); the key is never logged or stored.

### 7.1 Literals requested for this feature

| Id | Literal | Gate id | Status |
|---|---|---|---|
| P-3 | `type=log&log-type=config&nlogs=<n>` | `pan_policy_config_log_seed` | `SIGNED_OFF` 2026-10-18 (V163); **scope widening requested** |
| P-2 | `type=log&log-type=config&nlogs=<n>&dir=forward&query=(receive_time geq '<ts>')` | `pan_policy_config_log_enqueue` | `SIGNED_OFF` 2026-10-18 (V163); **scope widening requested** |
| P-4 | `type=log&action=get&job-id=<id>` | `pan_policy_log_job_get` | `SIGNED_OFF` 2026-10-18 (V163); **scope widening requested** |

The text is byte-identical to the signed-off rows. What changes is which Panorama sources the reader may read (today:
one trial source). Under `AGENTS.md` ("Network action taxonomy", PO amendment 2026-09-26) the PO's approval of the
exact literal is still the first decision (D1) because the use changes from a measurement trial to a standing read.

### 7.2 Gate fields (identical for P-3, P-2, P-4 except where noted)

| # | Field | P-2 (enqueue) | P-3 (seed) | P-4 (job get) |
|---|---|---|---|---|
| 1 | Why | read who/when/path of Panorama configuration commands to name the administrator of a detected rule change | establish the first cursor | fetch the asynchronous result of P-2/P-3 |
| 2 | Class | `utils/action_taxonomy.py` class 0 (read) | class 0 | class 0 |
| 3 | Vendor / platform / shell / context | `palo_alto` / `panorama` / `not_applicable` / `PAN_XML_API` | same | same |
| 4 | Timeout | 30 s | 30 s | 30 s per call |
| 5 | Retry | none | none | none |
| 6 | Max frequency per endpoint | ≤ 4 pages per Panorama per job window; automatic runs at most once per six hours; `<n>` digits 1-5000 (reader: 1000); `<ts>` matches `^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}$` (stored cursor) | once per Panorama, first run only | every 2 s until FIN, at most 30 polls per enqueued job; `<id>` digits only |
| 7 | Session reuse | the policy job's existing Panorama API key; serial | same | same |
| 8 | Unsupported behavior | API error, unfinished job or unreadable answer → `UNKNOWN`; cursor unchanged; collection proceeds without the actor; a returned entry older than the cursor → `QUERY_NOT_HONORED` | API error → `UNKNOWN`, no cursor stored | not `FIN` within the bound → `UNKNOWN` |
| 9 | Secret-bearing output risk | administrator names, paths with device-group/object/rule names, before/after previews, possible secrets inside previews; redacted on write by `PanLogRedactor`; this design stores the name only for change-class entries (§6); masked for aiview; never in a transcript (`JobTranscriptScope.withoutRecording`) | as P-2 | the answer carries the same entries; handled identically |
| 10 | Safe telemetry | `entries`, `resultBytes`, `enqueueToFinMs`, `pages` (note `PAN_CONFIG_LOG outcome=… reason=…`) | `entries`, `resultBytes`, `enqueueToFinMs` | `jobStatus`, `entries`, `resultBytes` |

New telemetry of this design (counts only, no names): per resolver run, `linked`, `matched`, `ambiguous`,
`unknown` by reason code.

### 7.3 Phase 2 (direct firewalls): no new literal

The firewall rows `pan_syslog_collect_config_seed`, `pan_syslog_collect_config_enqueue` and
`pan_syslog_collect_job_get` (scope `pan_firewall`, `SIGNED_OFF` 2026-10-17, V160) already run on their own schedule and
store the redacted entries as chunks. The resolver would read those stored chunks; the device is not called again. The
same widening question does not arise because nothing is added to the firewall reads.

### 7.4 Optional narrower query — NOT requested now

If the measured Panorama volume makes §5's 4000-entry bound too small, a filtered form could keep only
change-class entries, for example `…&query=(receive_time geq '<ts>') and (cmd neq commit)`. It is mentioned only so the
PO knows a fix exists. It is a **new canonical key** that needs its own gate row and approval. Whether the filter
syntax accepts `neq` on `cmd` for the API (the Monitor-tab filter and the CLI `show log config` list `equal` and
`not-equal` on `cmd`), and whether the commit entries the algorithm needs (§4.2 step 1) would still be returned, is
`UNKNOWN`; the filter would have to keep commits, so a plain `neq` of one value is not enough. No literal is proposed
for approval.

## 8. Vendor documentation and UNKNOWN list (finding 3)

Official sources read for this design:

- Config log fields (PAN-OS 11.1 Admin Guide, "Config Log Fields"):
  <https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/config-log-fields>.
  States: `cmd` is one of add, clone, commit, delete, edit, move, rename, set; `admin` is the administrator's user
  name; `client` is Web or CLI; `result` is Submitted, Succeeded, Failed or Unauthorized; `path` is the configuration
  path, up to 512 bytes; `before-change-detail` / `after-change-detail` exist in custom formats only; `seqno` is a
  64-bit counter with its own number space per log type; `dg_hier_level_1..4` and `dg_id` are device-group IDs
  (names resolvable with the `show dg-hierarchy` operation); `comment` is the audit comment of a policy rule change;
  `high_res_timestamp` exists from PAN-OS 10.0.
- API log retrieval parameters (PAN-OS 10.0 Panorama API guide; that release is end-of-life):
  <https://docs.paloaltonetworks.com/pan-os/10-0/pan-os-panorama-api/pan-os-xml-api-request-types/retrieve-logs-api/api-log-retrieval-parameters>.
  States: `log-type` includes `config`; `query` takes Monitor-tab filter syntax (URL-encoded); `nlogs` default 20,
  maximum 5000; `skip`; `dir=forward` oldest first, default backward; retrieval is asynchronous, `action=get` and
  `action=finish`. It states no rate limit and no result-size cap beyond `nlogs`.
- Retrieve Logs (XML API request types):
  <https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/retrieve-logs>. States: a
  request creates a job and returns its id; `action=get&job-id=` returns results only once the job is finished
  (`FIN`); the job is deleted after successful retrieval. It says nothing about Panorama versus firewall.
- Filter Logs (PAN-OS 11.1): <https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/view-and-manage-logs/filter-logs>
  (attribute, operator and value form; `and`/`or`; time clauses).
- Running versus candidate configuration: `action=show` reads the active configuration and `action=get` the
  candidate. This is the repo's own documented use (`PanPolicyGates`); the vendor page was not re-read for this draft.

`UNKNOWN` (each is closed by the §9 measurement, never guessed):

1. Whether Panorama's config log writes the same field names as the firewall measurement (`admin`, `cmd`, `result`,
   `path`) — the plan section 8 UNKNOWN, still open.
2. Whether `path` on a Panorama entry names the device group and the rulebase (`pre-rulebase`/`post-rulebase`) and the
   rule `@name` in the form of §4.3, and for which commands. On the firewall measurement `path` and `full-path` were
   present on only 6 of 39 firewalls and 19 of 3,900 entries carried a changed path.
3. The `cmd` value of a Panorama commit (`commit` is documented; the firewall measurement saw `commit-all` for pushes,
   which the documented list does not contain).
4. Whether editing a rule by a field (for example its source) writes the path of the rule entry or of the field.
5. Whether `high_res_timestamp` carries a zone offset; the device clock's zone (the product assumes `Europe/Istanbul`).
6. Whether a PAN-OS "revert", "load" or "import" writes entries that the `cmd` list does not name; such changes would
   appear in a snapshot with no candidate (outcome `UNKNOWN`, safe).
7. Any API rate limit; Panorama config-log volume per six hours.
8. Whether `rule-modification-timestamp` (already read per firewall by the hit-count call and stored in
   `FirewallHits.modifiedAt`) could narrow the window per rule. It gives no administrator. Not used by this design.

## 9. Rollout, safety and verification

1. **Phase 0 — measurement, no new code path.** The existing reader is switched on for the one trial Panorama
   (`UI2_POLICY_PAN_CONFIG_LOG_TRIAL_SOURCE`, an operational setting the PO or an engineering session on request
   changes; nothing in this document changes it). Evidence rows already carry `command_class`, `result_class`, the
   opaque device-group ref and the path HMAC. One review of those rows answers UNKNOWN items 1-3 without any new command.
2. **Phase 1 — build** after the PO accepts the decisions below: migration (`policy_change_evidence.admin_name`,
   `rule_ref_hmac`, `policy_change_actor_link`; next free `V*` number at build time), reader extension, resolver,
   `PolicyChangesService` read, allowlist and privacy tests. Migration dry run on the live database inside
   `BEGIN … ROLLBACK` before any rollout (standing rule). No-fabrication tests: no entry, one entry, two administrators,
   edit before the window, failed command, truncated path, `BACKLOG` run, initial capture.
3. **Partial-first.** The resolver is off by default and starts on the trial Panorama; widening is a separate decision
   after the result is reviewed (same rule as 2026-10-18).
4. **Phase 2 — firewalls** only after Phase 1 is measured and only for firewalls where `path` is present.
5. **Never a write.** Every call is a CLASS_0 read; nothing here edits, commits or installs on a device.

## 10. Decisions needed from the Product Owner (finding 4)

| # | Decision | Recommendation |
|---|---|---|
| **D1** | **Approve the exact literals** of §7.1 for standing use on Panorama sources beyond the trial source: `type=log&log-type=config&nlogs=<n>` (P-3), `type=log&log-type=config&nlogs=<n>&dir=forward&query=(receive_time geq '<ts>')` (P-2), `type=log&action=get&job-id=<id>` (P-4). Text unchanged; only the scope widens. | Approve; keep partial-first (one Panorama first). |
| D2 | Allow storing the **administrator name** (change-class entries only) in `policy_change_evidence.admin_name`, reversing the 2026-10-18 "HMAC only" rule for that one column. Without it the screen cannot show a name. | Yes; masked for aiview like the Check Point `last-modifier`. |
| D3 | Which Panorama is the first trial target, and when to run Phase 0 (an operational switch). | One Panorama, next window after approval. |
| D4 | `AMBIGUOUS` rule: two administrators edited the same rule before one commit — show `AMBIGUOUS (n)` (proposed), or show the **last** editor (a judgment, not a certainty). | Show `AMBIGUOUS`. |
| D5 | Retention of `admin_name` (same as the rest of `policy_change_evidence`, or a shorter period). | Same as evidence; confirm the evidence retention exists. |
| D6 | May the detail view (not the list) list the candidate administrators of an `AMBIGUOUS` change, to users who may see unmasked names? | Yes, detail only, audited like other unmasked reads. |
| D7 | Phase 2 (direct firewalls, stored chunks, no new command): build after Phase 1, or leave out. | After Phase 1, only if `path` is present. |
| D8 | §7.4 optional narrower literal: ask for it only if the measured volume needs it. | Do not ask now. |

## 11. Out of scope

Check Point (already has an actor), Fortinet and other vendors, NAT-rule actor semantics beyond what the rule
reference resolves, object (address/service) changes, any device write, and any change to how the snapshot or the
history trigger work.

## 12. Inputs read

`AGENTS.md` (command gate, privacy); `docs/AI_DEVELOPMENT_PROTOCOL.md` ("Network-device command gate"); `docs/design/POLICY_COLLECTION_COMPLETENESS_PLAN.md` (§6, §8);
`docs/design/PO_DECISION_RECORD_2026_10_18_POLICY_COMPLETENESS.md`; `docs/design/DEVICE_SYSTEM_LOG_MEASUREMENT_FINDINGS_2026_10_17.md` (§5);
`docs/design/DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md`; migrations V120, V122, V132, V150, V163; the classes named in §2.

## 13. Measurement record - first Panorama run, 2026-11-13 (counts only)

Commands: the three signed-off literals only (P-3 seed, P-4 poll; no P-2 page because the seed was the first run), through
the policy job of one manual collection of the one trial Panorama, started as aiview. Setting
`UI2_POLICY_PAN_CONFIG_LOG_TRIAL_SOURCE` on, run 04:10-04:21 device time, setting off again at 04:22. No name, host or path
is recorded here.

| Item | Count |
|---|---|
| entries read (seed) | 100, covering about 0.3 day |
| `commit-all` / Succeeded | 74 |
| `commit` / **Submitted** | 2 (no `commit` / Succeeded) |
| change entries (`edit` 5, `move` 6, `rename` 4, `set` 9) | 24, all with a `path`, 3 distinct administrators |
| change entries whose path gave a rule reference | 0 |
| history rows linked | 2000, all `UNKNOWN` / `NO_COMMIT_SEEN` (5742 more pending in the 14-day bound) |
| matched / ambiguous | 0 / 0 |

What it settles and what it does not (section 8): item 3 is partly answered - on this Panorama a commit is logged as `commit`
with result `Submitted`, so the phase-1 anchor (`commit` and `Succeeded`) never matched; whether a later entry completes it is
not known (the fix adds a counts-only telemetry of that). Item 2 is not answered - none of the 24 paths matched the rule-entry
form, and a count cannot tell an object edit from a field of a rule or another form; the fix adds counts-only path-kind
telemetry (`RULE_PATH`, `SHARED_RULE_PATH`, `RULE_FIELD_PATH`, `OTHER_OBJECT`, `UNMATCHED`) and commit-shape telemetry
(result per `commit` / `commit-all`, and whether a Submitted commit has a later Succeeded or Failed one by the same administrator in
the same read). The commit anchor of section 4.2 is not changed until that telemetry has been read.

## 14. Root cause of the all-UNKNOWN actor and the one-time backfill (2026-12-16)

PO 2026-12-16: the administrator of every Palo Alto rule change still shows `UNKNOWN`. Counts only, from the live evidence
that day: 7648 `PAN_CONFIG_LOG` rows, 6104 successful change-class entries, every one with `path_hmac`, **none** with
`rule_ref_hmac` or `admin_name`; so `PolicyChangeActorRepository.edits()` returned nothing and all 1985 links were
`UNKNOWN / NO_ENTRY`.

**Root cause.** Section 4.3 states that a path deeper than the rule still resolves to the rule entry, and the 2026-11-13
measurement (§13) saw that no path matched the rule-entry form. `PanRuleRef.fromPath` nevertheless matched the rule entry
*exactly* (the path had to end at `entry[@name='<rule>']`). A Panorama config-log entry for an edit names the changed
*field* of the rule (`.../rules/entry[@name='<rule>']/source`, `/action`, `/target/...`), so the reference was empty for
every such entry, `keepName` (which needs the reference) dropped the administrator name, and the join had no candidate.
The telemetry kind `RULE_FIELD_PATH` existed but was only counted, never resolved. The fix resolves any path that names a
complete rule entry of a `pre-rulebase`/`post-rulebase` security or NAT rulebase (device group or Shared) and continues at
a step boundary below it; a path cut inside the rule name, or that names no rule entry, still gives no reference.
The reference is the same canonical string and the same keyed hash as before, so the history side did not change.
Unresolved by this fix, stated plainly: a `delete` of one *member* of a rule field (path below the rule entry) is not a
candidate for a *modified* history row (section 4.2 step 3 lists `edit`, `set`, `move`, `rename` for it); that table is
unchanged and needs its own decision if such rows stay UNKNOWN.

**Backfill (PO 2026-12-16: "eski loglar cihazda duruyordur tekrar analiz et").** Entries stored before the fix keep no
rule reference, so the normal incremental read (cursor forward) never revisits them. The backfill reads the config log again
with the same literals and completes the stored rows:

| Aspect | Value |
|---|---|
| Start | `JobType` policy job in mode `CONFIG_LOG_BACKFILL`, `POST /api/v2/policy/sources/{id}/collect` with `{"mode":"CONFIG_LOG_BACKFILL"}`; `security_admin` only (403 otherwise, never aiview); never automatic, never scheduled, never queued by a discovery |
| Once | refused when a job of that mode for the source is active or `COMPLETED`; a `FAILED`/`REJECTED`/`CANCELLED` one (including "not approved") does not use it up |
| Exclusion | the per-source admission already refuses a job while another job of the source is active, so it never runs next to a normal collection of the same source |
| Source | the one trial source only (`UI2_POLICY_PAN_CONFIG_LOG_TRIAL_SOURCE`), one Panorama |
| Commands | P-2 and P-4 only (P-3 is never used: the cursor exists), text byte-identical, same session (the policy job's own API key), same redaction (`PanLogRedactor`), same `nlogs=1000`, same 30 s timeout, no retry, same 2 s / 30-poll bound per page |
| Time filter | `(receive_time geq '<ts>')` with `<ts>` = collection time of the first history row with no final answer, minus the join's 30-day edit lookback (device time); then paged by the newest second read, as the incremental read does |
| Page bound | 40 pages of 1000 per job (the approved text allows 4 per job window) |
| Storage | `saveBackfill`: insert, or complete in place on `(source, kind, entry_ref, container)` and only where `rule_ref_hmac` is null; cursor untouched; idempotent |
| Join | `PolicyChangeActorResolver.backfill`: rows since the start whose link is absent, pending an outcome, or `UNKNOWN / NO_ENTRY` are evaluated again; `MATCHED` / `AMBIGUOUS` links stay; an entry Panorama no longer holds leaves the row `UNKNOWN / NO_ENTRY` |
| Window | runs inside a policy job, so the `JobWindowPolicy` refusal (`OUTSIDE_JOB_WINDOW`) applies as for every config-log read |
| Telemetry | counts only: `PAN_CONFIG_LOG_BACKFILL outcome= entries= resultBytes= enqueueToFinMs= pages= withRuleRef=` and the `PAN_ACTOR_LINK` counts |

**Gate check.** The approved entries (V163, rows P-2/P-3/P-4, PO 2026-10-18; standing use per the 2026-11-12 record D1)
fix, in their field 6, the maximum frequency as "at most 4 pages per Panorama per job window; automatic runs at most once
per six hours" and `<ts>` as "the stored cursor". The backfill sends a `<ts>` that is not the stored cursor and reads up to
40 pages in one job. That is a change of the approved frequency and parameter bound, so it is **not** covered.

**Gate amendment row (APPROVED by PO 2026-12-16, `docs/design/PO_DECISION_RECORD_2026_12_16_PAN_CONFIG_LOG_BACKFILL_AND_CP_RETENTION_MEASUREMENT.md` D3; the registry text is NOT yet amended, see that record section 4 — an open contradiction; no capability gate file is changed by this document or its build).**

| # | Field | Proposed amendment of P-2 (`pan_policy_config_log_enqueue`) and P-4 (`pan_policy_log_job_get`) |
|---|---|---|
| 1 | Why | read the config log again once, so entries stored before the 2026-12-16 fix get their rule reference and administrator name |
| 2 | Class | CLASS_0 read, unchanged |
| 3 | Vendor / platform / shell / context | `palo_alto` / `panorama` / `not_applicable` / `PAN_XML_API`, unchanged |
| 4 | Timeout | 30 s per call, unchanged |
| 5 | Retry | none, unchanged |
| 6 | Max frequency | **once per source, ever**, started by a `security_admin` (not automatic); at most 40 pages of `nlogs=1000` in that job; `<ts>` matches `^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}$` and is the device-local time of the first unresolved history row minus 30 days (not the stored cursor); P-4 every 2 s, at most 30 polls per page |
| 7 | Session reuse | the policy job's own Panorama API key, serial, unchanged |
| 8 | Unsupported behavior | as P-2: an older entry than `<ts>` is `QUERY_NOT_HONORED`; any API error, unfinished job or unreadable page fails the job, rows already stored stay (idempotent), the job may be started again |
| 9 | Secret-bearing output risk | unchanged: same redaction, same single-page memory bound (each page is stored and dropped), nothing recorded in a transcript |
| 10 | Safe telemetry | counts above |

**The backfill is wired and gated.** It reads nothing unless `UI2_POLICY_PAN_CONFIG_LOG_BACKFILL_APPROVED`
is exactly `true` (property `ui2.policy.pan.config-log.backfill-approved`); without it the job fails fast with
`CONFIG_LOG_BACKFILL_NOT_APPROVED` and no device call. The PO approved the amendment on 2026-12-16; the policy deployment
manifest (`deploy/ui2/57-policy-deployment.yaml`) sets the flag to `true`, and a `security_admin` starts the job once from the
policy source row (the confirm dialog of the policy screen). How far back Panorama still
holds entries is measured by that run and reported as a date only (`oldestEntryDate` in the job note: the oldest `receive_time` read, which is Panorama's retention floor only when it is later than the requested start);
entries it no longer holds stay `UNKNOWN`.

## 15. Root cause of the still-UNKNOWN actor after G2550 and the backfill (2026-12-17)

Live counts on 2026-12-17, after the one-time `CONFIG_LOG_BACKFILL` job completed (counts only, from the orchestrator):
21,803 `PAN_CONFIG_LOG` rows (back to change time 2026-09-03). Every row has `admin_ref`, and every `set`/`edit`/`move`/`rename`/
`multi-clone` row has `path_hmac`. No row has `rule_ref_hmac` or `admin_name`. All 15,008 links are `UNKNOWN`
(`NO_ENTRY` 14,875, `RULE_REF_UNAVAILABLE` 133). G2550 (section 14) changed none of these numbers.

**Root cause: the wrong field and the wrong path form, not the hash key and not the column mapping.** The reader computed the
rule reference from the entry's `path` field and understood only the XPath form
(`/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='…']/pre-rulebase/…`). A PAN-OS config-log entry
carries its changed path in two fields (section 8, firewall measurement of 2026-10-17: `path` and `full-path` observed
together). `full-path` is the XPath form. `path` is the space-separated CLI form
(`device-group  DG pre-rulebase security rules  R [field …]`, two spaces before a name). This split is the usual PAN-OS
config-log shape. It is consistent with every count above: a `path` on every change row, and no reference from any of
them under either XPath rule. It is **not** confirmed by official documentation, which names only `path`, so it is a
`UNKNOWN`-tier vendor semantic until the next run's counts confirm it. The XPath patterns therefore never
matched a real `path`, either for a rule entry (the first build) or for a field below it (G2550). With no reference,
`keepName` dropped the administrator name, as section 6 designs it. `admin_name` is NULL only because `rule_ref_hmac` is NULL.
A name is stored only for a successful change entry that names a rule (D2; PO 2026-12-16 PCI-Q2 governs where it is
shown, not when it is stored). The other suspects were ruled out:

- Hash key: the same `HostnameFingerprint` produces `path_hmac`, which is present.
- Writer: `evidenceOf` does call the reference function.
- Columns: `save` and `saveBackfill` both write `rule_ref_hmac` and `admin_name`.

The fixture of every earlier test put the XPath form into `path`, so the tests could not see the gap. The backfill read the
same entries again with the same function and completed nothing. **Not measured; verify on the next run:** the vendor's
exact spacing and quoting of the CLI form on this Panorama. The `PAN_CONFIG_LOG … shapes paths=` note of a normal run
counts the kinds (`RULE_PATH`, `RULE_FIELD_PATH`, …, `UNMATCHED`). Before this fix a CLI-form rule path counted as
`UNMATCHED`; after it, as a rule path.

**Fix, part 1 (new entries).**

- `PanRuleRef.fromEntry(full-path, path)` reads the XPath form from `full-path` first. Otherwise it reads `path` in either
  form.
- The CLI grammar it reads:
  - `device-group <group> (pre|post)-rulebase (security|nat) rules <rule> [field …]`, optionally led by
    `devices localhost.localdomain`;
  - `shared (pre|post)-rulebase (security|nat) rules <rule> [field …]`.
- A name is one token or a quoted string. An unquoted name followed by a token that is not a lower-case keyword
  (`rules Web Servers`) is no reference, never the rule `Web`. Whether the vendor quotes names that contain white space is
  still `UNKNOWN`.
- The reference and its keyed hash are unchanged. `path_hmac` stays the hash of `path`, and the container ref and the
  identity key of the stored row do not change.
- The shape telemetry classifies the same way.

**Fix, part 2: relinking the stored evidence without a device read.** The stored rows keep no raw path, so their rule
reference cannot be recomputed, and no second backfill is allowed (gate amendment: once per source). Two keyed-hash
equalities answer instead. Neither is a guess: an equal keyed hash means an equal text.

1. *Path hash.* The resolver renders the rule's own entry path (no field) in each form the reader parses:
   - the XPath form;
   - the CLI form with one or two spaces, with and without the `devices localhost.localdomain` lead;
   - the name quoted when it holds white space.

   It keeps only the renderings that parse back to the same rule (test-enforced), and compares their keyed hashes
   (`policy-change-path-v1`) with a stored row's `path_hmac` when that row has no `rule_ref_hmac`. An entry whose stored
   path named a field below the rule cannot be recognised this way and stays a non-candidate.
2. *Administrator.* A candidate entry with no stored name is named by any stored entry of the same source with the same
   `admin_ref`: the same keyed hash means the same administrator text. Names come only from rows that D2 lets carry
   one, and `clearExpiredNames` (30 days) still bounds them. The name is copied into the link row, as for every match
   (D5).

If a candidate's administrator cannot be named, the history row is `UNKNOWN` with the new reason `ADMIN_NAME_UNAVAILABLE`.
It is never `MATCHED` to another administrator, and never `AMBIGUOUS` with a missing name. This also holds for new rows
whose name failed the shape check, which earlier dropped out of the candidate list silently.

**Re-evaluation.** Every resolve run, from stored rows only, after the normal pending batch:

- Which links: `UNKNOWN` with `NO_ENTRY` or `ADMIN_NAME_UNAVAILABLE`, written before the newest stored entry that
  carries an administrator name (`policy_change_evidence.observed_at`).
- How many: at most `RELINK_MAX_PAGES` (4) pages of 2000 per run, newest history row first.
- What changes: a link that finds an answer is replaced. One that does not keeps its answer, gets a new `resolved_at`
  (an evidence gap only touches it), and is not looked at again until a newer named entry is stored.
- `MATCHED` and `AMBIGUOUS` links are never re-evaluated.
- Telemetry: counts only, `relinkExamined=` on the `PAN_ACTOR_LINK` note.

Nothing changes for the device: no new command, literal, frequency, retry or context. There is no migration (the
link `reason` column takes any upper-case code), and the backfill stays as built.

**What to expect, stated plainly.**

- Stored rows can only be relinked once an administrator's name has been stored again: by a new change entry after this
  fix, within 30 days. Until then a candidate found by path hash gives `ADMIN_NAME_UNAVAILABLE`, not a name.
- Stored rows whose path named a field below the rule stay `UNKNOWN / NO_ENTRY`.
- The 133 `RULE_REF_UNAVAILABLE` rows (local or default sections, or a removed rule whose diff lacks its identity) are
  not affected.
- `multi-clone` is not a documented `cmd` value and is not a change command of section 4.2. Such entries are not
  candidates (unchanged; needs its own decision).

**Open contradictions (reported, not reconciled).**

1. `POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md` (FROZEN) has a closed `actorReason` list without
   `ADMIN_NAME_UNAVAILABLE`, so the service shows such a row as `UNCLASSIFIED`. That is safe, but adding the word needs
   that contract amended.
2. The same contract's `AUDIT_MATCHED` wording says "field-subpath and object edits are not linked". G2550 (XPath) and
   this fix (CLI form) link a field edit to its rule.
