# Rule object usage - amendment: the accumulated usage ledger

**Status: FROZEN** 2026-11-30 (PO session approval, D16). Amends
[RULE_OBJECT_USAGE_CONTRACT.md](RULE_OBJECT_USAGE_CONTRACT.md) (FROZEN 2026-11-13) as written below. The PO decisions
D1-D17 in section 1 are binding and override any recommendation or alternative in sections 4-16 that differs from them
(notably D9 tolerance and D11 backfill). No new device command follows from this amendment. Examples are synthetic
(`FW-TANGO-04`, `192.0.2.x`).

Controlling texts read for this draft: the ROU contract (FROZEN), `POLICY_INSIGHTS_DESIGN_2026_11_24.md` (FROZEN) and
`PO_DECISION_RECORD_2026_11_24_POLICY_INSIGHTS.md`, `POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` (DRAFT; read as context, not authority)
(DRAFT - cited as a dependency only, never as authority), `OfflineAnalysis.java`, `OfflineCsv.java`, the policy
mappers, `PolicyHitCounts.java`, migrations V115, V120, V121, V146, V155, V217, and AGENTS.md (raw-evidence,
UNKNOWN/fail-closed, identity, sensitive-identity laws).

## 0. In short

- The PO's idea: Overwatch keeps, for every rule of a policy and every object in it (down to group members), **when it
  last carried traffic**, accumulated over many uploads, and shows it on the whole policy table. Policy Insights then
  proposes removing objects that carried nothing for long enough and narrowing over-broad objects to what was observed.
- **Rule-level last hit is already collected** (counters, section 2). The ledger is about **objects inside a rule**.
  Rule counters are used only as an input.
- **Scale decides the design.** The estate produces billions of log rows per day. A browser upload of raw rows cannot
  work. The recommended phase 1 is **S1: a pre-aggregated daily export** from the bank's log platform, one row per
  distinct (day, gateway, rule identity, source, destination, service, action) with a count, uploaded once a day
  (section 4). Its size is **UNKNOWN until one sizing query and one sanitized sample are measured**.
- The ledger stores **aggregates only**: per rule and object, first seen, last seen, count and covered days. No raw row,
  no file (ROU-5 stays).
- "Not seen" counts **covered days**, never calendar days. A day counts for a rule only when every gateway enforcing it
  was uploaded for that day and the rule logs. A rule that does not log is `NOT_EVALUABLE`, never unused.
- Identity is never reattributed by name. A re-created rule starts a new history.

## 1. PO decisions recorded (2026-11-30, PO session)

| Id | Decision |
| --- | --- |
| D1 | Removal proposals only after **90 covered days**. Before that an object shows **"Under observation, not seen for N days"** (N = covered days, section 6). |
| D2 | Daily feed = **manual daily upload** first. No Splunk pull, no syslog receiver now. **Re-uploading a day must not double count.** |
| D3 | **Contract first** (this draft, Opus); ledger implementation only after PO approval of this draft. |
| D4 | (Scale correction, 2026-11-30) Billions of rows per day: design around **reduction at the source**; compare S1 and S3; **recommend S1 as phase 1**, ledger sized for distinct tuples per day. |
| D5 | (Goal correction, 2026-11-30) Rule-level last hit is already collected and is **not** the goal. **No vendor hit-counter command is proposed.** The goal is object level. |
| D6 | (Q1, PO 2026-11-30 morning) Phase 1 intake is **S1**, the daily pre-aggregated full tuple with count and first/last time. S2 stays a declared fallback only if the sizing numbers show S1 does not fit. |
| D7 | (Q1a) Gateway identity in the log is resolved through an **alias table confirmed once by a security_admin** (6.2 option A); exact equality on the stored value. |
| D8 | (Q1b) The ledger day is cut by **one installation setting, default UTC**; every upload manifest states it. |
| D9 | (Q2a) **A small error rate is tolerated.** The PO expects standard logs to leave no unattributable rule, but a tolerance applies: an installation setting for the unattributable-row ratio per gateway-day (the ratio value is set from the first real month; until then the screen shows the measured count and ratio per day, and a day above the setting is `DEGRADED`). Replaces the zero-tolerance recommendation. **The setting exists** (V365, 2026-12-09; PO rule 2026-12-02 "configurable, not constant"): `unattributable_tolerance_bp` in `rou_ledger_settings`, whole hundredths of a percent, default 0 (any unattributable row of an upload makes its gateways `DEGRADED`, today's behaviour), bounds 0 to 10000; set by a `security_admin` in the Daily uploads panel ("Evidence thresholds") or with `nexus-cli rou-ledger-settings-set`. The coverage words follow it at the next recompute of a day (a stored word is not rewritten); the gateway calendar's `DEGRADED` day reads it only above 0. A share exactly at the setting is not above it. |
| D10 | (Q3a) **Cisco ASA is out of the ledger in phase 1** (`NOT_EVALUABLE`, no stable rule identity) until a measurement record of the bank's ASA logs exists. |
| D11 | (Q3b) **Historical (backfilled) logs count in full.** The PO's goal includes analysis of past logs: a recorded hit is a real hit. Backfilled days count toward D1 for every rule, not only rules unchanged in the period. Attribution uses the snapshot in force on that day when one exists, otherwise the nearest earlier snapshot, and such days are marked `SNAPSHOT_NEAREST` per rule-day. Replaces the "unchanged rules only / `MEMBERSHIP_ASSUMED`" recommendation. |
| D12 | (Q4) Whole-policy mode is **amended in place** (section 8) with the new ROU-8 text. |
| D13 | (Q5a) Engine comparison cost: **measure first** (G1169 memory record and the first real export), then choose full or sampled comparison. |
| D14 | (Q7) Two separate columns: **"Last hit (counter)"** and **"Last seen in logs"**. |
| D15 | (Q8a) PO Q6 (90 days) covers **tuple-derived observed value sets only**; per-object aggregates (first/last seen, counts) and rule-day coverage are kept while the policy exists and 400 days after a rule or member is removed (section 11). |
| D16 | (PO 2026-11-30 morning) **Freeze approved**; implementation proceeds slice by slice: measurement and storage slices first (L1-L4), intake slices (L5-L6) after a sanitized Check Point log sample has a measurement record. |
| D17 | (PO 2026-11-30, priority 1) **Rows bind to policies by rule identity, never by device.** The log carries the rule identity (Check Point `rule_uid` and `layer_uuid`, Palo Alto `Rule UUID`); the stored snapshots and their assignment are in the database, so an upload is attributed to the stored policy that contains each row's rule identity, independent of the device IP or name, and the operator selects nothing on the screen. One upload may span several policies. The gateway alias table of D7 is not needed for attribution; it remains only for rule-day coverage (which enforcing gateways a day covers, section 6.4-6.6) and is not built before coverage needs it. Only an upload without a rule column still asks for the policy (engine-only attribution). |

## 2. Verified repository facts

| # | Fact | Source |
| --- | --- | --- |
| R1 | Rule hit counters are stored **inside the stored policy snapshot**: table `policy_snapshot` (one row per `policy_id`, latest snapshot only, JSONB `snapshot`), per rule field `hitCounts` = `HitCounts(hits, firstHit, lastHit, source, collectedAt, level, firewalls[])`, with a per-firewall breakdown `FirewallHits(deviceId, context, hits, firstHit, lastHit, createdAt, modifiedAt, collectedAt)`. Null means insufficient evidence, never zero. | `V115__management_policy_snapshot.sql:2-7`; `PolicySnapshot.java:170-200` |
| R2 | Check Point counters come from management (`show-hits true`; value, first/last date, level; source `mds`; no per-gateway breakdown). Palo Alto counters are read per firewall and VSYS and summed only when every target answered, joined by rule name; an ambiguous name is not joined. Gate rows: V121 (drafted), V124 (CP), V155 (PAN signed off). | `PolicyHitCounts.java:55-106`; `CheckPointPolicyMapper.java:205`; V121, V124, V155 |
| R3 | Counters have no window start and no time series; they are excluded from rule history. A counter-samples storage contract exists only as **DRAFT - DO NOT FREEZE** (cited as a fact, not authority). | `V121__policy_hit_counts.sql:9-12`; `POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` |
| R4 | Cisco ASA and FortiGate hit counts are not collected. | Policy Insights design F11 |
| R5 | The rule table already shows hits and last hit from the counters ("Not collected", "None recorded", UNKNOWN). | `ui2/frontend/src/screens/PolicyRuleViewer.tsx:145-160` |
| R6 | Offline analysis reads one CSV once, in memory: 100 MB, 2 000 000 rows, 500 000 distinct rule/value aggregates per analysis, gzip counted on decompressed bytes. | `OfflineCsv.java:12-13`; `OfflineAnalysis.java:19,65,192` |
| R7 | Today's **whole-policy** mode attributes rows **by the lookup engine only**: the log's rule column is read for attribution only in one-rule mode (`logRule` is computed only when a rule was chosen). It returns per rule `flowCount`, first/last time, top observed values, a flat `unseenMembers` list (over 1 000 entries makes the rule UNKNOWN) and a narrowing for broad rules. Per-object states (`objectUsage`) exist **only in one-rule mode** (cap 2 000 entries). | `OfflineAnalysis.java:85-88,147-152,227-283,297-301` |
| R8 | Stored analysis = one aggregate JSON document per upload; a CHECK forbids `rows`, `raw`, `file`, `csv`, `mapping`, `headers`. | `V146__policy_offline_analysis.sql` |
| R9 | Rule identity in the snapshot: Check Point `ref(section, uid)`; Palo Alto `ref(id, uuid or name)`; FortiGate `ref(device, vdom, policyid)` with the FortiGate uuid in `uuid`; **Cisco ASA `ref(snapshot, section, acl, line number)` - a position, not a stable identity**. | `CheckPointPolicyMapper.java:145,188`; `PanoramaPolicyMapper.java:199`; `FortiGatePolicyMapper.java:224-227`; `AsaPolicyMapper.java:276` |
| R10 | Rule history is recorded per `rule_key` = `uuid:<uuid>` when present, else a source/section/name fallback flagged `identity_fallback`; changes are rule fields with refs resolved to names. **Group membership changes are not recorded per rule.** | `V120__policy_rule_history.sql:2-30,26-34` |
| R11 | Stored rule log setting (`Rule.log`): Check Point = the resolved track type, plus `track-*` extras; Palo Alto = `start=<..>, end=<..>` plus the `log-setting` extra; FortiGate = `logtraffic` as collected; ASA = `log` when the ACE has the log keyword, else empty. | `CheckPointPolicyMapper.java:195,205`; `PanoramaPolicyMapper.java:188,206`; `FortiGatePolicyMapper.java:462`; `AsaPolicyMapper.java:281` |
| R12 | Stored cutover tuples are purged after 90 days by an hourly job (precedent). PO Q6 (2026-11-24): uploaded log tuples are kept 90 days, encrypted, deleted on demand; limits set after a memory measurement. | `V217__cutover_assessment.sql`; `CutoverFlowRetention.java`; PO record 2026-11-24 Q6 |
| R13 | Policy Insights types implemented: I1-I12. The frozen catalogue's **I13 "Unused member inside a used rule"** (With logs: SUPPORTED) has no implementation yet. | `PolicyInsights.java:52`; Policy Insights design section 4 |

## 3. What the ledger is

For one **ledger scope** (one stored policy, `policy_id`), the ledger accumulates, across daily uploads:

- per **rule** (by ledger rule key, section 7): covered days, days with traffic, first and last day with traffic, flow
  count, and the coverage word of every day (section 6);
- per **rule x object** (every expanded object and group member of the rule's source, destination, service and
  application cells, as in contract section 5): first seen, last seen, flow count, days seen, the day it entered the
  rule (`memberSince`), and the state of section 5 of the contract (`USED`, `NOT_SEEN`, `NOT_AUDITABLE`, `UNKNOWN`)
  over the ledger window;
- per **rule x cell**: the observed value set (for narrowing), kept only for the tuple retention window (section 11).

It never stores a row, a file, a header or a column mapping.

## 4. Scale: reduction at the source (amends contract section 3, item 2)

### 4.1 Rough numbers

All figures are order-of-magnitude **estimates**, not measurements.

| Quantity | Estimate | Basis |
| --- | --- | --- |
| Raw log rows per day, estate | 1-5 x 10^9 | PO statement ("billions") |
| Bytes per raw row as a minimal CSV | 100-300 | today's columns |
| Raw CSV per day | 100 GB - 1.5 TB | product of the two; PO: "hundreds of GB" |
| Today's upload limit | 100 MB / 2 x 10^6 rows | R6 |
| Distinct tuples per day (S1) | **UNKNOWN**; plausible range 10^5 - 10^8 | depends on internet-facing source cardinality |
| Bytes per S1 row | ~130 plain; gzip ratio on such CSV assumed 5-10x | assumption, to be measured |

At 10^6 tuples a day is ~130 MB plain, ~15-25 MB gzip. At 10^7 it is ~1.3 GB plain. At 10^8 it is ~13 GB plain and
does not fit a browser upload; there S2 or a source collapse (4.3) is needed. The **reduction factor of S1 is UNKNOWN
until measured** on one sizing query and one sanitized sample (delivery steps L1-L2).

### 4.2 Designs compared

| Design | What is uploaded | Size per day | Pros | Cons |
| --- | --- | --- | --- | --- |
| **S0** Rule counters only | Nothing (already collected, R1-R2) | 0 | No new input, no device read | Rule level only; cannot say which object inside a rule carried traffic. **Not the goal (D5).** Used as an input (section 5). |
| **S1** Pre-aggregated daily export (**recommended, phase 1**) | One row per distinct (day, gateway, rule identity, source, destination, service, action) with count, first and last time | distinct tuples per day: UNKNOWN, est. 10^5-10^8 rows | Keeps the full tuple, so object usage, per-cell narrowing, rule splitting by destination+service (design 6.2 step 4) and replay all work; one scheduled query on a platform the bank already runs (Splunk holds one month); no device change | Size unknown until measured; depends on the bank's Splunk team; field names per vendor UNKNOWN until a measurement record (ROU-9) |
| **S2** Per-rule marginals (fallback variant of S1) | One row per (day, gateway, rule identity, dimension, value) with count, first and last time | at most 3x the distinct values per rule cell; usually far below S1 | Smallest file; object usage and per-cell narrowing need only marginals (today's analyzer already keeps per-dimension maps, R7) | Loses the joint tuple: no engine replay, no engine attribution (rule identity becomes mandatory), no destination+service grouping for rule splitting |
| **S3** Streaming collector | Syslog / log forwarding into a reducer on HOST-A that keeps only the S1 aggregates | none uploaded; continuous | No manual step; complete days by construction | **Not phase 1**: (a) log forwarding is a device or log-platform configuration change owned by the institution, not by Overwatch; (b) billions of rows a day into one host; (c) HOST-A capacity for that ingest rate is unmeasured; (d) a syslog receiver is an explicit non-goal of the frozen contract and excluded by D2; (e) it needs its own security review (new inbound network path). Listed only. |

**Recommendation: S1 as phase 1**, with S2 accepted by the same intake as a declared variant if the sizing query shows
that S1 does not fit the measured per-upload limit. The decision between S1 and S2 for a given scope is made from the
sizing numbers, not in advance.

### 4.3 Source collapse (S1 option, fail-closed)

For rules whose source cell is `any` (or a range wider than /16), the export may collapse the source to a prefix (for
example /24). A collapsed value is a CIDR query: a member that the prefix only partly overlaps is `UNKNOWN`
("collapsed value"), never `USED` and never `NOT_SEEN` (contract ROU-4 spirit). A collapse is allowed only when its
prefix length is declared in the upload manifest.

### 4.4 Query shape (proposal only)

Field names, indexes and sourcetypes at the bank are **UNKNOWN**. These are shapes, not presets; a preset exists only
after a measurement record of one sanitized sample (ROU-9).

- **Splunk, daily (S1).** `<base search for firewall traffic of the gateways of this policy> earliest=-1d@d latest=@d
  | stats count min(_time) as first max(_time) as last by <gateway field> <rule identity field> <src> <dest>
  <dest_port> <transport> <action>` - or the `tstats` form over the Network Traffic data model when it is accelerated
  (Policy Insights design 5.1 template). Day boundaries `@d` are in the search head's time zone; the manifest must state
  the instants (section 6.1).
- **Splunk, sizing (run once, no customer data leaves Splunk).** The same `by` clause followed by
  `| stats count as distinct_tuples`, per day and per gateway; and the S2 form (`by rule, dimension, value`) for
  comparison. Only counts are recorded.
- **Check Point Logs & Monitor / SmartEvent.** Whether a scheduled grouped export with counts at this volume is
  possible, and its form, is **UNKNOWN**. No log-server command is proposed (it would be a command on the institution's
  server). Splunk is preferred because it already holds one month.

## 5. Rule hit counters as an input (no new device read)

Counters (R1-R2) are used, never collected anew, and never by a new command:

1. **Rule with log rows on a covered day:** rows are attributed to the rule's objects; the counter is context only.
2. **Rule with zero counter across a day (proposal, depends on counter samples, R3):** when two stored counter samples
   on every enforcing target bracket the whole day with no increase, the day is `COUNTER_COVERED` for that rule: every
   member is not seen that day, **even if the rule does not log**. Until the counter-samples contract is FROZEN, and
   for Check Point until cluster counter aggregation is measured (Policy Insights design section 11), a zero counter is
   shown as context only and covers nothing.
3. **Contradiction:** counter samples show an increase within the day on a covered gateway, but the upload attributes
   zero rows to the rule: the day is `LOG_COUNTER_MISMATCH` for that rule and does not count (logs and counters may
   measure different things - sessions versus hits - so only zero versus non-zero is compared).
4. **ASA and FortiGate:** no counters (R4); only rows count.

## 6. Coverage and day identity (question 1 and 2)

### 6.1 How a day is identified

A **day** is the half-open interval `[start, start + 24 h)` in one **ledger time zone**, set once per installation
(proposal: UTC default; display in local time). Each upload carries a **manifest**, entered in the upload form and
checked against the file:

- the day (its start instant), the gateways the export query included (picked from the policy's enrolled targets),
  the variant (S1 or S2), any source collapse prefix, and a free query-version label;
- the file's own `day` column must equal the declared day on every row, and every row's first/last time must fall
  inside it; otherwise the upload is refused (`DAY_MISMATCH`).

A gateway listed in the manifest with no rows that day is **covered with zero traffic**. A gateway not listed is not
covered, even if rows for it appear (those rows are refused, `GATEWAY_NOT_DECLARED`). The manifest is operator-declared
evidence: whether the log platform itself received every log is **UNKNOWN** and stays in the wording.

### 6.2 Gateway identity in the log

The log names a gateway by a hostname, address or serial - a presentation or device identity value, never a join key
by itself (identity law). Options:

| Option | Pros | Cons |
| --- | --- | --- |
| **A (recommended)** A gateway alias table per scope: a security_admin confirms once "log value X = enrolled device Y"; matching is exact equality on the stored value | One file covers many gateways; explicit, audited, no inference | One more administered table; alias values are device identities (masked for aiview, never exported) |
| B One file per gateway per day, the operator picks the device in the form | No alias table | 20+ uploads a day for a large policy; error-prone |
| C Match the log value to the inventory hostname | No setup | Violates the identity law (presentation identity as join key). Rejected. |

### 6.3 Idempotency (D2)

The **upload registry** records, per ledger scope, each accepted upload: day, gateway set, variant, a SHA-256 digest of
the decompressed bytes (a digest, not content), uploader, time.

- Same day and the **same gateway set** again: the new upload **supersedes** the old one; the old upload's daily
  contribution is removed and the new one inserted in one transaction. Identical digest: answered
  `ALREADY_INGESTED`, no change.
- Same day and an **overlapping but different** gateway set: refused (`DAY_OVERLAP`); the operator re-uploads the union
  or deletes the old upload first.
- A day older than the **correction window** (proposal 35 days) is sealed: its daily rows have been folded into the
  cumulative rows (section 10) and a re-upload is refused (`DAY_SEALED`).

Hence a daily table keyed by upload (section 10) and never "add to a running total".

### 6.4 Rule-day coverage (question 2)

Each (rule, day) gets one coverage word, written at ingest against the snapshot used (section 7.3):

| Word | Condition | Counts toward D1 |
| --- | --- | --- |
| `COVERED` | The rule existed unchanged all day (no `modified`/`added` entry in `policy_rule_history` inside the day), it logs (6.5), every gateway that enforces it was covered that day (6.6), and the day has no unattributable rows on those gateways (6.7). | Yes |
| `COUNTER_COVERED` | Section 5 item 2. | Yes (only after the counter-samples contract freezes) |
| `PARTIAL_GATEWAYS` | At least one enforcing gateway missing; the missing count is kept. | No |
| `NOT_LOGGED` | The rule's log setting is off. Shown as `NOT_EVALUABLE` "the rule does not log". | No |
| `LOG_UNKNOWN` | The log setting is empty or not in the vendor's closed table. | No |
| `RULE_CHANGED` | The rule was added or modified during the day. | No |
| `LOG_COUNTER_MISMATCH` | Section 5 item 3. | No |
| `DEGRADED` | Unattributable rows on an enforcing gateway (6.7). | No |

### 6.5 Logging off, per vendor, from the stored snapshot

Values are matched against a **closed table per vendor**, built from a measurement record of the distinct stored values
(counted through the aiview projection, never read raw). Anything not in the table is `LOG_UNKNOWN`.

| Vendor | Stored field (R11) | Proposal | Open |
| --- | --- | --- | --- |
| Check Point | `Rule.log` = resolved track type | `None` = `NOT_LOGGED`; log-type values = logged | The exact closed set of stored track values; whether "Account"-type tracks log every connection |
| Palo Alto | `start=<..>, end=<..>` and `log-setting` extra | both start and end off = `NOT_LOGGED`; end on = logged; **no `log-setting` (no forwarding profile) = `LOG_UNKNOWN` for a Splunk export**, because a firewall-local log need not reach Splunk | Whether the bank forwards by profile or by another path |
| FortiGate | `logtraffic` | `disable` = `NOT_LOGGED`; `all` = logged; `utm` = `NOT_LOGGED` for usage (only sessions with a security event are logged, so absence proves nothing); empty = `LOG_UNKNOWN` | The default when the field is not stored; verify the three values on one stored snapshot |
| Cisco ASA | `log` or empty | `log` = logged; empty = `LOG_UNKNOWN` | Whether permitted connections of an ACE without `log` appear in the export with the ACE identity - UNKNOWN until measured |

A rule that logs but whose rows never appear in any upload across the whole window is flagged
`NEVER_IN_EXPORT` ("check the export query includes this rule's traffic") rather than counted silently as unused.

### 6.6 Enforcing gateways of a rule

The policy's enrolled targets (`PolicySnapshot.metadata().targets()`), narrowed for Check Point by the rule's
`install-on` when it names targets. Install state is not verified (`INSTALL_STATE_NOT_VERIFIED` stays on every result).
**HA:** every member of a cluster is a gateway for coverage; a standby member listed in the manifest with zero rows is
covered. Whether each Check Point cluster member logs under its own name or the cluster's is UNKNOWN until the vendor
measurement record.

### 6.7 Unattributable rows

A row whose rule identity is empty, malformed or ambiguous could belong to any rule of that gateway. A row whose
identity is well formed but not in the snapshot belongs to another policy (implied rules, other packages) and is counted
as `RULE_NOT_IN_SNAPSHOT` without degrading coverage.

**Open question Q2a** - tolerance for unattributable rows per gateway-day:
- **Recommendation: zero tolerance first** (any such row makes the gateway-day `DEGRADED` for every rule on it),
  measured on the first real month; if it blocks D1 everywhere, the PO sets a ratio.
- Alternative: a fixed ratio from the start (for example 0.01 %). Pro: D1 reachable sooner. Con: an invented number
  before any measurement.

### 6.8 Counting "not seen for N days"

N = the number of `COVERED` (and later `COUNTER_COVERED`) days for the rule since `max(lastSeen day, memberSince)`.
Calendar span and calendar facts (does the window contain a month end, quarter end, year end) are shown beside N, as in
the Policy Insights design 3.3. Days need not be consecutive.

## 7. Rule and object identity over time (question 3)

### 7.1 Ledger rule key

An opaque key built with `PolicySnapshot.ref(...)` from the vendor's stable identity, never parsed or normalized:

| Vendor | Key | Notes |
| --- | --- | --- |
| Check Point | `ref("cp", policy_id, layer uid, rule uid)` | The uid is stable across reorder. The snapshot rule id includes the section (R9), so a move between sections changes the rule id but **not** the ledger key. |
| Palo Alto | `ref("pan", policy_id, rule uuid)`; without a uuid, `ref("pan-name", policy_id, rulebase phase, name)` flagged `identity_fallback` | A rename under the name fallback is a new rule. Whether the bank's traffic log carries the uuid is UNKNOWN until measured; a log naming the rule only by name joins only when the name is unique (as the counter join does, R2). |
| FortiGate | `ref("fgt", device, vdom, policyid)` plus the uuid as a guard | The policy id survives a reorder (sequence is separate). Same policy id with a different uuid = a new rule. |
| Cisco ASA | **Open question Q3a** (below) | The snapshot id is a line number (R9) and moves on every insert. |

**Q3a - ASA rule identity.** Options:
- **Recommendation: ASA is out of the ledger in phase 1** (`NOT_EVALUABLE`, "no stable rule identity"), until a
  measurement record shows what the bank's ASA logs carry for the ACE.
- A content key: ACL name + a digest of the ACE's normalized text. Pro: survives inserts. Con: any edit is a new rule;
  the join to the log's ACE identity is unproven.
- The line number. Rejected: any insert reattributes history to another rule.

### 7.2 Object (member) key

The snapshot object id (Check Point uid; Palo Alto name within its scope; FortiGate and ASA names within their table) and
the dimension. The same object reached through two groups in one cell is one ledger row; group rows exist too (a group
is `USED` when any member is). A renamed Palo Alto, FortiGate or ASA object is a new object; history is not moved.

### 7.3 Which snapshot attributes a day

`policy_snapshot` holds only the latest snapshot (R1). A day is attributed against the latest snapshot at upload time,
and rule change history (R10) decides `RULE_CHANGED` days. Group membership changes are **not** in rule history, so:

- The ledger records, at each ingest, the expanded member set of every rule. A member's observation clock
  (`memberSince`) starts on the first ingested day on which it is in the rule.
- **Backfill** (the first month, uploaded at once) assumes today's membership for past days. **Open question Q3b:**
  - **Recommendation: backfill days count toward D1 only for rules without a `modified` entry in the backfill period**,
    and the result is marked `MEMBERSHIP_ASSUMED` for those days (a group edit is a change to the object, not the rule,
    and is invisible to history).
  - Alternative: backfill days never count toward D1. Pro: strictest. Con: the first removal proposal comes 90 days
    after the first daily upload instead of about 60.

### 7.4 On a new snapshot

| Event | Ledger behaviour |
| --- | --- |
| Rule removed | History kept and read-only; the rule appears under "removed rules" with its last seen; no further coverage. |
| Object removed from a rule | The (rule, object) row is kept, marked `REMOVED_FROM_RULE` with the date. |
| Object re-added to the rule | Same row; `memberSince` restarts at the re-add day; last seen is kept. |
| Rule re-created (new uid/uuid/policy id, same name) | A new key and an empty history. **Never reattributed by name**; the screen may show, as presentation only, "an earlier removed rule had this name". |
| Rule moved (reorder, other section) | Same key (Check Point, FortiGate, Palo Alto with uuid); no effect on history. |
| Rule modified | That day is `RULE_CHANGED`; history continues under the same key. |

## 8. Whole-policy object-level mode (question 4: amends ROU-8)

Today (R7) whole-policy mode attributes by the engine only and returns, per rule, counts, top values, a flat
`unseenMembers` list and a narrowing; per-object states exist only in one-rule mode. Exactly what changes:

1. **Attribution:** in whole-policy mode, a row whose rule column resolves to exactly one rule is attributed to that
   rule (contract section 4, ROU-2), as in one-rule mode. Rows without a resolving rule identity keep today's engine
   attribution. Agreement counts stay as today. *Changes `flowCount`, first/last time, top values and narrowing of a
   rule whenever the upload has a rule column.*
2. **Per-object states:** every rule gets the contract section 5 states (`USED`, `NOT_SEEN`, `NOT_AUDITABLE`,
   `UNKNOWN`, with first/last seen), computed exactly as in one-rule mode. *New output.*
3. **`unseenMembers`** stays, derived from the new states (= the `NOT_SEEN` leaf members), for one release, then is
   removed. *Same meaning.*
4. **Storage:** a whole-policy per-object result does not go into the V146 aggregate document (10 000 rules x up to
   2 000 entries is too large for one JSONB value); it goes to the ledger tables (section 10). A one-off upload that is
   not day-aligned is a one-off analysis and does **not** feed the ledger.
5. **New ROU-8 text (proposal):** "For an input without a rule column, whole-policy rule-level fields equal today's
   for the same input (regression fixture). With a rule column, attribution follows ROU-2; the number of rows whose
   attribution differs from the engine-only result is reported per rule (`attributionChangedRows`)."

Alternative: leave whole-policy mode as is and add a third mode "Ledger day". Pro: ROU-8 untouched. Con: two
whole-policy answers to the same question on one screen. **Recommendation: amend in place** as above.

Note for Check Point ordered layers: one flow can be attributed to a rule in each layer (R7, `ATTRIBUTION`). Whether one
log row names the rule of every layer is UNKNOWN until the vendor measurement record.

## 9. Size and per-upload limits (question 5)

- Daily S1 files keep each upload bounded by **distinct tuples per day**, not by log volume; that number is UNKNOWN
  (section 4.1).
- Today's limits (100 MB, 2 000 000 rows, 500 000 aggregates, R6) stay for one-off analyses. **Ledger-upload limits are
  not set in this draft.** They are set from the measurement record of lane **G1169**
  (`p1-rou-streaming-reader-memory-record`, running in parallel): peak heap and time per million rows of the streaming
  reader, per variant. The rule stays as in contract section 3: no limit is raised without that record.
- Whole-policy object attribution on 10^6-10^7 distinct tuples per day also costs engine time (one `PolicyLookup`
  evaluation per distinct tuple without a rule identity). That cost is part of the G1169 measurement. If it is too
  high, the engine comparison becomes a sampled check (open question Q5a; recommendation: measure first, decide after).
- Ledger growth (section 10): per rule x object, not per tuple.

## 10. Storage (question 1)

Proposal - four tables, names indicative; a migration number is reserved only after approval, and the migration is
dry-run in `BEGIN/ROLLBACK` on the live database before rollout.

| Table | Grain | Columns (aggregates only) | Rough size |
| --- | --- | --- | --- |
| upload registry | upload | scope, day, gateway set (device ids), variant, collapse prefix, digest, uploader, created, status, counts (rows, attributed, unattributable, not-in-snapshot, invalid by reason) | 1 row per upload |
| daily usage | (upload, rule key, dimension, object id) | flow count, first, last | rules x used objects per day; est. 10^4 x 10 = 10^5 rows/day, held for the correction window only |
| cumulative usage | (scope, rule key, dimension, object id) | first seen, last seen, flow count, days seen, memberSince, removed-from-rule date, state | rules x objects, est. 10^5-10^6 rows per large policy, stable over time |
| rule-day coverage | (scope, rule key, day) | coverage word, missing-gateway count | rules x days, est. 10^4 x 365 = 3.7 x 10^6 small rows per year |

Rules:

- **No raw row (ROU-5 stays):** CHECK constraints on every JSONB column forbid `rows`, `raw`, `file`, `csv`,
  `mapping`, `headers`; columns hold keys, dates, counts and closed words only.
- **Daily rows fold** into cumulative rows when their day is sealed (35 days); cumulative = folded + live daily rows,
  so a superseded upload is replaced exactly (6.3).
- **Observed value sets** for narrowing (per rule x cell, as compressed CIDR / port ranges, capped per rule x cell x day,
  over the cap `UNKNOWN` "too diverse") are tuple-derived traffic metadata: they follow PO Q6 - **encrypted with the
  artefact cipher, 90 days, deleted on demand**.
- Writes: `POLICY_OFFLINE_WRITE`, one upload at a time, the policy bulkhead, audited like V146.

## 11. Retention (question 8)

| Data | Proposal | Reason |
| --- | --- | --- |
| Upload file | Never stored | contract section 6 |
| Observed value sets | 90 days, encrypted, delete on demand | PO Q6 |
| Daily usage rows | 35 days, then folded | correction window |
| Cumulative usage and rule-day coverage | While the policy exists; for a removed rule or a removed member, 400 days after removal; deleted with the policy | D1 needs > 90 days; 400 days covers one year end |
| Upload registry | Same as cumulative | proves which days were covered |

**Open question Q8a** (tension to report, not silently reconciled): PO Q6 says "uploaded log tuples are kept 90 days".
This draft reads Q6 as covering tuple-derived data (observed value sets) and **not** per-object aggregates (first/last
seen, counts), which must outlive 90 days for D1 to work.
- **Recommendation: the PO confirms that reading.**
- Alternative: Q6 covers the ledger too. Then D1 can never be reached in a stable way (the evidence expires as it
  matures); D1 or Q6 would have to change.

## 12. Policy Insights (question 6)

Read-only. No device change, no proposal enters "no behaviour change" (Policy Insights design section 4 rules).

| Type | From | Grade | Shown |
| --- | --- | --- | --- |
| **I13 Unused member inside a used rule** (frozen catalogue, not yet implemented, R13) | Ledger: member `NOT_SEEN` for >= 90 covered days (D1) in a rule that has traffic or counter evidence | `SUPPORTED`, with window, covered days, calendar facts, coverage gaps | Proposal: remove the member from the rule's cell (or from the group, when the group is used only by this rule) |
| (state, not an insight) **Under observation** | Member `NOT_SEEN` for N < 90 covered days | none | "Under observation, not seen for N days" (D1) |
| **I14 Observed narrower (new)** | Ledger observed value sets for a broad cell or broad member (`any`, wide range, large group) over the last 90 days | `SUPPORTED` at best | Proposal: the existing object(s) that cover the observed values, else the smallest prefixes / port sets observed, never wider than the cell (design 6.2 steps 2-3); over the cap: "too diverse" |
| I10 / I11 (existing) | Unchanged; the ledger adds context (object `NOT_SEEN` in every rule that uses it raises I11 from INDICATED only when every such rule is `COVERED` >= 90 days) | as frozen | - |

`UNKNOWN`, `NOT_AUDITABLE`, `NOT_LOGGED`, `LOG_UNKNOWN` and `ASA` members never produce I13 or I14. Every I13/I14 carries
the contract wording: "Not seen in the covered period. This is not proof that the object is unused."

I13 window and calendar facts reach the queue, the detail and the export, 2026-12-13: the finding counter carries the calendar facts of its counted window (omitted when the window is unknown) and the coverage gaps as closed-word counts, and the queue cell and the detail sentence word them.

## 13. UI and masking (question 7)

- **Policy rule table:** the existing counter columns (hits, last hit, R5) stay and are labelled **"Last hit
  (counter)"**. A new column **"Last seen in logs"** shows the ledger's last day with traffic, or the coverage word
  ("Not evaluable: rule does not log", "Partial: 2 gateways missing"), plus covered days.
  Recommendation: two labelled columns, never one "Last hit" mixing two kinds of evidence.
- **Rule detail:** per object and member (tree as in one-rule mode): state, last seen, days seen, flow count,
  "Under observation, not seen for N days" or "Not seen for N covered days - candidate", reason for `UNKNOWN` /
  `NOT_AUDITABLE`, `REMOVED_FROM_RULE` history.
- **Ledger screen** (in Rule object usage): upload registry, day calendar per gateway (covered / missing / degraded),
  supersede and delete actions for `POLICY_OFFLINE_WRITE`.
- **aiview (ROU-6):** dates, counts, covered days, closed words and reason words pass; object and rule names through
  the policy pseudonyms; observed values through the subnet-preserving masker; **gateway alias values and upload digests
  are withheld**; aiview cannot upload, supersede or delete. Allowlist in `PolicyPrivacy`, tested.
- Render harness, fixtures in `tests/fixtures/uitest/` and the privacy gate apply to the UI step.

**Amendment 2026-12-13 (calendar export).** The day calendar under the Daily uploads panel has an `Export CSV` button. The file is
long format, one row per ledger day and gateway (days newest first, gateways in the server's order), with the gateway, the day, the
closed coverage word (`COVERED`, `UNKNOWN`, `NO_UPLOAD`; a word the screen does not know is written `UNKNOWN`) and its meaning, the
day state, open and sealed, the upload and row counts, the unattributable rows and their share (empty when no row was read, never
0), the day quality and the ledger time zone. It lists every gateway the server sent, not only the 50 the grid draws; a day with no
gateway keeps one row with its day facts; `NOTE` rows say what the answer lacks (more enrolled gateways not in the answer, no day held,
no enrolled gateway, no limit set for the unattributable share). The file is made from the calendar answer on screen only (counts,
dates and closed words; ROU-L1), never from a raw row, header, mapping or file content, and the file name carries the policy id and
the UTC day of the export. The CLI verb `rule-usage-ledger-calendar <policyId> [days]` gives the same facts as JSON; no verb is added.

**Amendment 2026-12-13 (ledger exports).** The "Days held by the ledger" table and the "Removed rules" list of the Daily uploads panel each
have an `Export CSV` button. The days file holds one row per held day in the order of the answer (the day, its state, the upload and row
counts, the rows not used by reason and the stored rule coverage word), the removed-rules file one row per removed rule (the rule, the day it
was removed, the last day seen in the logs, the days seen, the flows counted and the day its history is kept until; a value the ledger does not
hold stays `UNKNOWN`, never 0), and `NOTE` rows say what the answer lacks (more days held, more removed rules, no day held); no removed-rules
file is offered for an unreadable read or an empty list. Both files are made from the answer on screen only (counts, dates and closed words;
ROU-L1), never from a raw row, header, mapping, file name or file content, and each file name carries the policy id and the UTC day of the export.

**Amendment 2026-12-13 (rule detail export).** The CSV of "Seen in logs, per object" now lists the rule's coverage days (oldest
first, one row per day with its stored word, whether it counted, the gateways missing and the snapshot basis), one row per coverage
word with its day count, and the same-name removed-rule hint as a `NOTE`, with `NOTE` rows for older days the server did not list
and for an answer without coverage days. It is made from the rule detail answer on screen only (ROU-L1), carries no object name
beyond the member rows and no gateway alias, and a day with an unknown word is written as sent and is never counted.

## 14. Acceptance criteria (proposal)

- `ROU-L1` No ledger table holds a raw row, header, mapping or file content; CHECK constraints and a test prove it.
  Observed value sets exist only encrypted and are purged after 90 days.
- `ROU-L2` Ingesting the same day and gateway set twice gives the same ledger as ingesting it once; an identical digest
  is `ALREADY_INGESTED`; an overlapping different set is `DAY_OVERLAP`; a sealed day is `DAY_SEALED`.
- `ROU-L3` An upload whose rows fall outside the declared day, or name an undeclared gateway, is refused with a named
  reason.
- `ROU-L4` A rule-day is `COVERED` only when every enforcing gateway is covered, the rule logs, the rule was unchanged
  all day and no unattributable row exists on those gateways; otherwise it carries one named word of section 6.4.
- `ROU-L5` A rule whose log setting is off or not in the vendor's closed table is `NOT_EVALUABLE`, never `NOT_SEEN`
  and never an I13 candidate.
- `ROU-L6` The ledger rule key is built from the vendor's stable identity; a re-created rule never inherits history; a
  name-fallback key is flagged; ASA is `NOT_EVALUABLE` until Q3a is decided.
- `ROU-L7` A member removed from a rule keeps its history; a re-added member restarts `memberSince`.
- `ROU-L8` "Not seen for N days" counts covered days only; I13 appears only at N >= 90 (D1); below that the member shows
  "Under observation".
- `ROU-L9` `UNKNOWN` and `NOT_AUDITABLE` members never count toward D1 and never yield I13/I14.
- `ROU-L10` Whole-policy mode without a rule column equals today's rule-level output (amended ROU-8 regression fixture);
  with a rule column, `attributionChangedRows` is reported per rule.
- `ROU-L11` aiview sees masked values and pseudonyms, never gateway alias values or digests, and cannot write.
- `ROU-L12` No device command, gate row or network path is added (the gate registry fixture is unchanged).
- `ROU-L13` A counter increase with zero attributed rows on a covered gateway marks the rule-day `LOG_COUNTER_MISMATCH`
  (only after counter samples exist).
- `ROU-L14` Ledger-upload limits cite the G1169 measurement record; no limit exists without it.

## 15. Delivery order (lane-sized; each step has a done criterion)

| Step | Content | Done when | Tier |
| --- | --- | --- | --- |
| L0 | PO approval of this draft (answers Q2a, Q3a, Q3b, Q5a, Q8a), status set to FROZEN | Status line reads FROZEN | PO |
| L1 | Sizing: an authorized operator runs the sizing query (S1 and S2 forms) for one policy over 7 days; counts only | A measurement record with distinct tuples and marginal rows per day and per gateway | operator + Fable low |
| L2 | Vendor measurement record of one sanitized S1 sample (Check Point first): rule identity field, gateway field, time form; plus the closed log-setting table from stored snapshots (counts via aiview) | Record exists and is cited (ROU-9) | Opus |
| L3 | Ledger-upload limits from the G1169 record | Limits constants cite the record (ROU-L14) | Fable low |
| L4 | Storage migration: four tables, CHECKs, retention and fold jobs, dry-run | Migration + tests for ROU-L1, ROU-L2 storage side | Opus |
| L5 | Day intake: manifest, gateway alias table, log-identity attribution, supersede / overlap / seal | Tests for ROU-L2, ROU-L3, ROU-L6, ROU-L7 | Opus |
| L6 | Coverage engine: rule-day words, enforcing gateways, vendor log tables | Tests for ROU-L4, ROU-L5, ROU-L8, ROU-L9 | Opus |
| L7 | Whole-policy object-level mode (section 8) | Amended ROU-8 fixture green (ROU-L10) | Fable |
| L8 | UI: two labelled columns, rule detail per object, ledger screen, aiview allowlist | Render harness + privacy gate + ROU-L11 tests | Fable |
| L9 | Insights I13 and I14 from the ledger. **I13 and I14 delivered** (automated tests only, not real-environment validated): the day intake keeps the observed value sets sealed per rule and cell (cap `VALUE_SET_MAX_ENTRIES` = 200 ranges, provisional); I14 needs `MIN_VALUE_SET_DAYS` = 30 covered days of them (provisional) and proposes at most 10 replacement entries; both limits are runtime settings since V365 (2026-12-09): `value_set_max_entries` (default 200, bounds 10 to 1000, read at each upload) and `min_value_set_days` (default 30, bounds 7 to 90, refused above the stored `value_set_retention_days`; lowering the window under a stored minimum is accepted with a plain warning), set in the Daily uploads panel ("Evidence thresholds") or with `nexus-cli rou-ledger-settings-set`; the "at most 10 replacement entries" stays a design constant | `PolicyInsights` TYPES extended; tests for D1 gating | Fable |
| L10 | Real environment: one-month backfill plus 14 daily uploads by an operator; aiview review | MATCH / MISMATCH counts for 20 objects checked by the firewall team; status REAL_ENV_VALIDATED | operator |
| L11 | Counter coverage (section 5 items 2-3), after the counter-samples contract freezes | Tests for ROU-L13 | Fable |

Backlog (P1, planned, under epic `rule_recertification_campaigns`; target `ROU_LEDGER_DRAFT` = this document). The
GOV.ORCH.9 backlog size budget allows grouped items only: `__rou_ledger_l0_po`, `__rou_ledger_l1_l3_measure`,
`__rou_ledger_l4_storage`, `__rou_ledger_l5_l6_intake`, `__rou_ledger_l7_l8_ui`, `__rou_ledger_l9_insights`,
`__rou_ledger_l10_real_env`, `__rou_ledger_l11_counters`. The table above is the step-level done criterion.

## 16. Open questions for the PO (recommendation first) - all answered 2026-11-30, see D6-D15 in section 1

| Id | Question | Recommendation | Alternatives |
| --- | --- | --- | --- |
| Q1 | Phase 1 intake | S1 daily pre-aggregated export; S2 marginals as a declared fallback if sizing shows S1 too large | S2 only (smaller, but no replay and rule identity mandatory); S3 streaming (not phase 1, section 4.2) |
| Q1a | Gateway identity in the log | Alias table confirmed once by a security_admin (6.2 A) | One file per gateway per day; hostname match (rejected) |
| Q1b | Ledger time zone | One installation setting, UTC default | Bank local time (matches Splunk `@d`, but must be stated in every manifest anyway) |
| Q2a | Unattributable rows | Zero tolerance first, measured on the first month | A fixed ratio now |
| Q3a | ASA rule identity | ASA out of the ledger in phase 1 | Content digest key; line number (rejected) |
| Q3b | Backfill and D1 | Backfill counts only for rules unchanged in the period, marked `MEMBERSHIP_ASSUMED` | Backfill never counts |
| Q4 | Whole-policy mode | Amend in place (section 8) with the new ROU-8 text | Third mode, ROU-8 untouched |
| Q5a | Engine comparison cost at scale | Measure in G1169, then decide | Sample the comparison now |
| Q7 | Column naming | "Last hit (counter)" and "Last seen in logs" | One merged "Last hit" (rejected: mixes evidence) |
| Q8a | Does PO Q6 (90 days) cover per-object aggregates? | No: Q6 covers tuple-derived value sets only; aggregates kept while the policy exists, 400 days after removal | Q6 covers everything (then D1 must change) |

## 17. UNKNOWN

- Distinct tuples per day for the estate, per gateway, per vendor; the S1 reduction factor; gzip ratio.
- Bank Splunk indexes, sourcetypes, field names, data-model acceleration; whether each vendor's log carries a rule
  identity (Check Point uid per layer, Palo Alto uuid), and the gateway field form.
- Check Point Logs & Monitor / SmartEvent grouped-export capability at this volume.
- Check Point cluster counter aggregation and member log naming.
- The closed sets of stored log-setting values per vendor; FortiGate default when `logtraffic` is not stored; ASA logging
  of ACEs without `log`.
- Memory and time per million rows of the streaming reader (lane G1169).
- Whether log addresses are pre- or post-NAT per vendor and field.
