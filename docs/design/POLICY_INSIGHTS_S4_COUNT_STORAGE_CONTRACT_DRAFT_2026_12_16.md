# Policy Insights S4: insight counts per package per complete collection -- storage contract

Status: FROZEN -- PO APPROVED 2026-12-17 (poll, verbatim: "Hepsini kabul et, dondur ve geliştir": every recommendation Q1-Q14 of section 14 is accepted). Implementation authority for `policy_insights_p3__s4_count_storage_build`. Supersedes `POLICY_INSIGHTS_COUNT_HISTORY_STORAGE_CONTRACT_DRAFT_2026_12_10.md` (the grain not chosen in Q1; the superseded draft is not authority). The file name keeps `_DRAFT`, as frozen records in this directory do (for example `RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md`), so no link changes.

Date: 2026-12-16. Backlog: the build is `policy_insights_p3__s4_count_storage_build`; the consumers are
`policy_insights_p3__s5_fleet_insights_overview` (S5) and `policy_insights_p3__s6_package_trend` (S6); PO order
2026-12-16: S4, then S5, then S6. Controlling text: `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (FROZEN) section 4
row S4 ("Store insight counts per package per complete collection (counts and closed words only) -- new storage
contract + migration"), rows S5 and S6, section 5 (performance guard: the fleet view reads stored counts and never
recomputes packages on request), section 6 decision D6 (PO 2026-12-09: "A: yes, counts and closed words only, retention
as rule history") and section 9 (rule counts by rulebase, never one mixed total). Insight types and grades:
`POLICY_INSIGHTS_DESIGN_2026_11_24.md` (FROZEN). Module roles and grants: `DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md`
(FROZEN). Shape, tone and the retention / masking / concurrency sections follow
`POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` (FROZEN 2026-12-16; a different table, not touched here).

Draft date 2026-12-16; frozen 2026-12-17. The ratified Product Owner answers in **section 14** (Q1-Q14, each "the
recommendation") are binding and govern every remaining "proposal" phrase in sections 0-12: a "proposal" below is now the
contract. The build lane took migration **V411** from `reserve-migration.sh`; it adds no setting, gate row, guarded path or
device command, and no UI (S5 and S6 own the screens). Section 15 records the build and the few points the build had to
decide inside this contract (the UNKNOWN rows of section 13 assigned to it). Sizes are **estimates** until `S4-17`.
Examples are synthetic (`FW-TANGO-04`, `CLS-ROMEO-01`, `192.0.2.x`).

## 0. Relation to the 2026-12-10 draft

`POLICY_INSIGHTS_COUNT_HISTORY_STORAGE_CONTRACT_DRAFT_2026_12_10.md` was an earlier S4 draft; it is now `SUPERSEDED` by this
contract (PO 2026-12-17, Q1: this draft's grain). The two differed in **grain**:

| Point | 2026-12-10 draft | This draft (2026-12-16 brief) |
|---|---|---|
| Stored cell | One closed *card* class per cell (`QUEUE.SHADOWED`, `EXPIRED.ENDED`, ...) | One (insight type, evidence grade, sub-kind) count per cell, plus closed not-evaluable and advisory words |
| Queue cards | Stored as computed | Derived at read by one Java function over the stored cells; a card change needs no recount and loses no history |
| Incomplete collection | `INCOMPLETE` run with rule counts and `GAP.*` cells | Header row `NOT_COUNTED` with one closed reason, no counts at all |
| Retention | Nullable days setting + janitor | As rule history: no age limit, rows go with their package (setting only if measured growth asks for it) |
| Read route in S4 | None (S5/S6 add routes) | One per-package route for parity and CLI; S5/S6 add the fleet and trend routes |

The repository facts the 2026-12-10 draft verified were re-checked on main at `434564d82f` (section 1); the time, writer
seam and contention proposals are carried over unchanged in substance.

## 1. Repository facts this draft rests on (main at `434564d82f`, 2026-12-16)

| What | Where | Fact |
|---|---|---|
| Insights read model | `ui2/service/.../policy/PolicyInsights.java` | `VENDORS = {CP, PAN}`; `TYPES = I1..I14`; `GRADES = PROVEN, SUPPORTED, INDICATED, NOT_ESTABLISHED, NOT_EVALUABLE`. `Report` carries `counts`, `insights`, `byType`, `byGrade`, `complete`, `collectedAt`, the I3/I4/I5/I7 pass numbers, `notEvaluable` (type, closed evidence word, rules or null for the whole package), `byScheduleSubKind`. The class comment says nothing is stored |
| Report entry point | `PolicyQueryService.insightReport(snapshot, days)` | Built from the cached hygiene analysis, union cover, partial shadow, merge, reorder, usage ledger (I13, I14), PAN objects (I11, I12), V120/V208 disabled facts (I8). The ledger day is `LocalDate.now(ledgerClock)`; schedules are evaluated at `scheduleClock.instant()` (the request instant) |
| Two completeness flags | `PolicyInsights.analyze` (`Report.complete = snapshot.failures().isEmpty()`, returned as `complete` by `GET .../insights`); `PolicySnapshot.ruleComplete()` and its SQL twin `PolicySnapshotRepository.gap(...)` | `complete` is strict: any failure, advisory included, makes it false. `ruleComplete()` is true when every failure is advisory (`ADVISORY_REASONS` = `POLICY_HITS_UNAVAILABLE`, `POLICY_DB_INVENTORY_WRITE_FAILED`) or the explicit UNKNOWN NAT part (`VENDOR_NAME_NOT_UNIQUE`); an in-progress checkpoint (`COLLECTION_PENDING`) or a lost layer is not. Proposal observation, HA pairing, merges and I13 all gate on `ruleComplete()` |
| Snapshot store | `policy_snapshot`, `PolicySnapshotRepository.save` | One row per `policy_id` (a Check Point package, a Palo Alto device-group or local policy); replaced only when `collected_at` grows, and a gapped snapshot never replaces a rule-complete one. The snapshot metadata carries no collection job id |
| Collection writer | `ui2/worker-policy/.../PolicyCollectionJobExecutor` | The `ui2-policy` worker publishes snapshots; `worker-policy` depends on `persistence-policy`, not on `ui2/service`, so it cannot run `PolicyInsights` |
| Check Point reuse | `CpDomainReuse` | A reused domain republishes earlier parsed evidence; its collection time is the earlier read, so `save` writes no new version |
| Hygiene storage | `PolicyHygieneFleetSummary` (`@Scheduled(fixedDelay = 30_000)`) | In-memory only (no table); one container per tick, skipped when its fingerprint is unchanged; a failed container stays `PENDING`, never zero. Computes hygiene, not Insights |
| Compute budget | `PolicyQueryService` | `hygieneSlots = new Semaphore(2, true)`; `hygieneCache` holds 4 entries |
| Thresholds | `policy_schedule_settings` (V360 singleton; V364 `unused_days`, V391 default 180 for S3; `expiring_horizon_days` 14; V381 freshness) | Audited, `security_admin`, runtime settings |
| Queue cards | `ui2/frontend/src/product-modules/policy/policyInsightActions.ts` | Six queues by type (`belongsToQueue`): expired I9, disabled I8, shadowed I1-I4, unused I10, broad I6/I13/I14, reorder I5/I7; Objects card I11/I12; Not evaluated card. Default views exclude grade `NOT_EVALUABLE` and, for I9, sub-kind `SCHEDULE_UNKNOWN`. Sub-kinds: `i9SubKind`, `shadowSubKind` (I3 depends on `counter.coverAction`), `unusedSubKind`. **The partition exists only in TypeScript today** |
| Read RBAC | `PolicyRoutes` | `GET /api/v2/policy/policies/*/insights` and `GET /api/v2/policy/hygiene-summary` are `POLICY_READ` (`replay_viewer` masked) |
| Grant fence | `ModuleRoleGrantDecisionFenceTest`, `ui2/architecture-tests/src/test/resources/module-role-grants/table-ownership.tsv`; `DatabaseRoleGrantMatrixIntegrationTest` | Every table created from V253 on needs one row (unit, `OWNED`/`SHARED`/`UNKNOWN`, module roles) and its grants in its own migration (V377 `DO $grants$` pattern) |
| Other migration fences | `MigrationAdditiveFenceTest`, `MigrationPlaceholderFenceTest`, `PolicyEvaluationTakesTimeFenceTest` | Additive only; placeholder rules; no hidden clock in evaluation code |
| Audit tests | `AuditCoverageCompletenessTest` (`NOT_MUTATION_BEARING`), `AuditRedactionPolicyTest` | Every mutation-bearing table has an audit trigger or a named exemption |
| Estate size | `POLICY_INSIGHTS_S2_REAL_ENV_RESULT_2026_12_15.md` | Counts only: 45 Check Point packages and 54 Palo Alto packages were compared in S2 |

## 2. Purpose and scope

**Purpose.** Keep, for every Check Point and Palo Alto package, the insight counts of each complete collection, so that
S5 can rank packages ("where do I start") and S6 can draw a trend ("are we improving") from stored numbers, without
running the engines on request (design section 5).

**In scope.** Counts per (package, collection, insight type, evidence grade, sub-kind); the closed not-evaluable words with
their rule counts; the closed advisory words of the collection; rule counts by rulebase and the card denominators; the
thresholds and definition version the counts were made under.

**Out of scope.** Rule text, rule, object, section, zone, user or package names, comments, addresses, serials, hostnames,
any free text, any per-rule row (S9 "introduced by change X" needs finding identity and is not served by this table);
ASA and FortiGate (their stored-policy findings are a different engine and vocabulary; question Q9); the distinct-rule
count (counted per management server, not per package); any device command.

## 3. What a "complete collection" is

**Collection ref.** A collection of one package is one stored version of its `policy_snapshot` row:
`(policy_id, snapshot_collected_at)`. `save` only replaces a row when `collected_at` grows, so a package's stored versions
are strictly ordered by that time; a reused Check Point domain republishes its earlier time and is therefore not a new
collection. No job id is stored (the snapshot carries none; adding one would change the worker's document, out of scope).

**Proposal (question Q2): complete = `PolicySnapshot.ruleComplete()`**, the existing flag every other "may I conclude
from this snapshot" gate uses (proposal observation, HA pairing, merges, I13), with its SQL twin `gap(...)`. The stricter
`Report.complete` is not used as the gate, because an advisory failure (hit counters or object inventory unavailable)
leaves every rule present; such a collection is counted and its advisory reasons are stored as closed words (section 4,
row kind `ADVISORY`), so S5 can say "hit counters not returned" beside the Unused card instead of hiding the package.

| Snapshot state | What is written |
|---|---|
| `ruleComplete()` true, no failure | One `COUNTED` header and its count rows |
| `ruleComplete()` true, advisory failures | One `COUNTED` header, its count rows and one `ADVISORY` row per advisory reason |
| Not rule-complete, a failure is `COLLECTION_PENDING` | **Nothing**: the collection is still running and its final snapshot replaces the row |
| Not rule-complete otherwise (a lost layer, a page error, ...) | One `NOT_COUNTED` header, reason `COLLECTION_INCOMPLETE`, **no counts, no rule counts, no denominators** |

A `NOT_COUNTED` header exists so that S6 can show "collection incomplete" at its time instead of a silent hole; writing no
row would make a failed collection look like no collection (alternative in Q2). **A zero is never written for something
that was not counted.** In practice a not-rule-complete row is rarely the current one (`save` keeps the last rule-complete
snapshot current), so most `NOT_COUNTED` headers come from a package's first or recovering collection.

## 4. Table shape

Two tables: a header per counted collection, and its count rows.

### 4.1 `policy_insight_count_collection` -- one row per package, collection, threshold set and definition version

| Column | Type | Notes |
|---|---|---|
| `count_collection_id` | `BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | |
| `policy_id` | `TEXT NOT NULL REFERENCES policy_snapshot(policy_id) ON DELETE CASCADE` | Package ref. Opaque, compared byte-exact, never parsed (AGENTS.md identity law). Cascade = rule-history parity (section 7) |
| `snapshot_collected_at` | `TIMESTAMPTZ NOT NULL` | Collection ref and the **only** evidence time |
| `source_id`, `container_id` | `TEXT NOT NULL` | Opaque refs copied from the snapshot metadata at write time, so S5 groups by management server and container without reading the snapshot document |
| `vendor` | `TEXT NOT NULL CHECK (vendor IN ('CP','PAN'))` | `PolicyInsights.VENDORS` |
| `count_state` | `TEXT NOT NULL CHECK (count_state IN ('COUNTED','NOT_COUNTED'))` | |
| `not_counted_reason` | `TEXT NULL CHECK (not_counted_reason IN ('COLLECTION_INCOMPLETE','ENGINE_FAILED'))` | `CHECK ((count_state = 'NOT_COUNTED') = (not_counted_reason IS NOT NULL))` |
| `unused_days` | `INTEGER NOT NULL CHECK (unused_days BETWEEN 1 AND 3650)` | Threshold in force (V364 range) |
| `expiring_horizon_days` | `INTEGER NOT NULL CHECK (expiring_horizon_days BETWEEN 1 AND 90)` | I9 horizon in force |
| `ledger_day` | `DATE NULL` | Usage-ledger day I13/I14 were evaluated against (question Q5); null on `NOT_COUNTED` |
| `definition_version` | `SMALLINT NOT NULL CHECK (definition_version >= 1)` | Version of the counting rules (which sub-kinds, which words). A trend never joins two versions silently |
| `rules_access`, `rules_inline_layer`, `rules_nat`, `rules_other`, `rules_inherited_access`, `rules_inherited_nat` | `INTEGER NULL CHECK (... >= 0)` | `PolicySnapshot.RuleCounts`, by rulebase, **no total column**; CHECKs `rules_inline_layer <= rules_access`, `rules_inherited_access <= rules_access`, `rules_inherited_nat <= rules_nat`; all null exactly when `NOT_COUNTED` |
| `security_rules_enabled`, `disabled_rules`, `outside_security_rules`, `hits_collected`, `hits_missing` | `INTEGER NULL CHECK (... >= 0)` | `PolicyInsights.Counts` denominators the cards print ("of N enabled security rules", "of N rules with a counter"); null exactly when `NOT_COUNTED` |
| `recorded_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` | Database clock: audit and operations only; never shown as the age of evidence |

Unique `(policy_id, snapshot_collected_at, unused_days, expiring_horizon_days, definition_version)`: the idempotency key
(section 5).

### 4.2 `policy_insight_count` -- the counts of one header

| Column | Type | Notes |
|---|---|---|
| `count_collection_id` | `BIGINT NOT NULL REFERENCES policy_insight_count_collection(count_collection_id) ON DELETE CASCADE` | |
| `row_kind` | `TEXT NOT NULL CHECK (row_kind IN ('TYPE_TOTAL','FINDING','NOT_EVALUABLE','ADVISORY'))` | See below |
| `insight_type` | `TEXT NOT NULL CHECK (insight_type IN ('I1',...,'I14','NONE'))` | `NONE` only for `ADVISORY` |
| `evidence_grade` | `TEXT NOT NULL CHECK (evidence_grade IN ('PROVEN','SUPPORTED','INDICATED','NOT_ESTABLISHED','NOT_EVALUABLE','NONE'))` | `NONE` for `TYPE_TOTAL` and `ADVISORY`; `NOT_EVALUABLE` for `NOT_EVALUABLE` rows |
| `sub_kind` | `TEXT NOT NULL CHECK (sub_kind IN ('NONE','EXPIRED','EXPIRING','SCHEDULE_UNKNOWN','REDUNDANT','CONFLICT','PARTIAL','OLD_LAST_HIT','ZERO_HITS'))` | Only on `FINDING` rows of I9 (schedule), I1-I4 (shadow) and I10 (unused); `NONE` elsewhere (question Q11) |
| `reason` | `TEXT NOT NULL CHECK (reason IN ('NONE', ...closed list...))` | `NOT_EVALUABLE`: the engine's closed evidence word (`NotEvaluable.evidence`); `ADVISORY`: the advisory failure reason; `NONE` otherwise. The list is one Java constant (UNKNOWN U3) |
| `scope` | `TEXT NOT NULL CHECK (scope IN ('RULES','PACKAGE'))` | `PACKAGE` only for a `NOT_EVALUABLE` row whose engine row has `rules = null` (the type cannot be evaluated for the whole package) |
| `item_count` | `INTEGER NULL CHECK (item_count >= 0)` | `TYPE_TOTAL` and `FINDING`: number of insights (the rows a queue lists; one insight may name two rules, I11/I12 name objects). `NOT_EVALUABLE`: rules left out, or objects when the engine gives objects. `ADVISORY`: failures of that reason. Null only for a `PACKAGE`-scope `NOT_EVALUABLE` row without a number, and for a `TYPE_TOTAL` of a type that is package-wide not evaluable (CHECK) |

Primary key `(count_collection_id, row_kind, insight_type, evidence_grade, sub_kind, reason)`. A `NOT_COUNTED` header has
no rows (enforced by the writer and a test, not by SQL).

**Row kinds.**

- `TYPE_TOTAL`: exactly one per type of `PolicyInsights.TYPES` (14 rows) per `COUNTED` header, the value of `byType`, so a
  zero is **explicit** and "absent" never means zero. It is null when the type is not evaluable for the whole package.
- `FINDING`: one per (type, grade, sub-kind) with a non-zero count. For each type the `FINDING` rows sum to its
  `TYPE_TOTAL` (a CHECK-free invariant, test `S4-5`).
- `NOT_EVALUABLE`: one per `Report.notEvaluable` entry (type, closed evidence word, rules or package scope).
- `ADVISORY`: one per advisory reason of the collection (section 3).

**What S5/S6 derive from this.** A queue card is a pure function of the rows: e.g. Shadowed = `FINDING` rows of I1-I4
with grade other than `NOT_EVALUABLE`; Expired = I9 rows with sub-kind `EXPIRED` or `EXPIRING`; the "+N not evaluable"
line = the grade-`NOT_EVALUABLE` rows of the queue's types plus their `NOT_EVALUABLE` rows; a card is null when its
types' totals are null or (Unused) when no counter was returned. This function is ported once to Java from
`policyInsightActions.ts` and parity-tested (section 10, `S4-6`); a later card change changes the function, not the
stored history.

**Counts and closed words only.** Schema-test sentence (acceptance `S4-3`): *for both tables, every column of type `text`,
`varchar`, `char`, `json`, `jsonb` or `bytea` is either `policy_id`, `source_id` or `container_id` (opaque refs) or carries
a CHECK that limits it to a closed list of words equal to the Java constant it mirrors; any other text-like column, and
any `json`/`jsonb`/`bytea` column, fails the test.*

**Size (ESTIMATE).** A `COUNTED` collection writes one header (about 200 bytes) and about 14 + 25 + 10 + 2 = 50 count rows
(about 70 bytes each with index), about 4 KB. With about 100 packages (S2: 45 + 54) and a ceiling of 6 new collections per
package per day (four scheduled windows plus event and manual runs; reused Check Point domains add none), that is about
100 x 6 x 365 x 4 KB = about 0.9 GB per year. The real number is measured in the first month (`S4-17`).

## 5. Write point

**Who.** A new service-side component, `PolicyInsightCountWriter` (name proposal), in `ui2-service` (database role
`ui2_service`), on its own `@Scheduled(fixedDelay)` tick beside `PolicyHygieneFleetSummary.keepCurrent`. Not the
collection worker: `ui2-policy` cannot run `PolicyInsights` (module boundary) and the collection path must not carry
analysis CPU. Not a request: the read path never writes (design section 5).

**When.** A package is due when its current `policy_snapshot` row (`policy_id`, `collected_at`) has no header for the
current (`unused_days`, `expiring_horizon_days`, `definition_version`). One package per tick; a steady fleet costs one
catalog read per tick (`policy_snapshot.metadata` and `collected_at`, never the document, plus one indexed lookup).

**How (one transaction per package and collection).**

1. Read the stored snapshot. Decide its state (section 3). `COLLECTION_PENDING`: skip, write nothing.
2. Rule-complete: compute the `PolicyInsights.Report` **outside** the write transaction (it is CPU, not database work),
   with the evaluation instant = `snapshot_collected_at` and the ledger day passed in (section 6).
3. Open one audited transaction (`AuditedTransactionBoundary`, actor fingerprint of the writer, action id
   `policy_insight_count_write`): `INSERT` the header `ON CONFLICT (idempotency key) DO NOTHING RETURNING
   count_collection_id`; only when a row came back, insert all count rows; commit. Header and rows are all-or-nothing.
4. Not rule-complete: the same transaction with a `NOT_COUNTED` / `COLLECTION_INCOMPLETE` header and no rows.

**Idempotency per collection.** The unique key makes a second writer (another replica, a retry, a re-tick) a no-op: the
losing transaction inserts no header and therefore no rows. A collection is counted once per threshold set and definition
version; nothing is ever updated.

**Threshold or definition change.** The current collection becomes due again and gets a **second** header under the new
values; the earlier header stays. Older collections cannot be recounted (only the current snapshot document is stored),
so history is never rewritten; S6 shows the break.

**Only the current snapshot is counted.** If two collections of one package land between two ticks, the earlier one is
never counted. With a 30-second tick against six-hourly windows this is rare; the trend is "per counted collection", and
S6 says so.

## 6. Time

- Every evaluation takes its instant as a parameter (`PolicyEvaluationTakesTimeFenceTest`). For a stored count the
  instant is the snapshot's `collected_at` (question Q4): I9 ended / expiring is judged as of the collection; I10 is
  already judged at collection time. The writer's tick may read the clock only to schedule itself.
- The usage-ledger day for I13/I14 is today `LocalDate.now(ledgerClock)` inside `PolicyQueryService`. The build passes it
  as a parameter: the UTC date of `snapshot_collected_at`, stored in `ledger_day` (question Q5).
- Every age S5/S6 print is the age of the collection (`snapshot_collected_at` against the request instant); `recorded_at`
  is never an age. S5 prints "as of collection, <age>" beside each count: the live package tab evaluates I9 at the
  request instant and may differ for a schedule that ended after the collection; the deep link opens the live view.

## 7. Retention

**Recommendation (question Q7): retention as rule history, literally D6.**

- Rows live as long as their package's `policy_snapshot` row and are deleted with it (`ON DELETE CASCADE`), exactly as
  `policy_rule_history` (V120): that table has no age limit, no janitor and no setting on main.
- No age janitor and no setting in v1.

Reasons:

1. D6 says "retention as rule history"; rule history keeps everything for the package's life. A shorter default would
   delete trend the PO chose to keep, and deletion is irreversible.
2. The rows hold no identity, no address and no rule text (counts and closed words only), so privacy does not ask for
   a short life, unlike flows (90 days) or counter samples (120 days proposed).
3. The trend's value grows with its length ("are we improving" over quarters); one year is about 0.9 GB at the ceiling
   (section 4), small beside the snapshot documents and rule history.
4. The build measures bytes per collection and collections per day in its first month (`S4-17`) and records them; if
   the measured growth is a concern, the PO adds a days setting then (alternative in Q7: a nullable
   `insight_count_retention_days` column on `policy_schedule_settings`, default "keep", floor 90 days, plus a bounded
   janitor in the `CutoverFlowRetention` shape that never removes a package's newest `COUNTED` header).

A removed package (device deleted, `policy_snapshot` row deleted) takes its trend with it (question Q8).

## 8. Access and masking

- **Who reads.** Only through the Insights read models under the existing `POLICY_READ` action (`security_admin`,
  `onboarding_admin`, `replay_viewer` masked), as the package Insights tab today. No export of the raw tables, no write
  by any request.
- **aiview (`replay_viewer`) sees counts.** The tables hold no names; a read adds package and container display names only
  from `policy_snapshot.metadata` through `PolicyPrivacy` with `TopologyNamePseudonymizer` (e.g. `CLS-ROMEO-01` /
  `FW-TANGO-04`). The response is an allowlist by field name; a field it does not name is withheld. `policy_id` is
  returned only in the form the existing Insights routes return it to the same role.
- **Audit.** The header table carries an audit trigger: opaque ids, closed words, numbers and times only. The count rows are
  written and cascaded in the same audited transaction and are listed in `AuditCoverageCompletenessTest.NOT_MUTATION_BEARING`
  with that reason (V344 item/event pattern). No column needs tier 2 in `audit_redaction_policy`. *Built (U5, section 15):*
  the trigger is the statement-level, count-only `tr_audit_policy_insight_count_collection` of the V406 shape (one
  `audit_log` row per policy and statement: policy id, header count, count state), registered in
  `AuditCoverageCompletenessTest.AUDITED_BY_NAMED_TRIGGER`. A `trg_audit_*` row trigger would put every column into the
  audit presentation allowlist, which a lane may not change, and would copy per-package counts into `audit_log`.
- **Logs and errors** carry counts and exception class names only; never a package id, name or count of one package.
- **Grants (module roles, `DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md`).** Both tables: unit `policy`,
  status `OWNED`, role `service` in `table-ownership.tsv`; the migration grants `ui2_service` `SELECT, INSERT` (and
  `ui2_app` the same while it is the live login role) in its own `DO $grants$` block. No `UPDATE` (write-once) and no
  `DELETE` (no janitor; the cascade from `policy_snapshot` runs as the table owner). `ui2_policy`, `ui2_compliance` and every
  other role get nothing. If the PO picks the janitor alternative of Q7, `DELETE` is added for `ui2_service` only.

## 9. Concurrency and failure

- **Two replicas, one collection.** Unique key + `ON CONFLICT DO NOTHING`; the loser writes nothing. Whether more than
  one `ui2-service` replica runs the tick is UNKNOWN U7; idempotency keeps the data right either way, only CPU is spent
  twice.
- **Compute contention.** The report needs one of the two `hygieneSlots`. Proposal (question Q6): the writer and the
  fleet hygiene tick first take one shared one-permit background lock, so background work never holds both slots and a
  request always finds one; the writer skips its tick when it cannot get the lock.
- **Snapshot replaced during the computation.** The header is keyed by the `collected_at` it counted, so the counts stay
  a true record of that collection; the newer collection is counted on a later tick.
- **Package deleted during the computation.** The header insert fails on the foreign key, the transaction rolls back,
  nothing is left behind.
- **Engine or write failure.** The transaction rolls back its own writes only; the package's earlier headers stay and are
  still served as "older collection" by the reads; the package is retried on a later tick. Proposal (question Q12): after
  three consecutive failures for one collection the writer stores a `NOT_COUNTED` / `ENGINE_FAILED` header, so the failure
  is durable and visible on S5/S6 and the writer stops spending CPU on it; a later definition version recounts it.
- **No zero for a failure.** A failure, a missing count or a missing header is `UNKNOWN` on the screen, never 0 (AGENTS.md
  "UNKNOWN / fail-closed law").
- **No device.** The writer and every read use stored data only.

## 10. What S5 and S6 read (exact queries in prose)

Common inputs: the current `unused_days` and `expiring_horizon_days` from `policy_schedule_settings`, and the current
`definition_version` (a Java constant). No read calls `PolicyHygiene`, `PolicyInsights` or reads a snapshot document.

**S5 -- fleet overview (one row per package, sorted).**

1. Package list: from `policy_snapshot`, select `policy_id`, `collected_at` and the `metadata` column (never `snapshot`),
   for vendors `CP` and `PAN`; other vendors are listed as "not covered" with the fleet hygiene link, never as zeros.
2. Newest header per package under the current settings: from `policy_insight_count_collection`, where
   `definition_version`, `unused_days` and `expiring_horizon_days` equal the current values, take one row per `policy_id`
   ordered by `snapshot_collected_at` descending then `count_collection_id` descending (`DISTINCT ON (policy_id)`).
3. Newest `COUNTED` header per package under the same filter, the same way with `count_state = 'COUNTED'` added (when step
   2 already returned a `COUNTED` row, it is the same row).
4. Count rows: from `policy_insight_count`, all rows whose `count_collection_id` is in the set of step 3.
5. In Java: the card function of section 4 turns each package's rows into queue counts (number, or null with its reason),
   and a status word from steps 1-3: `CURRENT` (step 3's `snapshot_collected_at` equals the package's `collected_at`),
   `OLDER_COLLECTION` (the current collection is not counted yet), `LAST_COLLECTION_INCOMPLETE` or `COUNT_FAILED` (step 2 is
   `NOT_COUNTED` with that reason), `NOT_COUNTED_YET` (no header at all).
6. Sort by the requested queue's count descending; packages whose card is null or that have no count sort after all
   counted ones (never as zero); tie-break by `policy_id` so every role sees the same order. Page (`pageSize` default 50,
   cap 200) with `total` and "+N more". No fleet or container sum by default (question Q10: a shared Check Point layer or
   an inherited Palo Alto rule is counted once per package).
7. Each count deep-links into the package's Insights tab with the queue preselected.

**S6 -- trend of one package.**

1. Headers: from `policy_insight_count_collection` where `policy_id` is the package and `definition_version` is the current
   one (and `snapshot_collected_at` is earlier than the `before` cursor when given), ordered by `snapshot_collected_at`
   descending then `count_collection_id` descending, limit 401 (400 points plus one to know there are earlier ones).
2. Count rows of those headers, as in S5 step 4.
3. In Java: reverse to time order; when one collection has several headers (a threshold change), the point uses the header
   under the current thresholds and lists the others as "counted under other thresholds"; consecutive headers with
   different thresholds start a new series with the reason printed; a `NOT_COUNTED` header is a labelled gap; no line is
   drawn across a gap or a break. "+N earlier" with the `before` cursor. Headers of an earlier definition version are not
   joined; the page says how many exist.

**S4 read (proposal, question Q13).** S4 itself ships one per-package read, `GET
/api/v2/policy/policies/{id}/insight-counts` (`POLICY_READ`, masked; S6 step 1-2 with the newest header first), and its CLI
row, so the stored counts can be compared with the live tab before S5 exists.

## 11. Acceptance criteria (tests the build lane must add; status in section 15)

Synthetic data only (`FW-TANGO-04-PKG-n`, `CLS-ROMEO-01`, `192.0.2.0/24`); database rows through
`hosta_test_run.py --integration`.

| Row | What a test must prove |
|---|---|
| `S4-1` | Migration: creates exactly the two tables, their CHECKs, unique key, indexes and audit trigger; runs twice inside one rolled-back transaction without error (dry run in its header comment); `MigrationAdditiveFenceTest` passes; no route, gate row or capability changes in the migration |
| `S4-2` | Migration fence and grants: `table-ownership.tsv` has one row per table (`policy`, `OWNED`, `service`) and `ModuleRoleGrantDecisionFenceTest` passes; `DatabaseRoleGrantMatrixIntegrationTest` shows `ui2_service` with `SELECT, INSERT` only, no `UPDATE`/`DELETE` for any runtime role, nothing for `ui2_policy` or `ui2_compliance` |
| `S4-3` | No-text schema test of section 4 fails on an added free-text, json or bytea column and on a closed-word CHECK that admits a word outside its Java constant |
| `S4-4` | Planted rule, object, section and container names in the fixture occur nowhere in the two tables, in `audit_log` or in the writer's log lines |
| `S4-5` | Row invariants: 14 `TYPE_TOTAL` rows per `COUNTED` header; `FINDING` rows of a type sum to its total; a `NOT_COUNTED` header has no rows and null rule counts and denominators |
| `S4-6` | Card parity: for every fixture, the Java card function over stored rows equals TypeScript `queueCardSummaries` / `extraCardCounts` on the live report (count, null card, breakdown, "+N not evaluable") |
| `S4-7` | Completeness: `ruleComplete()` snapshot is counted; an advisory failure adds `ADVISORY` rows; a lost-layer snapshot writes `NOT_COUNTED` / `COLLECTION_INCOMPLETE`; a `COLLECTION_PENDING` snapshot writes nothing; no zero for anything not counted |
| `S4-8` | Idempotency: two writers released by a barrier leave one header and one row set; a re-tick writes nothing; a reused Check Point domain adds no header |
| `S4-9` | Threshold change: a second header under the new thresholds, the first untouched; S6 marks the break |
| `S4-10` | Determinism and time: same snapshot, thresholds and ledger day give equal rows twice; the writer passes the collection instant and ledger day; `PolicyEvaluationTakesTimeFenceTest` stays green with the writer listed only as a scheduling entry point |
| `S4-11` | Failure: an injected engine or write fault leaves earlier headers untouched and served as `OLDER_COLLECTION`; after three faults an `ENGINE_FAILED` header; log has counts and class names only |
| `S4-12` | Contention: while the writer runs, a request still gets a hygiene slot; the writer skips its tick when the background lock is taken |
| `S4-13` | Retention: deleting a `policy_snapshot` row cascades its headers and rows; nothing else deletes (no janitor) |
| `S4-14` | Performance guard: the S4 read (and later S5/S6) touches only the two tables, the settings row and `policy_snapshot.metadata`; a spy proves no `PolicyHygiene`, `PolicyInsights` or snapshot-document read; a 1,000-package synthetic fleet answers within a stated budget |
| `S4-15` | Masking: `AiviewRawVersusMaskedSweepTest` seeds planted package and container names, GETs the new route as `replay_viewer` and finds none; `AiviewReachableRoutes` lists it as masked; `KNOWN_LEAKS` unchanged; the CLI output for `replay_viewer` is the same projection; the route is `POLICY_READ` in `PolicyRoutes` |
| `S4-16` | Audit: the header trigger records opaque ids and closed words only; `AuditCoverageCompletenessTest` passes with the count table in `NOT_MUTATION_BEARING`; `AuditRedactionPolicyTest` passes |
| `S4-17` | Sizing: a synthetic fleet run records bytes per collection and rows per collection in the build record, replacing the estimate of section 4; the first live month's counts are recorded by the PO's aiview run |
| `S4-18` | No device: an architecture test proves the writer and the read issue no device command |

Real-environment acceptance (aiview persona, counts only, after the build): one Check Point package and one Palo Alto
device group show the same counts on the S4 read as on their package tab for the same collection (`MATCH` /
`MISMATCH`). Stays `PLANNED` until then.

## 12. Implementation outline for the build lane (after the freeze)

1. Migration number by the rule of the lane's brief; one additive, repeatable file: the two tables (section 4), indexes
   (the unique key; `(policy_id, snapshot_collected_at DESC)` for S5 and S6; the primary key of the count table serves
   the join), audit trigger, `DO $grants$` block, table comments, dry run and rollback sentence (additive; dropping the
   tables later is a separate PO-approved migration because it deletes history).
2. `table-ownership.tsv` rows; `NOT_MUTATION_BEARING` entry.
3. `persistence-policy`: `PolicyInsightCountRepository` (insert-if-absent with rows; the S5/S6 queries of section 10).
4. `service`: `PolicyInsightCounts` (rows from a `Report`; the Java card function, one authority, parity-tested);
   `PolicyQueryService` seam taking the evaluation instant and ledger day; `PolicyInsightCountWriter` tick with the
   shared background lock; the S4 read route in `PolicyRoutes` (`POLICY_READ`), `PolicyPrivacy` allowlist entries,
   `AiviewReachableRoutes`.
5. `cli`: one `PolicyCli` row for the S4 read.
6. Tests `S4-1`..`S4-18`; run with `--java scoped --integration` and the architecture tests.
7. Project state: build history row, backlog status, this contract's acceptance rows updated.

## 13. UNKNOWN list (not established by the repository)

Status after the freeze (PO 2026-12-17) and the build (section 15). A closed row says what closed it.

| # | UNKNOWN | Who resolves it | Status |
|---|---|---|---|
| U1 | Cost of one `PolicyInsights` report on a real package at real rule counts (only synthetic budgets exist) | Build lane measurement | **Open**: no real package on the test host; measured by the first live month with `S4-17` |
| U2 | New collections per package per day in the estate, hence row volume | First month (`S4-17`) | **Open** (PO's aiview run) |
| U3 | The closed list of `NotEvaluable.evidence` words and advisory reasons (several engines define them; not one constant today) | Build lane (enumerate from source into one constant) | **Closed by the build**: `PolicyInsightCountRepository.REASONS` (the V411 CHECK, word for word) and the sentence-to-code map `PolicyInsightCounts.REASON_CODES`; an unmapped sentence is stored as `UNLISTED` and still counted |
| U4 | Whether the TypeScript partition and the Java port agree on every edge case (I9 `SCHEDULE_UNKNOWN` with a grade other than `NOT_EVALUABLE`, I3 cover action, package-level not-evaluable) | Build lane parity test | **Closed for S4** by `PolicyInsightCountsTest.s4_6_*` (a line-by-line Java mirror of the TypeScript functions over the live report); the Disabled card's "observed 90 days or more" split is not derivable from the stored grain (no I8 sub-kind, Q11) and S5 must not show it from stored counts. A cross-language fixture run against the TypeScript itself stays with S5 |
| U5 | Whether `AuditRedactionPolicyTest` needs explicit rows for opaque id columns | Build lane | **Closed by the build**: no; the count-only statement trigger copies no column (section 8) |
| U6 | Whether two different documents of one package can carry the same `collected_at` (the change feed adds document size to its version string) | Build lane test; if yes, add a size column to the key | **Closed**: no. `PolicySnapshotRepository.save` replaces a row only when `collected_at` strictly grows, and the writer re-checks under a row lock that the stored row is still the counted collection (`Written.SNAPSHOT_CHANGED`) |
| U7 | How many `ui2-service` replicas run the tick, and whether a leader seam exists | Build lane / host register | **Open, harmless**: the unique key makes a second replica a no-op (`S4-8`); only CPU is spent twice |
| U8 | Whether I13/I14 counts for a past ledger day are reproducible after late log uploads | PO (Q5) | **Closed by Q5**: accepted; a stored I13/I14 count is "as of its ledger day" and may be older than the ledger after a late upload |

## 14. Questions for the PO (recommendation first)

PO answer 2026-12-17 (poll, verbatim label): **"Hepsini kabul et, dondur ve geliştir"** ("accept all, freeze and build"):
every recommendation below is the answer.

| # | Question | Recommendation (= PO answer 2026-12-17) | Alternative (not chosen) |
|---|---|---|---|
| Q1 | Grain: this draft or the 2026-12-10 draft | **This draft: (type, grade, sub-kind) counts; cards derived by one Java function.** Pro: the brief's grain; a card change needs no recount and keeps history. Con: S5 runs the card function per package (cheap, in memory) | 2026-12-10 card cells. Pro: stored = shown, no function at read. Con: a card change breaks the series |
| Q2 | "Complete collection" and partial ones | **`ruleComplete()` gates counting; advisory reasons stored as words; a not-rule-complete collection gets a `NOT_COUNTED` header with `COLLECTION_INCOMPLETE`; `COLLECTION_PENDING` writes nothing.** Pro: same flag as every other gate; failure visible on the trend. Con: one more state for readers | Strict `Report.complete`, and partial collections store nothing. Pro: simplest. Con: packages without hit counters disappear; failure looks like no collection |
| Q3 | One table or two | **Two (header + rows).** Pro: thresholds, rule counts and state once per collection; write-once; cascade. Con: one join | One wide row per count. Pro: no join. Con: repeats header data about 50 times |
| Q4 | Evaluation instant | **The collection time.** Pro: reproducible, idempotent, honest age. Con: I9 can differ from the live tab; S5 says "as of collection" | Write time. Con: a recount changes counts for the same collection |
| Q5 | I13/I14 (ledger-dependent) | **Count them with `ledger_day` = UTC date of the collection.** Pro: the Broad card is complete. Con: late uploads make the stored count older than the ledger (U8) | Leave them `NOT_EVALUABLE`. Con: fleet Broad differs from the tab |
| Q6 | Writer seam | **Service tick, one package per tick, sharing a background lock with the fleet hygiene tick.** Pro: a request always finds a slot. Con: slower catch-up after a large collection | Extend the fleet hygiene tick. Con: hygiene summary waits behind Insights passes |
| Q7 | Retention | **As rule history: cascade with the package, no age limit, no janitor in v1; measure the first month.** Pro: literal D6, nothing irreversible. Con: grows about 0.9 GB a year at the ceiling | Nullable days setting (default keep, floor 90) plus a janitor keeping each package's newest count. Pro: bounded when set. Con: more build, a delete path |
| Q8 | Package removed | **Cascade (rule-history parity).** Con: its trend is gone | No foreign key, expire by age. Con: differs from D6 |
| Q9 | ASA / FortiGate | **Not in S4; S5 lists them as "not covered" with the fleet hygiene link.** | Store hygiene classes with a second vocabulary |
| Q10 | Fleet or container sums on S5 | **None; per-package rows.** Pro: no double count of shared layers or inherited rules | A labelled per-package sum |
| Q11 | Sub-kinds stored | **I9 (expired / expiring / schedule unknown), I1-I4 shadow kind, I10 unused kind.** Pro: every card and its breakdown is derivable. Con: a new sub-kind needs a definition version | Type and grade only. Con: Expired, Shadowed and Unused cards cannot be derived exactly |
| Q12 | Repeated engine failure | **Durable `ENGINE_FAILED` header after three attempts.** Pro: visible, stops wasting CPU. Con: that collection is recounted only by a definition change | Keep retrying in memory. Con: invisible after a restart |
| Q13 | Read route in S4 | **One per-package route and CLI row.** Pro: counts comparable with the tab before S5. Con: one more route to mask | No route until S5 |
| Q14 | Read action | **`POLICY_READ`.** Pro: same audience as the tab; no names stored | A new action. Con: role work without a privacy gain |

Freeze steps, as done: (1) no external review was requested for this freeze; (2) the PO answered Q1-Q14 on 2026-12-17;
(3) the answers are written above, the closed UNKNOWN rows are marked in section 13, the status line is `FROZEN`, and the
2026-12-10 draft is marked `SUPERSEDED`; (4) `policy_insights_p3__s4_count_storage_build` took migration V411.

## 15. Build record (2026-12-17, lane `q-20261217-2022-G2605-D29-p1-pi-s4-freeze-and-build`)

**What was built.** Migration `V411__policy_insight_counts.sql` (the two tables of section 4, their CHECKs, the unique key,
the `(policy_id, snapshot_collected_at DESC, count_collection_id DESC)` index, the write-once UPDATE refusal, the count-only
audit trigger, grants `SELECT, INSERT` to `ui2_service` and `ui2_app` only); `table-ownership.tsv` rows (`policy`, `OWNED`,
`service`); `PolicyInsightCountRepository` (persistence-policy: due list, write, headers, rows, newest); service classes
`PolicyInsightCounts` (rows from a report, reason codes, the Java card function), `PolicyInsightCountWriter` (the tick),
`PolicyBackgroundLock` (shared with `PolicyHygieneFleetSummary.keepCurrent`), `PolicyInsightCountReader` and the route
`GET /api/v2/policy/policies/{id}/insight-counts` (`POLICY_READ`, `PolicyRoutes`, `PolicyPrivacy` keys) with the CLI command
`policy-insight-counts`; `PolicyQueryService.countReport` (evaluation instant and ledger day as parameters, computed outside
the interactive caches, one analysis slot at a time). No UI, no setting, no device command, no gate row.

**Points decided inside the contract** (each is a precision of a section above, not a change of a PO answer):

| Point | Section | As built | Why |
|---|---|---|---|
| `scope` values | 4.2 | `NONE` (TYPE_TOTAL, FINDING, ADVISORY), `RULES`, `OBJECTS`, `PACKAGE`; `scope` is part of the primary key | "every count says what it counts": a Palo Alto I11 not-evaluable row counts objects, not rules; one type and code may occur both package-wide and counted |
| Pass not-evaluable rows | 4.2 | The I3/I4/I5/I7 pass lists (`unionCover`, `partialShadow`, `merge`, `safeReorder` `.notEvaluable`) and the shadow engine's not-readable rules (`counts.notReadable`, stored under I1 as `SHADOW_NOT_READABLE`) are `NOT_EVALUABLE` rows too | The Shadowed and Reorder cards' "+N not evaluable" (S4-6 parity) count them |
| `TYPE_TOTAL` null | 4.2 | Null only when the type has a package-wide `NOT_EVALUABLE` row **and** found nothing; a type that found insights keeps its count | The `FINDING` rows of a type always sum to its non-null total; a found insight is never hidden |
| NAT UNKNOWN part | 3 | `ruleComplete()` admits the explicit UNKNOWN NAT part (`VENDOR_NAME_NOT_UNIQUE`); it is stored as an `ADVISORY` row `NAT_PART_UNKNOWN` | Visible beside the counts, never silent |
| `source_id`, `container_id` | 4.1 | Nullable: null when the snapshot metadata names none | Never an invented ref |
| Snapshot replaced mid-count | 5, 9 | The write re-reads the package row `FOR SHARE` and writes nothing when its `collected_at` changed (`SNAPSHOT_CHANGED`); the newer collection is counted on a later tick | Counts stay a true record of the collection they name |
| Pending checkpoint | 3 | Passed over in memory until the package's stored collection changes, so it never blocks the tick | "writes nothing" without a busy loop |
| Audit | 8 | Statement-level count-only trigger (U5) | See section 8 |
| Read shape | 10 | Headers of the current definition version, newest first, `limit` 1-400 (default 50), `before` cursor, `moreEarlier`, `nextBefore`; `countStatus` from the newest header under the current thresholds; the read holds no query service (S4-14 by construction); keys `countType` / `countGrade` for the stored type and grade so the closed word `NONE` passes the aiview projection | Masking and performance guard |

**Acceptance rows** (automated on HOST-A; real-environment acceptance stays `PLANNED`):

| Row | Test | Status |
|---|---|---|
| S4-1 | `PolicyInsightCountsPostgresTest.s4_1_*` (shape, keys, triggers, cascade, dry run twice in one rolled-back transaction); `MigrationAdditiveFenceTest` | AUTOMATED |
| S4-2 | `PolicyInsightCountsPostgresTest.s4_2_*`; `ModuleRoleGrantDecisionFenceTest`; `DatabaseRoleGrantMatrixIntegrationTest` | AUTOMATED |
| S4-3 | `PolicyInsightCountsPostgresTest.s4_3_*` | AUTOMATED |
| S4-4 | `PolicyInsightCountsTest.s4_4_*`; `PolicyInsightCountsPostgresTest.endToEnd_*` (tables and `audit_log`); log lines carry class names only (code review) | AUTOMATED |
| S4-5 | `PolicyInsightCountsTest.s4_5_*` | AUTOMATED |
| S4-6 | `PolicyInsightCountsTest.s4_6_*` (Java mirror of the TypeScript partition; see U4) | AUTOMATED (Java mirror) |
| S4-7 | `PolicyInsightCountWriterTest.s4_7_*`, `PolicyInsightCountsTest.s4_7_*`, `PolicyInsightCountsPostgresTest.s4_7_*` | AUTOMATED |
| S4-8 | `PolicyInsightCountsPostgresTest.s4_8_*` (barrier), `PolicyInsightCountWriterTest.s4_8_*` | AUTOMATED |
| S4-9 | `PolicyInsightCountWriterTest.s4_9_*` (S6 marks the break: S6) | AUTOMATED (storage half) |
| S4-10 | `PolicyInsightCountsTest.s4_10_*`, `PolicyInsightCountWriterTest.s4_7_*`; `PolicyEvaluationTakesTimeFenceTest` (the writer reads no clock, no entry point added) | AUTOMATED |
| S4-11 | `PolicyInsightCountWriterTest.s4_11_*`, `PolicyInsightCountsPostgresTest.s4_7_*` | AUTOMATED |
| S4-12 | `PolicyInsightCountWriterTest.s4_12_*` | AUTOMATED |
| S4-13 | `PolicyInsightCountsPostgresTest.s4_13_*` | AUTOMATED |
| S4-14 | `PolicyInsightCountsTest.s4_14_*` (the read holds no query service), `PolicyInsightCountsPostgresTest.endToEnd_*`; the 1,000-package fleet budget belongs to the S5 fleet read | AUTOMATED (per-package read) |
| S4-15 | `PolicyInsightCountsTest.s4_15_*`; `AiviewRawVersusMaskedSweepTest` and `AiviewMaskingLeakAuditTest` enumerate the new route automatically (`KNOWN_LEAKS` unchanged); CLI prints the server's projection | AUTOMATED |
| S4-16 | `PolicyInsightCountsPostgresTest.endToEnd_*`; `AuditCoverageCompletenessTest` | AUTOMATED |
| S4-17 | Bytes and rows per collection of the first live month | PLANNED (PO aiview run) |
| S4-18 | `PolicyInsightCountsNoDeviceAccessFenceTest` | AUTOMATED |

Real-environment acceptance (aiview persona, counts only): one Check Point package and one Palo Alto device group compared on
`policy-insight-counts` against their package tab for the same collection (`MATCH` / `MISMATCH`) -- `PLANNED`.

### S6 build record (2026-12-17, lane `q-20261217-2222-G2610-D34-p1-pi-s6-package-trend`)

**What was built** (section 10 "S6 -- trend of one package", steps 1-3; no migration, no route, no device command, no gate row, no
setting). The existing `GET /api/v2/policy/policies/{id}/insight-counts` answer gains a `trend` object built by the pure Java class
`PolicyInsightTrend` (no clock, no database, no snapshot) from the page of headers the reader already holds; the reader still holds no
`PolicyQueryService` (S4-14 by construction). `PolicyInsightCountReader` reads through a small package-private `Store` seam (the
repository stays the only production implementation) so the answer can be unit-tested without a database. `PolicyPrivacy` gains the
closed-word keys `trendNote`, `breakReason`, `startReason`, `unknownReason`, `startsAt` and `endsAt`; counts and the other trend keys
already pass. In the package Insights tab a collapsed section "Trend over collections" (`PolicyInsightTrend.tsx`,
`policyInsightTrendApi.ts`, mounted by one line) loads the stored counts on first open.

| Point | As built | Why |
|---|---|---|
| Point per collection | The header under the current thresholds; a collection with no such header (thresholds changed after it was counted) uses its most recently written header and says `underCurrentSettings=false`; the other headers of the collection are listed as `countedUnderOtherThresholds` (thresholds and state only, never merged) | Step 3; older collections cannot be recounted (section 5) |
| Series and breaks | A point whose thresholds differ from the point before it carries `seriesBreak` (`THRESHOLDS_CHANGED`, thresholds before and after); a NOT_COUNTED point is a gap with its reason word and its thresholds take part in the comparison; the screen draws no line across a gap, an UNKNOWN or a break | Step 3 |
| UNKNOWN | A null card count is `count=null` with `unknownReason` (`NOT_EVALUABLE_FOR_PACKAGE`, `NO_COUNTER_RETURNED`, `COUNT_NOT_STORED`); all six queues are always listed, so a missing card is UNKNOWN and never an absent (zero-looking) entry | Fail-closed law |
| Earlier definition versions | Not joined; `earlierDefinitionVersionHeaders` repeats `otherDefinitionVersions` and the screen says how many exist | Step 3 |
| "+N earlier" | The page cut (`limit + 1`) lives in `PolicyInsightTrend.page`; `earlierCollections` is the number of distinct collections beyond the page, read with one more header query of at most 401 rows (`earlierCapped` when more); the cursor is the existing `nextBefore` | The server knows only "more exist" from the cut |
| Page boundary | The screen re-derives a threshold break between two loaded pages (the server sees one page) | Pages join without a silent line across a change |

**Known limit (UNKNOWN, not changed here).** `before` is a strict "earlier than" on the collection time, so when one collection's several
headers (several threshold sets) straddle the page cut, the header(s) beyond the cut are not shown on the next page; the point of that
collection is still its newest listed header. Fixing this needs a repository change (S5 owns the repository in this batch).

## 16. S5 build record (2026-12-17, lane `q-20261217-2221-G2609-D33-p1-pi-s5-fleet-insights-overview`)

**What was built** (backlog `policy_insights_p3__s5_fleet_insights_overview`; no migration, device command, gate row or setting). Section 10 "S5 -- fleet
overview" steps 1-7 as written:

- **Route** `GET /api/v2/policy/insight-fleet` (`POLICY_READ`, `PolicyRoutes`; `replay_viewer` masked through `PolicyPrivacy`). Query: `queue` (one
  of `expired`, `disabled`, `shadowed`, `unused`, `broad`, `reorder`; default `expired`; anything else is 400), `page` (from 0), `pageSize` (default
  50; a larger value reads as the cap 200; below 1 is 400). CLI: `policy-insight-fleet [queue] [page] [pageSize]` prints the server projection.
- **Read** `PolicyInsightFleetReader` (holds no `PolicyQueryService`; the thresholds come through the same `Settings` seam as the S4 read) over five
  statements in `PolicyInsightCountRepository`, however many packages exist: the package list (`policy_snapshot` `policy_id`, `collected_at` and
  `metadata` only), the newest header per package (`DISTINCT ON`), the newest COUNTED header per package, the count rows of those headers in one
  query, and the stored packages of other vendors per vendor word. The Java card function (`PolicyInsightCounts.cards`) turns rows into queue counts.
- **Status words** (constants of `PolicyInsightCountReader`): `CURRENT` (the newest header is COUNTED and is of the package's current collection),
  `OLDER_COLLECTION` (it is COUNTED but older), `LAST_COLLECTION_INCOMPLETE` / `COUNT_FAILED` (the newest header is NOT_COUNTED with that reason; the
  numbers of the newest COUNTED header, if any, are still shown, labelled by their own collection time), `NOT_COUNTED_YET` (no header). Vendors the counts
  do not cover are listed per vendor word as `NOT_COVERED` (`notCovered`), never as rows or zeros.
- **Order**: the requested queue's count descending; a null card or a package with no counted header after every counted one (never as zero); ties by
  `policy_id`. A null count carries a closed `unknownReason` (`NOT_COUNTED_YET`, `COLLECTION_INCOMPLETE`, `ENGINE_FAILED`, `NOT_EVALUABLE_FOR_PACKAGE`,
  `NO_COUNTER_RETURNED`). Every row carries `snapshotCollectedAt` (the collection its numbers are of) and `collectedAt` (the package's current one); the
  screen prints the age of the evidence, never of the request. No fleet or container sum exists (Q10).
- **Masking**: new allowlist keys `insightFleetNote` (the fixed note) and `unknownReason` (closed words); package, container and source names reach the
  replay viewer only through `policyName`, `containerName` and `sourceName` pseudonyms.
- **UI**: `PolicyInsightFleetOverview.tsx`, mounted by `PolicyHygieneFleet` under the KPI row: queue selector, paged table (page size 50, "+N more"),
  status chip with a sentence for every status but `CURRENT`, one count per card linked with `insightsLink(policyId, { queue })`, "as of collection,
  <age>" per row, and the not-covered sentence linking to the fleet hygiene table (`#policy-hygiene-by-container`). The types and the fetch are in
  `ui2/frontend/src/modules/policy/api.ts`, which `auth/adminApi.ts` re-exports (that file's own header says new calls belong to the module client).

**Acceptance rows** (automated on HOST-A; real-environment acceptance stays `PLANNED`):

| Row | Test | Status |
|---|---|---|
| S6-1 order, one header per collection under the current thresholds, "counted under other thresholds" | `PolicyInsightTrendTest` | AUTOMATED |
| S6-2 series break on a threshold change with reason and both values; NOT_COUNTED gap with reason; null count is a gap, never 0 | `PolicyInsightTrendTest` | AUTOMATED |
| S6-3 earlier definition versions not joined; "+N earlier" cursor; the 401-header boundary | `PolicyInsightTrendTest` | AUTOMATED |
| S6-4 the answer carries `trend`, the read still holds no analysis, aiview passes exactly the trend keys | `PolicyInsightTrendReaderTest`; `AiviewMaskingLeakAuditTest` (`KNOWN_LEAKS` unchanged) | AUTOMATED |
| S6-5 screen: gap and break drawn with reasons, UNKNOWN never 0, "+N earlier", empty and NOT_COUNTED_YET words, ages with a pinned clock | `PolicyInsightTrend.test.tsx` | AUTOMATED |
| S6-6 the trend of one Check Point package and one Palo Alto device group over real collections read by the aiview persona (counts only) | Real environment, after the writer has counted several collections | PLANNED |

| S4-14 (fleet half) | `PolicyInsightFleetPostgresTest.s4_14_fleetHalf_*` (1,000 packages: five statements, constant over queue, page and size; only the stored tables, never the document column; the query service ran no statement); `PolicyInsightFleetReaderTest.s5_theReadHoldsNoQueryService*`, `s5_theReadTakesAConstantNumberOfStatements*` | AUTOMATED |
| Order, null-last, tie-break | `PolicyInsightFleetReaderTest.s5_order*`, `PolicyInsightFleetPostgresTest.s5_theStatusWordsAndTheOrderOverTheRealTables` | AUTOMATED |
| Status words, older / failed / incomplete labelled by their collection time | `PolicyInsightFleetReaderTest.s5_statusWords*`, `s5_aNullCard*`; vitest `PolicyInsightFleetOverview` | AUTOMATED |
| NOT_COVERED, no sum, page cap 200 | `PolicyInsightFleetReaderTest.s5_otherVendors*`, `s5_noFleetOrContainerSum*`, `s5_pageSizeIsCappedAt200*` | AUTOMATED |
| Masking (S4-15 shape) | `PolicyInsightFleetReaderTest.s5_theAiviewProjection*`, `PolicyInsightFleetPostgresTest.s5_theMaskedProjection*`; `AiviewMaskingLeakAuditTest` and `AiviewRawVersusMaskedSweepTest` enumerate the route (`KNOWN_LEAKS` unchanged) | AUTOMATED |
| CLI parity | `PolicyCliParityTest` | AUTOMATED |
| Route authorization | the policy and decision-table goldens (GET and HEAD rows of the new route) | AUTOMATED |
| No device (S4-18) | `PolicyInsightCountsNoDeviceAccessFenceTest` lists `PolicyInsightFleetReader` | AUTOMATED |
| Real-environment | the aiview persona compares, counts only, the fleet overview's counts for one Check Point and one Palo Alto package with their package tabs (`MATCH` / `MISMATCH`) | PLANNED |

**Not served by the stored grain** (carried from U4): the Disabled card's "observed 90 days or more" split is not derivable from stored counts (no I8
sub-kind, Q11), so the overview shows the Disabled count only.
