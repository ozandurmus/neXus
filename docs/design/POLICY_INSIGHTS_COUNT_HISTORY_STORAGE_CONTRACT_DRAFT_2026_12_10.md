# Policy Insights: insight-count history storage contract (step S4)

Status: SUPERSEDED 2026-12-17 by `POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_DRAFT_2026_12_16.md` (FROZEN -- PO APPROVED 2026-12-17; question Q1 chose that contract's grain). Historical only: it authorises no migration, route or code. Original status: DRAFT -- DO NOT FREEZE, 2026-12-10.

Date: 2026-12-10. Backlog id `policy_insights_p3__s4_count_storage_contract` (this draft); the build is
`policy_insights_p3__s4_count_storage_build`, the consumers are `policy_insights_p3__s5_fleet_insights_overview` and
`policy_insights_p3__s6_package_trend`. Controlling text: `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (FROZEN)
section 4 row S4 ("Store insight counts per package per complete collection (counts and closed words only) -- new
storage contract + migration"), section 5 (performance guard: the fleet view reads stored counts and never recomputes
packages on request), section 6 decision D6 (PO 2026-12-09: "A: yes, counts and closed words only, retention as rule
history"; S4-S6 and S9 in scope) and section 9 / 9.2 (one engine per finding, per vendor; cards equal rows; rule counts
by rulebase, never one mixed total). Insight ids and queues: `POLICY_INSIGHTS_DESIGN_2026_11_24.md` (FROZEN) and
`POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` section 2.2. Shape and tone follow the S7 draft
`POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` (a different table, not touched here).

This document decides nothing. It names no migration number (the build lane takes one with `reserve-migration.sh`
only after the Product Owner freezes a contract), adds no code, route, setting, gate row, guarded path or device
command, and authorises no implementation. Every "proposal" is a candidate answer; section 9 lists the questions with
the recommendation first. Sizes are **estimates**; no estate measurement exists (S2 measures rule counts). Examples are
synthetic (`FW-TANGO-04`, `CLS-ROMEO-01`, `192.0.2.x`).

## 0. Repository facts this draft rests on (verified on main at `40746d8c77`, 2026-12-10)

| What | Where | Fact |
|---|---|---|
| Insights engine | `ui2/service/.../policy/PolicyInsights.java` | `VENDORS = {CP, PAN}`; `TYPES = I1..I14`; `GRADES = PROVEN, SUPPORTED, INDICATED, NOT_ESTABLISHED, NOT_EVALUABLE`; I9 sub-kinds `EXPIRED`, `EXPIRING_14D`, `SCHEDULE_UNKNOWN`. Everything an insight carries is a reference, a number or a closed word. "Read-only: ... nothing is stored." |
| Package report | `PolicyInsights.Report` | `counts` (`rules`, `decided`, `hitsCollected`, `hitsMissing`, `disabledRules`, `outsideSecurityRules`, ...), `byType`, `byGrade`, `complete`, `collectedAt`, the I3/I4/I5/I7 pass numbers, `notEvaluable` (type, closed evidence, rules or whole package) |
| Report inputs | `PolicyQueryService.insightReport` | The hygiene analysis, union cover, partial shadow, merge, reorder, the usage ledger (I13 `PolicyInsightsUnusedMemberFacts`, I14 `PolicyInsightsObservedNarrowerFacts`), the PAN object inventory (I11/I12), V120/V208 disabled facts (I8). The ledger day is `LocalDate.now(ledgerClock)` (line 1403, 1422): **not** a function of the snapshot |
| Queue cards | `ui2/frontend/src/product-modules/policy/policyInsightActions.ts` (`belongsToQueue`, `defaultSubFilter`, `queueCardSummaries`, `extraCardCounts`) | Six queues: `expired` (I9), `disabled` (I8), `shadowed` (I1-I4), `unused` (I10), `broad` (I6, I13, I14), `reorder` (I5, I7); Objects card (I11, I12) and Not evaluated card (grade `NOT_EVALUABLE`); "All insights" is their sum. A card count can be **null** (whole package not evaluable; Unused when the manager returned no counter). **This partition exists only in the frontend today** |
| Hygiene | `PolicyHygiene.java`, `PolicyQueryService.hygieneReport` | One analysis per snapshot; schedules evaluated at `scheduleClock.instant()` (the request instant); `unused` judged against the threshold at collection time (design section 9.2) |
| Compute budget | `PolicyQueryService` | `hygieneSlots = new Semaphore(2, true)` ("the service pod has 4 CPUs"); `hygieneCache` holds 4 entries, a result is reused for 30 s |
| Fleet tick | `PolicyHygieneFleetSummary.keepCurrent` (`@Scheduled(fixedDelay = 30_000)`) | One container per tick; skips a container whose fingerprint (snapshot ids, collection times, artefact refs, expiring horizon, unused days, HA pairing) is unchanged; a failed container stays `PENDING`, never zero. Computes **hygiene only**, not `PolicyInsights` |
| Completeness | `PolicySnapshot.ruleComplete()`; SQL twin `PolicySnapshotRepository.gap(...)` | Rule-complete when every failure is advisory (`POLICY_HITS_UNAVAILABLE`, `POLICY_DB_INVENTORY_WRITE_FAILED`) or the explicit UNKNOWN NAT part (`VENDOR_NAME_NOT_UNIQUE`); `COLLECTION_PENDING` (in-progress checkpoint) and a lost layer are not |
| Rule counts | `PolicySnapshot.RuleCounts` | `access`, `inlineLayer` (part of access), `nat`, `other`, `inheritedAccess`, `inheritedNat`; `total()` "is for code that needs one number, never for display" |
| Snapshot version | `policy_snapshot` (`V115`), `PolicySnapshotRepository.save` | One row per `policy_id`; replaced only when `collected_at` grows, and a gapped snapshot never replaces a rule-complete one. `PolicyChangeRepository.SNAPSHOT_VERSION` = UTC `collected_at` plus `pg_column_size(snapshot)` |
| Ids | `PolicySnapshot.ref(...)` | `policy_id` and `containerId` are name-based UUIDs (opaque); a Check Point container is one domain holding several packages; a Panorama container is one device group holding one policy |
| Distinct rules | `PolicyDistinctRules` (platform-core) | Counted **per management server, vendor and rulebase kind**, not per package |
| Rule history retention | `V120__policy_rule_history.sql` | `policy_id ... REFERENCES policy_snapshot(policy_id) ON DELETE CASCADE`; **no age-based retention, no janitor, no setting** exists for `policy_rule_history` on main (no production `DELETE` of `policy_rule_history` or `policy_snapshot` was found) |
| Settings row | `V364__policy_unused_days_setting.sql` on the V360 singleton `policy_schedule_settings` | `expiring_horizon_days` (14, 1..90), `unused_days` (90, 1..3650); audited by `trg_audit_policy_schedule_settings`; write action `POLICY_SCHEDULE_SETTINGS_WRITE` (security_admin); route `PUT /api/v2/policy/schedule-settings`; CLI `policy-schedule-settings` / `policy-schedule-settings-set` |
| Retention-setting pattern | `V356__log_detection_retention_settings.sql`, `V357__rou_ledger_retention_settings.sql` | Days added as `NOT NULL DEFAULT` columns with an inline CHECK on an existing audited singleton; repeatable (`ADD COLUMN IF NOT EXISTS`), dry run `BEGIN; \i ...; \i ...; ROLLBACK;` |
| Privacy tier pattern | `V301__rou_ledger_upload_covered_gateways.sql` (the brief names V293; the row is in V301 on main) | `INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) ... ON CONFLICT DO NOTHING`; checked by `AuditRedactionPolicyTest` |
| Audit trigger pattern | `V160__system_log_phase_b.sql`, `V344__policy_change_proposal_ledger.sql` | `CREATE TRIGGER trg_audit_<table> AFTER INSERT OR UPDATE OR DELETE ... FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('<key>')` on the header; child rows written in the same audited transaction are listed in `AuditCoverageCompletenessTest.NOT_MUTATION_BEARING` |
| Read RBAC | `PolicyRoutes` | `GET /api/v2/policy/hygiene-summary` and `GET /api/v2/policy/policies/*/insights` are `POLICY_READ` (security_admin, onboarding_admin, `replay_viewer` masked) |
| Masking | `PolicyPrivacy.mask(..., TopologyNamePseudonymizer, SubnetPreservingIpMasker)` | Allowlist by field name; sweeps `AiviewRawVersusMaskedSweepTest`, `AiviewInsightsOfflineTopologySweepTest`, route audit through `AiviewReachableRoutes` |
| CLI | `PolicyCli` command table | `policy-hygiene-summary`, `policy-insights`, `policy-insights-csv` |

## 1. What one stored row is

**Purpose.** Keep, for every package (a `policy_snapshot` row: a Check Point package or a Palo Alto device-group or
local-firewall policy), the queue counts the Insights screen showed for one snapshot version, so S5 can rank packages and
S6 can draw a trend without recomputing anything on request (design section 5).

**Proposal: two tables, one header per counted snapshot version and one cell per counted class.**

`policy_insight_count_run` -- one row per (package, snapshot version, threshold set, count definition):

| Column | Type | Notes |
|---|---|---|
| `run_id` | `BIGINT GENERATED ALWAYS AS IDENTITY` | Primary key. |
| `policy_id` | `TEXT NOT NULL REFERENCES policy_snapshot(policy_id) ON DELETE CASCADE` | The package. Opaque; compared byte-exact, never parsed (AGENTS.md identity law). Cascade = rule-history parity (section 4, question Q7). |
| `source_id`, `container_id` | `TEXT NOT NULL` | Copied from the snapshot metadata at write time so S5 groups by management server and container without reading the document. Opaque refs (`PolicySnapshot.ref`), never names. |
| `vendor` | `TEXT NOT NULL CHECK (vendor IN ('CP','PAN'))` | v1 scope (UNKNOWN U1 for ASA/FortiGate). |
| `engine` | `TEXT NOT NULL CHECK (engine IN ('POLICY_INSIGHTS'))` | Section 9.2 "one engine per finding, per vendor"; a later ASA/FortiGate lane would add `STORED_FINDINGS` with its own class list, never mixed with this one. |
| `snapshot_collected_at` | `TIMESTAMPTZ NOT NULL` | `policy_snapshot.collected_at` of the counted version: the **only** evidence time (section 3). |
| `snapshot_bytes` | `INTEGER NOT NULL CHECK (snapshot_bytes > 0)` | `pg_column_size(snapshot)` at write time, the second half of the existing `SNAPSHOT_VERSION` expression (UNKNOWN U6). |
| `state` | `TEXT NOT NULL CHECK (state IN ('COMPLETE','INCOMPLETE'))` | From `ruleComplete()` of the counted snapshot. |
| `reason` | `TEXT NULL` | Null when `COMPLETE`. For `INCOMPLETE`: one closed word, `SNAPSHOT_HAS_COLLECTION_GAPS`. The failure reasons themselves are counted in cells (section 1, class `GAP.<reason>`), never copied as text. |
| `unused_days` | `INTEGER NOT NULL CHECK (unused_days BETWEEN 1 AND 36500)` | The threshold the counts were computed under. |
| `expiring_horizon_days` | `INTEGER NOT NULL CHECK (expiring_horizon_days BETWEEN 1 AND 90)` | The I9 horizon the counts were computed under. |
| `ledger_day` | `DATE NULL` | The usage-ledger day I13/I14 were evaluated against (question Q4); null when the run carries no I13/I14 cell. |
| `definition_version` | `SMALLINT NOT NULL CHECK (definition_version >= 1)` | Version of the count definition (cell list and card partition, section 1 "Card partition"). A trend never joins two versions silently. |
| `rules_access`, `rules_inline_layer`, `rules_nat`, `rules_other`, `rules_inherited_access`, `rules_inherited_nat` | `INTEGER NOT NULL CHECK (... >= 0)` | `PolicySnapshot.RuleCounts` of the counted snapshot, by rulebase; **no total column**. `rules_inline_layer <= rules_access`, `rules_inherited_access <= rules_access`, `rules_inherited_nat <= rules_nat` as CHECKs. |
| `security_rules_enabled`, `disabled_rules`, `hits_collected`, `hits_missing` | `INTEGER NULL CHECK (... >= 0)` | `PolicyInsights.Counts.rules`, `disabledRules`, `hitsCollected`, `hitsMissing`: the denominators the cards print ("of N enabled security rules"; "of N rules with a counter"). Null on an `INCOMPLETE` run. |
| `recorded_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` | Database clock: audit and operations only; never shown as the age of evidence, never used by a trend. |

Unique `(policy_id, snapshot_collected_at, snapshot_bytes, unused_days, expiring_horizon_days, definition_version)`:
the idempotency key (section 2).

`policy_insight_count_cell` -- one row per counted class of one `COMPLETE` run:

| Column | Type | Notes |
|---|---|---|
| `run_id` | `BIGINT NOT NULL REFERENCES policy_insight_count_run(run_id) ON DELETE CASCADE` | |
| `count_class` | `TEXT NOT NULL CHECK (count_class IN (...closed list below...))` | |
| `count_state` | `TEXT NOT NULL CHECK (count_state IN ('COUNTED','NOT_COUNTED'))` | |
| `count_value` | `INTEGER NULL CHECK (count_value >= 0)` | `CHECK ((count_state = 'COUNTED') = (count_value IS NOT NULL))`: a `NOT_COUNTED` cell has no number, never a zero. |
| `not_counted_reason` | `TEXT NULL CHECK (not_counted_reason IN ('WHOLE_PACKAGE_NOT_EVALUABLE','NO_COUNTER_RETURNED','LEDGER_UNREADABLE','ENGINE_FAILED'))` | Required exactly when `NOT_COUNTED`. |

Primary key `(run_id, count_class)`. An `INCOMPLETE` run has **no** cells except `GAP.*` cells.

**Closed count classes (`definition_version = 1`, proposal).** Grain: the six queue cards, the two extra cards, each
card's breakdown words as the screen prints them, the per-queue not-evaluable count, and the incompleteness reasons:

| Class | What it counts (must equal the package screen for the same snapshot, thresholds and instant) |
|---|---|
| `QUEUE.EXPIRED`, `QUEUE.DISABLED`, `QUEUE.SHADOWED`, `QUEUE.UNUSED`, `QUEUE.BROAD`, `QUEUE.REORDER` | The card count: rows the queue's default view lists (`defaultSubFilter`), or `NOT_COUNTED` where the card prints no number |
| `CARD.OBJECTS`, `CARD.NOT_EVALUATED` | `extraCardCounts` |
| `EXPIRED.ENDED`, `EXPIRED.EXPIRING`, `EXPIRED.SCHEDULE_UNKNOWN` | I9 sub-kinds; `SCHEDULE_UNKNOWN` is printed "+N", outside the card count |
| `SHADOWED.REDUNDANT`, `SHADOWED.CONFLICT`, `SHADOWED.PARTIAL` | `shadowSubKind` |
| `UNUSED.OLD_LAST_HIT`, `UNUSED.ZERO_HITS` | `unusedSubKind` |
| `BROAD.I6`, `BROAD.I13`, `BROAD.I14` | Broad card breakdown |
| `REORDER.I7`, `REORDER.I5` | Reorder & merge breakdown |
| `OBJECTS.I11`, `OBJECTS.I12` | Objects card breakdown |
| `NE.EXPIRED`, `NE.DISABLED`, `NE.SHADOWED`, `NE.UNUSED`, `NE.BROAD`, `NE.REORDER` | `queueNotEvaluable(...).count` per queue (printed "+N not evaluable") |
| `GAP.<reason>` for each closed collection-failure reason word the collectors write | Number of failures of that reason in an `INCOMPLETE` snapshot (UNKNOWN U7: the closed list of failure reason words is not one constant on main) |

Disabled-age buckets (`>= 90 d`) are **not** stored in v1: they depend on the read date (`disabledObservation(...,
snapshotCollectedAt)`) and on V120 history, and the fleet page does not need them (question Q12).

**Card partition.** Today the partition lives in TypeScript only. Proposal: the build lane ports it to one Java
function over `PolicyInsights.Report` (`PolicyInsightCounts.of(report)`, name proposal) that is the single authority for
the stored cells, and a parity test runs the TypeScript `queueCardSummaries` / `extraCardCounts` and the Java function
over the same synthetic fixtures (question Q11). A change to either side bumps `definition_version`.

**Counts and closed words only.** No rule text, rule or object name, comment, section name, address, zone, user,
hostname, serial or free text is stored. Ids are opaque refs. Schema-test sentence (acceptance `IC-3`): *for both tables,
every column whose type is `text`, `varchar`, `char`, `json`, `jsonb` or `bytea` must be one of `policy_id`, `source_id`,
`container_id` (opaque refs) or carry a CHECK constraint that restricts it to a closed list of words; the test fails on
any other text-like column, on any `json`/`jsonb`/`bytea` column at all, and on any closed-word column whose CHECK
admits a value outside the Java constant it mirrors.*

**Rule counts are never one mixed total** (section 9 item 4): six rulebase columns, no `total` column; the S5/S6
routes print access and NAT apart.

## 2. When a row is written

**Only from a stored snapshot, off the request path, once per snapshot version and threshold set.**

1. **Trigger of work.** A package is due when its current `policy_snapshot` row has no run for (current
   `collected_at`, `snapshot_bytes`, current `unused_days`, current `expiring_horizon_days`, current
   `definition_version`). Nothing is computed for a package that is not due; a steady fleet costs one catalog read per
   tick, as the fleet hygiene tick does.
2. **Complete collection.** `ruleComplete()` true: compute the `PolicyInsights.Report` and write one `COMPLETE` run with
   its cells, in one transaction.
3. **Incomplete collection.** Proposal (question Q2): a snapshot that is not rule-complete writes one `INCOMPLETE` run:
   rule counts by rulebase, `GAP.*` cells, **no insight cells and no denominators**. Justification: S6 must show "this
   collection was incomplete" at its time; writing nothing would make a failed collection indistinguishable from no
   collection, and writing the engine's counts would draw a trend point from a partial rule set. **A zero is never
   written for a class that was not counted.** Exception: a snapshot whose only non-advisory failure is
   `COLLECTION_PENDING` (an in-progress checkpoint) writes nothing; the collection is still running and its final
   snapshot replaces the row.
4. **Idempotency.** `INSERT ... ON CONFLICT (idempotency key) DO NOTHING` on the run; the cells are written only by the
   transaction whose run insert succeeded. Two writers (two replicas, or a retry) leave one run and one set of cells.
   A Check Point package republished by `CpDomainReuse` with its earlier collection time is not a new snapshot version
   (`save` writes only when `collected_at` grows) and adds no run (acceptance `IC-7`).
5. **Recompute under a changed threshold.** A change of `unused_days` or `expiring_horizon_days` makes the current
   version due again: a **new** run is written under the new thresholds; the old run stays. Older snapshot versions
   cannot be recounted (only the current document is stored), so history is never rewritten; S6 marks the point where
   the thresholds change ("counted under 90 d until T, 180 d from T") and never joins the two series silently.
6. **Writer (proposal, question Q5).** A new service-side component, `PolicyInsightCountWriter` (name proposal), on its
   own `@Scheduled(fixedDelay)` tick beside `PolicyHygieneFleetSummary.keepCurrent`, one package per tick, reading only
   stored snapshots. Seam and contention: the report needs the hygiene analysis, which takes one of the two
   `hygieneSlots`. The fleet hygiene tick already takes one. Proposal: both background ticks first take one shared
   **background permit** (a one-permit lock), so background work never holds both slots and a request always finds one;
   the writer yields (skips its tick) when it cannot get the permit. The extra passes the report runs (union cover,
   partial shadow, merge, reorder) are budgeted engines whose cost on a real package is UNKNOWN (U4) until S2 measures
   it. A post-collection step inside the worker is not proposed: `PolicyInsights` lives in `ui2/service`, and the
   collection path must not carry analysis CPU.
7. **Failure mode.** A failed computation or write rolls back its own transaction only; the package's previous run
   stays and is still served, marked `stale` by the read (section 5: the run's snapshot time is not the current
   snapshot's), and the package is retried on a later tick. The log line carries counts and exception class names only.
   After three consecutive failures for one version the writer records nothing new but the read says `COUNT_FAILED`
   (closed word) for that package, never zero (acceptance `IC-10`). A failed write never deletes or edits an older run.

## 3. Time

- Every evaluation takes the instant it evaluates at as a parameter (defect class 19: never `Instant.now()` inside
  shared evaluation logic). For a stored run the instant is the snapshot's own `collected_at` (proposal, question Q3):
  I9 ended / expiring is decided as of the collection, I10 is already judged at collection time (design 9.2), the
  hygiene analysis is called with that instant instead of `scheduleClock.instant()`.
- The usage-ledger day (I13, I14) is today read inside `PolicyQueryService` with `LocalDate.now(ledgerClock)`. The
  build lane passes it as a parameter and stores it in `ledger_day` (question Q4).
- The stored time is `snapshot_collected_at`; `recorded_at` is the write time and is never the age of evidence. Every
  S5/S6 age is "age of the collection", computed by the reader from `snapshot_collected_at` and the request instant.
- Consequence to state on S5: a stored count is "as of the collection". The package tab computes I9 at the request
  instant, so a schedule that ended after the collection can make the live Expired card differ from the stored one;
  S5 says "as of collection, <age>" beside every count and the deep link opens the live view.

## 4. Retention

**What D6 points at.** "Retention as rule history": on main, `policy_rule_history` has **no age limit and no janitor**;
its rows live as long as their package's `policy_snapshot` row and are deleted with it (`ON DELETE CASCADE`). No
production path deleting `policy_snapshot` rows was found.

**Proposal (question Q6).**

- Rows are deleted with their package (`ON DELETE CASCADE` from `policy_snapshot`), as rule history.
- Age retention is a runtime setting with a safe default, per the PO rule of 2026-12-02 01:00 ("configurable, not
  constant"): one new column on the audited singleton `policy_schedule_settings`,
  `insight_count_retention_days INTEGER NULL CHECK (insight_count_retention_days IS NULL OR insight_count_retention_days
  BETWEEN 90 AND 3650)`. **Default `NULL` = "keep as rule history" (no age limit)**, because deletion is irreversible and
  the history table deletes nothing by age. The floor of 90 days keeps one quarter of trend.
- Screen: Administration > Policy schedules, one more field; route: the existing `GET`/`PUT
  /api/v2/policy/schedule-settings` (`POLICY_READ` / `POLICY_SCHEDULE_SETTINGS_WRITE`, security_admin, audited by
  `trg_audit_policy_schedule_settings`, validated against the CHECK with a named error); CLI: `policy-schedule-settings-set
  insight_count_retention_days=N|keep|default` (`keep` and `default` both mean NULL in v1).
- Janitor `PolicyInsightCountRetention` (name proposal, shape of `CutoverFlowRetention`): runs only when the setting is a
  number; hourly; removes runs whose `snapshot_collected_at` is older than the setting, **except the newest run of each
  package** (S5 must never lose a package's current count); bounded pass (starting value 500 runs), one short
  transaction per batch, cells by cascade; counts and class names in the log line only; a failed pass is reported as
  `skipped`, never silent.
- Reader is retention-exact: S6 ignores runs older than the setting even when the janitor is behind.
- Size (ESTIMATE, nothing measured): one run header about 200 bytes plus about 45 cells of about 60 bytes heap and index
  each, about 3 KB per run. Runs are written per **new snapshot version**, not per collection attempt; the number of
  packages and versions per day is UNKNOWN (U5). Example ceiling: 300 packages x 4 new versions a day x 365 days = 438,000
  runs, about 1.3 GB a year. Without an age limit this grows linearly; the build record measures the real figure in the
  first month and the PO may then set a number.

## 5. Read shapes (route descriptions only, no code)

**S5 -- fleet "where do I start" page.** Proposal `GET /api/v2/policy/insights-summary` (`POLICY_READ`, existing
action; `replay_viewer` masked).

- Reads `policy_insight_count_run` / `_cell` and the catalog metadata of `policy_snapshot` (the `metadata` column only,
  never the `snapshot` document); calls no engine (acceptance `IC-15`).
- One row per package: opaque `policyId`, vendor, container and package display names (through `PolicyPrivacy` and
  `TopologyNamePseudonymizer` for `replay_viewer`, e.g. `CLS-ROMEO-01` / `FW-TANGO-04`), the six queue counts and the two
  extra cards (number or `NOT_COUNTED` + reason), the not-evaluable counts, rule counts by rulebase, thresholds,
  `snapshotCollectedAt` (age of evidence), and a status word: `CURRENT` (run matches the current snapshot version and
  settings), `STALE` (an older version or older thresholds; recount pending), `COUNT_FAILED`, `INCOMPLETE`, `PENDING`
  (no run yet). Packages of other vendors are listed as `NOT_COVERED` with the existing fleet hygiene link, never as
  zeros.
- Sort: `sort=<queue slug>` descending by that count; `NOT_COUNTED` and `PENDING` rows after all counted rows (never
  ordered as zero); tie-break by opaque `policyId` so the order is the same for every role.
- Paging: `page`, `pageSize` (default 50, cap 200); `total` and `+N more` for the rest. No fleet sum is printed by
  default (question Q9): a Check Point layer shared by several packages and a Palo Alto rule inherited from Shared are
  counted once **per package**.
- Deep link: each count opens the package's Insights tab (`tab=insights`, section 9.2) with the queue preselected; the
  queue parameter is an S5 frontend addition if it is not there.

**S6 -- trend per package.** Proposal `GET /api/v2/policy/policies/{id}/insights-trend` (`POLICY_READ`, masked).

- Runs of one package in `snapshot_collected_at` order, newest last, cap 400 points (`+N earlier` with `before=`).
- Each point: collection time, state, thresholds, `definition_version`, `ledgerDay`, cells. Breaks are explicit: an
  `INCOMPLETE` point is a gap labelled "collection incomplete"; a change of thresholds or definition version starts a new
  series with its reason; no line is drawn across a gap or a break.
- Multiple runs of one snapshot version (a threshold change) show the run matching the current settings, and the others
  are listed as "counted under other thresholds".

**CLI parity (later, with S5/S6).** `policy-insights-summary [sort=<queue>] [page=N]` and `policy-insights-trend
<policyId> [before=<time>]` as `PolicyCli` command rows; the settings verb above. Output is the same masked projection
for `replay_viewer`.

**Masking.** The tables hold no name; the reads add names only through the existing masker. `PolicyPrivacy` gains
allowlist entries for the new field names only; a field it does not name is withheld. `AiviewReachableRoutes` lists both
routes; `KNOWN_LEAKS` gains nothing.

## 6. Migration shape (no number; the build lane takes it from `reserve-migration.sh`)

One additive migration `V<n>__policy_insight_count_history.sql`, every statement repeatable:

1. `SELECT set_config('app.actor_fingerprint', 'migration:V<n>_policy_insight_count_history', true);` and the matching
   `app.action_id`, as V344/V364.
2. `CREATE TABLE IF NOT EXISTS policy_insight_count_run (...)` and `policy_insight_count_cell (...)` with the columns,
   CHECKs and unique key of section 1.
3. Indexes: the unique idempotency key (serves "has this version been counted"); `(policy_id, snapshot_collected_at
   DESC)` for S6 and for "newest run per package" in S5 and the janitor; `(snapshot_collected_at)` for the janitor; the
   cell primary key serves the S5 join. S5 sorting by a queue count is done on at most one current run per package (the
   fleet size), so no per-class index is proposed until S2 measures package counts.
4. Settings column: `ALTER TABLE policy_schedule_settings ADD COLUMN IF NOT EXISTS insight_count_retention_days INTEGER
   NULL CONSTRAINT ck_policy_schedule_settings_insight_count_retention_days CHECK (...)`, plus the updated table comment.
5. Audit: `trg_audit_policy_insight_count_run AFTER INSERT OR UPDATE OR DELETE ... FOR EACH ROW EXECUTE FUNCTION
   fn_audit_capture('run_id')`; the cells are written and cascaded in the same audited transaction and are listed in
   `AuditCoverageCompletenessTest.NOT_MUTATION_BEARING` with that reason (the V344 item/event pattern).
   UNKNOWN U9: whether a per-row audit of every writer insert is acceptable at the measured cadence or a
   statement-level summary trigger (the V156 pattern the S7 draft names) is needed.
6. Guards: no `UPDATE` grant on either table (runs are write-once; a recount is a new run); `ui2_app` and the module role
   `ui2_service` get `SELECT, INSERT, DELETE` (delete for the janitor and cascade), through the V344 `DO $grants$` block.
7. Privacy tier rows: no column holds tier-2 content. Every column of the audited run table is listed in
   `AuditRedactionPolicyTest.AUDITED_IN_FULL` (opaque ids, closed words, numbers, times). No `audit_redaction_policy` row is needed unless the classification test
   requires an explicit row for an opaque id column (UNKNOWN U10); if it does, the row is tier 1 "opaque package ref", as
   the build lane establishes from the test, never tier 2 by guess.
8. Dry run in the header comment: `BEGIN; \i V<n>__....sql; \i V<n>__....sql; SELECT count(*) FROM
   policy_insight_count_run; ROLLBACK;` (0 rows, both files applied twice without error).
9. Rollback sentence: the migration is additive; rolling the image back leaves two unused tables and one unused column
   that the older image never reads; removing them is a separate, PO-approved forward migration (`DROP TABLE` deletes
   the history irreversibly).

## 7. UNKNOWN list (not established by the repository; never filled from general knowledge)

| # | UNKNOWN | Who resolves it |
|---|---|---|
| U1 | Whether ASA and FortiGate counts (stored-policy findings table, section 9.2) are in S4 scope today. This draft assumes not (question Q8); their vocabulary is the hygiene classes and their HA pairs count once (`PolicyHygieneFleetSummary`), a different model | PO |
| U2 | Whether the distinct-rule count of `PolicyDistinctRules` belongs in the row. It is counted per management server and rulebase kind, not per package, so it cannot be a column of a per-package run (question Q10) | PO; a per-source table would be its own contract |
| U3 | How a container with several snapshots is counted once: a Check Point domain holds several packages sharing layers; a Palo Alto device group inherits Shared and parent rules (`inheritedAccess`); a local Palo Alto HA pair is two snapshots. Whether S5 may print any per-container or fleet sum, and how a local PAN HA pair is shown (pairing is proven only for ASA/FortiGate in `HaPolicyPairing` use by the fleet tick) | PO (Q9); S5 build |
| U4 | Cost of one `PolicyInsights` report on a real package (union cover, partial shadow, merge, reorder at real rule counts); only synthetic budgets and the 45-49 s stacked-proposal figure exist | S2 measurement |
| U5 | Number of packages and new snapshot versions per day in the estate, hence row volume | S2 / first month of S4 |
| U6 | Whether two different documents can carry the same `(policy_id, collected_at)`; `PolicyChangeRepository` adds the document size to its version string, which suggests the author did not rely on `collected_at` alone | Build lane (test) |
| U7 | The closed list of collection-failure reason words (`GAP.*` classes); the reasons are written by several collectors and are not one constant | Build lane (enumerate from source, one constant) |
| U8 | Whether the TypeScript card partition and a Java port agree on every edge case (null cards, I9 `SCHEDULE_UNKNOWN` with a grade other than `NOT_EVALUABLE`, package-level `notEvaluable` rows) | Build lane parity test |
| U9 | Per-row versus statement-level audit at the real write rate | Build lane with U5 |
| U10 | Whether `AuditRedactionPolicyTest` needs explicit rows for opaque id columns | Build lane |
| U11 | How many `ui2-service` replicas run the writer tick in production, and whether a scheduler-leader seam exists to keep the CPU on one replica (idempotency keeps the data correct either way) | Build lane / host register |
| U12 | Whether the I13/I14 counts at a past ledger day are reproducible (late log uploads change a day's ledger after the count) | PO (Q4) |
| U13 | The unused threshold in force: V364 defaults to 90, D3 (S3) sets one installation default of 180; the run stores whatever value was used, so S3 changes only which series is current | S3 lane |

## 8. Tests outline for the build lane and acceptance rows

All rows are `PLANNED`. Synthetic data only (packages `FW-TANGO-04-PKG-n`, containers `CLS-ROMEO-01`, addresses in
`192.0.2.0/24`); PostgreSQL rows run through `hosta_test_run.py --integration`.

| Row | What a test must prove | Status |
|---|---|---|
| `IC-1` | The migration creates exactly the two tables, their CHECKs, indexes, audit trigger, grants and the one settings column; no route, gate row or capability changes | PLANNED |
| `IC-2` | Determinism: the same snapshot, thresholds, instant and ledger day give byte-equal cells twice; cell order does not depend on map iteration | PLANNED |
| `IC-3` | No-text schema test of section 1 fails on an added free-text, json or bytea column and on a closed-word CHECK that admits a word outside its Java constant | PLANNED |
| `IC-4` | Planted rule, object, section and container names in the fixture occur nowhere in the two tables, in `audit_log` or in the writer's log lines | PLANNED |
| `IC-5` | Card parity: for every fixture, Java `PolicyInsightCounts.of(report)` equals TypeScript `queueCardSummaries` / `extraCardCounts` (count, null card, breakdown); "All insights" equals the sum of the cards | PLANNED |
| `IC-6` | Incomplete rule: a gapped snapshot writes one `INCOMPLETE` run with rule counts and `GAP.*` cells and no insight cell or denominator; a `COLLECTION_PENDING`-only snapshot writes nothing; no zero is written for any uncounted class | PLANNED |
| `IC-7` | Idempotency: two writers (barrier) leave one run and one cell set; a re-tick writes nothing; a reused Check Point package with its earlier collection time adds no run | PLANNED |
| `IC-8` | Threshold change: the current version gets a second run under the new thresholds, the first stays; S6 marks the break | PLANNED |
| `IC-9` | Null is not zero: hits unavailable gives `QUEUE.UNUSED` `NOT_COUNTED` / `NO_COUNTER_RETURNED`; a whole-package not-evaluable card gives `WHOLE_PACKAGE_NOT_EVALUABLE` | PLANNED |
| `IC-10` | Failure: an injected engine or write fault leaves the previous run untouched and served as `STALE`; after repeated failures the read says `COUNT_FAILED`; the log has counts and class names only | PLANNED |
| `IC-11` | Time: the writer passes the snapshot's collection instant and the ledger day; an architecture test finds no `Instant.now()`, `LocalDate.now()` or `Clock.systemUTC()` call in the counting path; `recorded_at` is never returned as an age | PLANNED |
| `IC-12` | Contention: while the writer runs, a request still gets a hygiene slot (the shared background permit); the writer skips its tick when the permit is taken | PLANNED |
| `IC-13` | Retention: with the setting `NULL` nothing is deleted by age; with N days one pass deletes exactly the older runs except each package's newest, cells by cascade; a second pass deletes nothing; the reader ignores over-age runs before the janitor runs; deleting a `policy_snapshot` row cascades its runs | PLANNED |
| `IC-14` | Setting: `PUT /api/v2/policy/schedule-settings` and the CLI verb accept `NULL`/90..3650, refuse other values with a named error, are security_admin only and audited (old and new value) | PLANNED |
| `IC-15` | Performance guard: the S5 and S6 reads touch only the two tables and `policy_snapshot.metadata`; a spy proves no `PolicyHygiene`, `PolicyInsights` or snapshot-document read is invoked; a 1,000-package synthetic fleet answers within a stated budget | PLANNED |
| `IC-16` | Masking sweep: `AiviewRawVersusMaskedSweepTest` seeds planted raw container and package names, GETs both routes as `replay_viewer`, finds none; `AiviewReachableRoutes` lists both routes as masked; `KNOWN_LEAKS` unchanged; CLI output as `replay_viewer` is the same projection | PLANNED |
| `IC-17` | Paging and caps: `pageSize` > 200 is clamped, `total` and `+N more` are right; the trend cap prints `+N earlier`; `NOT_COUNTED` rows sort after counted ones for every role in the same order | PLANNED |
| `IC-18` | No device: an architecture test proves the writer and both reads issue no device command and read no device | PLANNED |
| `IC-19` | Sizing: a synthetic fleet run records measured bytes per run and cells per run in the build record, replacing the estimate of section 4 | PLANNED |

Real-environment acceptance (`HUMAN_REAL_ENV`, aiview persona, counts only): one Check Point package and one Palo Alto
device group show the same queue counts on S5 as on their package tab for the same collection (`MATCH` / `MISMATCH`),
after S2. Status stays `PLANNED` until then.

## 9. Freeze checklist

Freezing goes through an external review run by the orchestrator with `scripts/consult_fable_design.py`, its full output
written unaltered beside this draft, and then the Product Owner. This lane does neither. Until then nothing below is
decided; the draft assumes each recommendation only to make the text concrete.

| # | Question | Recommendation (pro / con) | Alternative (pro / con) |
|---|---|---|---|
| Q1 | Grain of a stored row | **Run header + one cell per closed card/breakdown class.** Pro: S5/S6 read numbers the screen prints. Con: a new card definition needs a `definition_version` bump | Store `(type, grade, sub-kind)` and derive cards at read. Pro: re-derivable. Con: the partition moves into every reader |
| Q2 | Incomplete snapshot | **`INCOMPLETE` run with rule counts and `GAP.*` cells, no insight cells; nothing for `COLLECTION_PENDING`.** Pro: a failed collection is visible on the trend. Con: one more state for readers | No row. Pro: simpler. Con: "no collection" and "failed collection" look the same |
| Q3 | Evaluation instant | **The snapshot's collection time.** Pro: reproducible, idempotent, honest age. Con: I9 can differ from the live package tab; S5 must say "as of collection" | Write time. Pro: closer to the live tab at write. Con: a recount changes counts for the same version; age is not the evidence age |
| Q4 | I13/I14 (ledger-dependent) | **Store them with `ledger_day` = the collection's UTC day.** Pro: the Broad card is complete. Con: not reproducible if logs for that day arrive late (U12) | Leave I13/I14 out (`NOT_COUNTED`, `LEDGER_DEPENDENT`). Pro: every cell is a pure function of the snapshot. Con: the fleet Broad card differs from the package card |
| Q5 | Writer seam | **Separate service tick sharing one background permit with the fleet hygiene tick.** Pro: a request always finds a slot. Con: slower catch-up after a large collection | Extend the fleet hygiene tick. Pro: one loop. Con: the hygiene summary waits behind the heavy Insights passes |
| Q6 | Retention | **Cascade with the package, plus a days setting defaulting to "keep as rule history" (no age limit).** Pro: literal D6, nothing irreversible by default. Con: unbounded growth until a number is set | Default 400 days. Pro: bounded. Con: deletes history the PO said to keep "as rule history" |
| Q7 | Package removed | **`ON DELETE CASCADE` from `policy_snapshot` (rule-history parity).** Pro: no orphan trend. Con: a removed package's trend is gone | No foreign key, expire by age. Pro: trend outlives the package. Con: differs from D6's model |
| Q8 | ASA / FortiGate | **Not in S4 v1; S5 lists them as `NOT_COVERED` with the fleet hygiene link.** Pro: one engine, one vocabulary. Con: no trend for them | Store hygiene classes with `engine = STORED_FINDINGS`. Pro: whole fleet. Con: second vocabulary and HA rules in one table |
| Q9 | Fleet or container sums on S5 | **None; per-package rows only.** Pro: no double count of shared layers or inherited rules. Con: no single fleet number | A labelled per-package sum. Pro: one headline. Con: over-counts shared rules |
| Q10 | Distinct-rule count in the row | **No** (it is per management server). Pro: no misplaced number. Con: needs its own small table later | Copy the server's figure into every run. Pro: one read. Con: repeated, misleading per package |
| Q11 | Card partition authority | **Port to one Java function, parity-tested against the TypeScript.** Pro: one definition, stored = shown. Con: two implementations until the frontend reads the Java cards | Keep TypeScript only and store type-level counts. Pro: no port. Con: stored cards cannot be proven equal to the screen |
| Q12 | Disabled-age buckets | **Not stored in v1.** Pro: no read-date dependence. Con: S5 cannot sort by "disabled >= 90 d" | Store buckets as of collection. Pro: richer S5. Con: one more time-dependent class |
| Q13 | Read action | **Reuse `POLICY_READ`.** Pro: same audience as the package tab. Con: none known | A new action. Pro: separate grant. Con: role work without a privacy gain (no names stored) |
| Q14 | Local Palo Alto HA pair | **Two packages listed apart, marked "HA member" when the catalog says so; never merged.** Pro: no unproven equality. Con: two rows for one pair | Merge by pairing. Pro: one row. Con: pairing for PAN is not established (U3) |

Freeze steps: (1) the orchestrator runs the external review on this draft; (2) the PO answers Q1-Q14; (3) the answers
are written into section 9, the UNKNOWN rows the answers close are marked, the status line is set to `FROZEN`; (4) only
then does `policy_insights_p3__s4_count_storage_build` take a migration number.
