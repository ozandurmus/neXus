# Policy Insights S7: Check Point counter samples, build record

## Status

**BUILD RECORD, not a contract** (2026-12-16). Implements `docs/design/POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md`
(`FROZEN — PO APPROVED 2026-12-16`, decision D3 of `PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md`) for backlog child
`policy_insights_p3__s7_sampling_build`, Check Point lane only. Delivery state: `AUTOMATED_VALIDATED` once the HOST-A run of
CS-1..CS-23 is green; `REAL_ENV_VALIDATED` only after the Product Owner switches sampling on and the first month is measured (contract
section 8, "Gate before any claim"). **Sampling is OFF at deploy.** Synthetic names only.

## What was built

| Contract section 8 item | Built |
|---|---|
| 1 Migration | `V406__policy_counter_samples.sql` (number from `reserve-migration.sh`): `policy_counter_collection`, `policy_counter_sample`, SHA-256 `BYTEA` rule key and target ref, `first_hit` stored, no foreign key to `policy_snapshot`, closed `outcome` / `reason` / `marker` CHECKs, primary key `(policy_id, rule_key, target_ref, evidence_at)`, indexes on `collection_id` and `recorded_at`, `BEFORE UPDATE` refuse trigger, `BEFORE DELETE` guard (pruner action and actor only), statement-level count-only audit triggers, two `audit_redaction_policy` rows, grants `ui2_app` SELECT/INSERT/DELETE and `ui2_service` SELECT/DELETE. Additive; no gate row, route or capability change. |
| 2 Repository | `PolicyCounterSampleRepository` (`persistence-policy`, beside `PolicySnapshotRepository`): `record`, `headers`, `samples`, expired-set read and `deleteCollection` for the pruner. Rule key and marker are computed in SQL from `fn_policy_history_rules` (V120). |
| 3 Collector hook | Trigger `policy_counter_sample_capture` on `policy_snapshot`, beside `policy_rule_history_capture`, same transaction. Dormant unless the publishing transaction says `app.policy_counter_samples = 'on'` (set by `PolicySnapshotRepository.withCounterSamples(true)` only). The sampling step runs in its own subtransaction: a fault is swallowed with a value-free `SQLSTATE` warning and the publication carries on (CS-17). No change to `PolicyHitCounts`, no new read, no gate or frequency change. |
| 4 Pruner | `PolicyCounterSampleRetention` (shape of `CutoverFlowRetention`): hourly, 50 collections and 200,000 rows per pass, samples before their collection row in one transaction each, counts-and-class-names-only log, overdue warning past retention plus 7 days. |
| 5 Read model | `PolicyInsightCounterSamples` + pure `PolicyCounterSampleWindows`, added to the existing Insights detail route (`GET /api/v2/policy/policies/{id}/insight`) as the key `counterSamples`; `POLICY_READ` unchanged; no new route, no export, no write by request. Masked allowlist in `PolicyPrivacy` for `replay_viewer`. |

## Settings (properties; no stored-setting screen)

| Property | Env | Default | Effect |
|---|---|---|---|
| `ui2.policy-insights.counter-samples.enabled` | `UI2_POLICY_INSIGHTS_COUNTER_SAMPLES_ENABLED` | `false` | Sampling in the policy worker (exactly `true` enables; unset, blank or unreadable never does) and the read model's `READ` answer (otherwise `NOT_SAMPLING`, no table read). **Both the service pod and the policy worker pod must carry it.** |
| `ui2.policy-insights.counter-samples.retention-days` | `UI2_POLICY_INSIGHTS_COUNTER_SAMPLES_RETENTION_DAYS` | `120` | Pruner cutoff and the read side's retention-exact cut; a value below 1 reads as 120. |
| `ui2.policy-insights.counter-samples.retention.enabled` | `UI2_POLICY_INSIGHTS_COUNTER_SAMPLES_RETENTION_ENABLED` | `true` | Pruner only; never stops sampling or reading. |

Follow-up (named, not built): a stored-setting screen for these three values is not part of the contract.

## Interpretations and deviations (each one is reportable)

1. **`policy_counter_collection.evidence_at` (added column).** Contract section 2 lists no such column. The clock rule 6(a) and the daily
   cap need "the newest evidence recorded for the policy"; without it that is a scan of millions of sample rows, with it one probe of the
   tiny collection table through the `(policy_id, snapshot_collected_at)` index. Nullable, null for `NOT_SAMPLED`; the other columns are
   exactly section 2. A contract amendment note is for the Product Owner session.
2. **Primary key columns that are classified redacted.** Section 2 makes `rule_key` and `target_ref` primary-key columns and section 2
   also asks for `audit_redaction_policy` rows for them; `RedactedColumnIsNeverAPrimaryKeyTest` forbids exactly that overlap because
   `fn_audit_capture` copies `row_pk` from the unredacted row. The two tables are audited only by statement-level triggers that write the
   policy id as `row_pk` and never copy a column, so the overlap cannot leak. The test now exempts the two columns by name, states the
   reason, and a new test fails if either table ever gains a row-level audit trigger.
3. **Audit trigger names.** `tr_audit_policy_counter_*` (registered in `AuditCoverageCompletenessTest.AUDITED_BY_NAMED_TRIGGER`, as V395),
   not `trg_audit_*`: a `trg_audit_*` table must be classified column by column in `AuditPresentationAllowlist`, a guarded `*Allowlist.java`
   file this lane does not touch.
4. **Daily cap day.** "UTC day" is the UTC day of the collection's evidence time, not the database clock, so the cap is deterministic
   under test and equals the wall-clock day while the clock is monotonic.
5. **Strictly later per key.** A sample is appended only when its evidence time is later than the newest sample of its key and target, so
   append order is evidence order (reused evidence adds nothing, CS-9). A rule whose key occurs more than once in the snapshot has no
   identity and gets no row (as the history capture does not guess one).
6. **Failure classes.** `POLICY_HITS_UNAVAILABLE` alone gives `HITS_NOT_COLLECTED`; any other failure in the snapshot (an in-progress
   checkpoint included) gives `SNAPSHOT_INCOMPLETE`, as section 6 words it ("any collection failure"). A snapshot in which no rule has a
   readable counter also gives `HITS_NOT_COLLECTED`.
7. **Marker precedence** when several rows of the section 3 table apply: `LAST_HIT_IN_FUTURE`, `FIRST_SAMPLE`, `REAPPEARED`,
   `HITS_DECREASED`, `LAST_HIT_BACKWARDS`, `FIRST_HIT_FORWARD`, `CONTINUES`. A `first_hit` present before and absent now counts as
   `FIRST_HIT_FORWARD` (fail closed). A string or non-digit counter is unreadable (no row), never coerced.
8. **`windowDays` into `PolicyInsights.analyze`.** Not wired. The parameter is not read by the I10 builder at all today (I10 is graded
   `SUPPORTED` from the manager's own counter, next-phase design section 9 item 2), the insight list is a cached report built without a
   per-rule database read, and feeding samples into it would add one for every request. The window is shown in the detail read model
   instead; the call is unchanged. The grade disagreement between contract section 3 (`INDICATED`) and next-phase design section 9
   (`SUPPORTED`) stays reported and not reconciled here (contract, "Reported cross-document note").
9. **Palo Alto.** `fn_policy_counter_record` returns before any write unless the snapshot vendor is `CP`; the repository, the window logic
   and the pruner are vendor-neutral and `PolicyCounterSampleWindows.grade` already carries the Palo Alto rule (tested), so the later lane
   adds no schema change (question 2).

## Sizing (CS-23)

`PolicyCounterSamplesSchemaTest.cs23_…` writes four collections of 16,500 synthetic rules (66,000 sample rows) through the same SQL function
the trigger calls and asserts a per-collection time budget (25 s, scaled by `ui2.test.timeScale`) and at most 520 bytes per row (heap plus
both indexes). It prints the measured figures (`CS-23 sizing ...`) to the test output on every integration run: first collection time,
steady collection time, heap, index and per-row bytes. The contract's estimates (section 2) stand until the first live month replaces them:

| Figure | Contract estimate | From the page layout (computed, short synthetic ids) | Asserted ceiling |
|---|---|---|---|
| Heap per row | about 190 B | about 164 B (160 B tuple plus line pointer) | included below |
| Primary-key index per row | about 130 B | about 115 B | included below |
| `collection_id` index per row | about 30 B | about 10 B (btree deduplication of repeated values) | included below |
| Total per row | about 350 B | about 290 B (about 360 B with 43-character policy ids) | 520 B |

The HOST-A test log is not retrievable by a lane (the test tool prints test names only), so the measured numbers are read from the
integration log of the shipped run and copied here by whoever switches sampling on, before the first prune (day 121).

## Tests

CS-1..CS-12 (Check Point part), CS-17, CS-19, CS-20, CS-21, CS-23: `PolicyCounterSamplesSchemaTest` (PostgreSQL 16). CS-4 (Java twin),
CS-13, CS-15, CS-16, CS-18, CS-20 (repository switch): `PolicyCounterSamplesPostgresTest`, `PolicyCounterSampleWindowsTest`,
`PolicyInsightCounterSamplesTest`, `PolicyCounterSampleRetentionTest`. CS-14: `AiviewInsightsOfflineTopologySweepTest` seeds sampled rules
and asserts the masked detail (`KNOWN_LEAKS` unchanged and empty). CS-22: `PolicyCounterSamplesNoDeviceAccessFenceTest`. CS-12 for two
Palo Alto members (a missing target writes no row for that rule, two members are two `target_ref` values) is the Palo Alto lane's; the
window side (shortest of the targets, adding a target restarts the window) is tested here on the pure logic.

## Repair lane (2026-12-17)

The migration was first written as V397; origin/main moved past it, so it was renumbered to V406 (`reserve-migration.sh`, Flyway
outOfOrder is off) and every reference follows. `AuditRedactionPolicyTest` now declares `policy_counter_sample.rule_key` and
`target_ref` at tier 2, the tier the migration inserts (the contract leaves the tier to the implementation lane). CS-17: the trigger
already ran the sampling step in its own subtransaction and the fault rolls back its own writes; the failing assertion was the test's
read of the warning from the connection, while the JDBC driver reports a server notice on the statement that raised it. The test now
reads the statement's warning chain (also for the clean case in CS-3, which was vacuous before). No contract clause is contradicted.

## Stays out (as the contract and the lane brief say)

Palo Alto samples, ROU L11, any UI, switching sampling on, any device read, any change to which counters are read or how often.
