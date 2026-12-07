# PO decision record - 2026-12-06: guarded-path auto-release

**Status: RATIFIED - PO APPROVED 2026-12-06 (poll answer "Otomatik birak", lane G1981).** Amends
PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md (tier C: guarded paths need a person) for the narrow case below.

## 1. Decision

A lane whose lane-harness result is `HELD_FOR_PO` only because of the `guarded_paths` check is released to the ship queue
automatically when its diff passes the five rules of section 2. Everything else stays held for a person. Reason: on
2026-12-06 the pipeline sat idle 3.5 hours waiting on six such holds, each approvable by these rules.

Mechanism: `tools/delivery/ops/harness-gate.sh` (exit 20 branch) runs `tools/delivery/guarded_auto_release.py` (the trusted
copy beside the ops scripts, never the lane's own) with the harness report and the lane worktree. `RELEASE` writes the ship
entry to `ship-queue/` with `allow_paths=1` and `approved=auto-guarded-release 2026-12-06 rules:<list>` and logs
`HARNESS AUTO-RELEASED <lane> (guarded paths: <n>)`; `HOLD` keeps today's behaviour (`ship-queue/held`) and the checker's
reasons are added to the log line. The checker fails closed: any error, unreadable report or missing checker is a `HOLD`.
The ship pretest, preview e2e, security gate and prod e2e still run for a released lane.

## 2. The five rules (all must hold)

1. **Report.** No check with status `fail` (a failed `secret_scan` included); `held` appears only on `guarded_paths`. The
   checker also holds on `error`, `conflict`, `no_change` and agent statuses, and on a report made for another head.
2. **Registry additions only.** Added lines in `ui2/service/src/main/java/**/security/ActionRegistry.java` and
   `**/security/routes/*.java` grant nothing to viewer roles: no `REPLAY_VIEWER`, `VIEWER` or aiview token (and no
   `Optional.empty()`, which opens an action to every session). No existing line is removed or changed (this covers every
   `register(` and `Map.entry(` line; blank and comment lines excepted), and no such file is deleted.
3. **Never auto-released.** Changes to `ActionClass.java`; `ui2/capability-registry/**`; failover packages
   (`ui2/worker/**/failover/**`, `ui2/service/**/failover/**`); credential-store or trust code (`**/credential*/**`,
   `**/trust/**`, `**/ssh/**`); the network device command gate files (`GateRegistry*`, `*Allowlist.java`, gate registry
   fixtures); `.github/**`; `tools/delivery/ops/**`.
4. **Migrations.** Only new files under `db/migration/`; none modified, deleted or misnamed; every new version above the
   highest on `origin/main` and unique among the lane's own.
5. **Tools.** Other `tools/delivery/` paths such as `project_queue.py` are allowed when the lane's own tests are green
   (rule 1 covers that).

## 3. What still holds (for a person)

- Any lane that breaks a rule above, or whose report is not "held only on guarded_paths".
- Any other guarded path: `deploy/`, `scripts/`, top-level `security/`, `.githooks/`, `ui2/sanitizer/`, `authz|transport|
  redaction|lease|admission` packages, other files in a `security/` package (for example `GateChain.java`), and anything the
  rules do not name as released. The five rules release only ActionRegistry/routes additions, new migrations and tool changes.
- Hardening beyond the letter of rule 3: the pipeline's own gate files (`tools/delivery/checks.yaml`, `lane_harness.py`,
  `guarded_auto_release.py`, the `nexus_*gate`/`nexus_po_*`/`nexus_worker_prepush` tools) never release themselves.
- Infrastructure holds (two infrastructure deaths, ALERT) are never auto-released.
- The lane that introduced this rule touches `tools/delivery/ops/**` and so is itself held for a person (rule 3).

Tests: `tools/tests/test_guarded_auto_release.py`, `tools/tests/test_delivery_ops_harness_gate.py`.
