# PO decision record - 2026-12-02: delivery speed (ship windows, security pregate, WIP limit)

**Status: RATIFIED - PO APPROVED 2026-12-02 01:10 (chat, AskUserQuestion on the Fable delivery review).** Amends
PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md (D4, merge vs deploy, is decided here for the rollout hold) and
supersedes the named parts of the 2026-10-16 ship-window decision and the 2026-11-23 pre-merge security pregate decision
(section 3).

Input (evidence, not authority): `docs/design/FABLE_DELIVERY_EFFECTIVENESS_REVIEW_2026_12_02.md` (Fable, independent,
read-only; lane `G1579`). Measured on 2026-12-01: median lane start -> live 13 h, of which 6.5 h ship-queue wait; the
ship windows closed merge and deploy for about 28 % of the day to protect collection jobs whose p95 is 2 minutes; the
pre-merge security pregate added about 10 minutes to every batch for findings the deploy gate also blocks.

## 1. Decisions

| # | Topic | Decision |
|---|---|---|
| (1) | PO-facing preview | None. The PO does not test previews; the orchestrator verifies screens itself (aiview, masked). |
| (2) | Ship windows | **Merge never holds.** Only the production rollout waits, and only for a slot of `rollout_slot_min` (default 10) minutes at the start of each job window in `ship_window_starts` (default `00:00 02:00 06:00 12:00 18:00`, zone `ship_window_tz`, default Europe/Istanbul). The window list, the slot length and the lead time between the deploy start and the pod rollout (`rollout_lead_min`, default 7) are settings, never constants. |
| (3) | Security pregate | The pre-merge security pregate leaves the ship path. Semgrep and gitleaks run per lane on the diff in the lane harness; trivy runs only at the deploy gate on the production image. The deploy gate is unchanged. **Sequencing (review 2026-12-02, section 5):** the pregate stays ON (`security_pregate_premerge=1`, the default) until lane `20261202-0547-G1599-D47-ops-harness-one-gate-list-and-class-checks` ships per-lane semgrep/gitleaks; that lane is the one that may turn it off. |
| (4) | WIP limit | Lane refill and the P1 planner stop while the ship queue holds more than N items. N = measured ship capacity (items per hour of ship work) x `wip_capacity_hours` (default 2), computed daily by `daily-metrics.py` from the stage timestamps, never below `wip_floor` (default 3); the setting `wip_limit` overrides the computed value. It replaces the former ship-queue cap `NEXUS_SHIP_QUEUE_CAP`: code default 10 (`${NEXUS_SHIP_QUEUE_CAP:-10}` in `lane-runner.sh`), set to 12 by the launchd environment of `~/Library/LaunchAgents/com.securityexpert.overwatch.lane-runner.plist` (value read on 2026-12-02); the runner no longer reads it. Until 20 shipped items carry stage timestamps no measured value is written and `wip_default` (default 10) applies (section 5). |
| - | Batch size | 3 (orchestrator, Fable B.2). |

## 2. Runner policy implemented with this record (lane G1581)

These follow from the decisions above and from the ship-failure classes 4-6 (`SHIP_FAILURE_CLASSES.md` in the ops state):

1. **Batch failure:** blame by file first; otherwise the batch is bisected into two halves that ship as groups, never
   split into single ships (a group of one is a single ship).
2. **Express ship:** an item whose diff is only `ui2/frontend/**` source/tests/e2e plus documentation and rendered project
   files ships alone ahead of the batches (after `prio=1` items) through the existing frontend-only fast path.
3. **Class 4 duplicates:** an item whose commits are all contained in another queued or in-flight item, or whose
   `backlog_id` equals a later queued item's (unless the later item names it in `after=`), moves to
   `ship-queue/superseded/`.
4. **Class 5 early conflicts:** at most every `conflict_scan_min` (default 10) minutes every queued item is merged against
   origin/main with `git merge-tree`; a conflict outside the runner-merged files (rendered files and project JSON) queues
   the port lane at once and moves the item to `ship-queue/reland/`.
5. **Class 6:** `allow_paths`, `approved` and `prio` are never copied from a lane `.meta` (or from a failed ship record) into
   a ship record or a fix lane; only the orchestrator writes them on a ship record.
6. **Stage timestamps:** every ship entry carries `queued_at`, `harness_done_at`, `review_done_at` (reviewed items),
   `batch_start_at` and `live_at`; `daily-metrics.py` reports stage medians and p75 and writes the WIP limit.
7. **Single-tree reuse:** a lone item whose shipped tree is exactly the tree its harness PASS report names reuses the
   report; the pretest then runs only the smoke checks (project-state governance), the preview still builds and runs.

Settings live in `$NEXUS_OPS_STATE/delivery-settings.conf` (`key=value` lines); an environment variable
`NEXUS_<KEY>` (upper case) overrides the file.

## 3. Superseded parts (append-only)

- **2026-10-16 ship windows** (no separate repository record; recorded in the ship scripts' comments): the hold of merge
  and deploy in hours 00/02/06/12/18 and from :40 (later :20 / :53 trial) of the hour before is superseded by decision
  (2). The job windows themselves and their start times stay as they were.
- **2026-11-23 pre-merge security pregate** (no separate repository record; recorded in
  `tools/delivery/standalone_orchestrate.py` and `ship-runner.sh` comments): running the deploy gate's scan on the
  candidate before the merge is superseded by decision (3) once per-lane semgrep/gitleaks ship (section 5, item 1). The
  deploy-time security gate on the production image is not changed. Until then the pregate runs by default
  (`NEXUS_SECURITY_PREGATE_PREMERGE` unset or `1`); `0` turns it off.
- **2026-11-24 D4** (merge vs deploy decoupling, "to be evaluated"): decided for the rollout hold by decision (2); one
  deploy at a time stays.

Contradiction note: the brief for this record asked for append-only pointers inside the 2026-10-16 and 2026-11-23
records. Neither exists as a repository document; the pointers were added where those decisions are recorded (the code
comments) and in `PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md`.

## 4. Not changed

The repository privacy gate; the guarded-path hold; the deploy-time security gate; preview e2e, production e2e and
automatic rollback; one commit per batch on main; the migration number order; the empty flaky allowlist.

## 5. Review amendments (Opus audit 2026-12-02 06:00, lane G1608)

The audit found the policy of section 2 correct and required these changes before the runner lane ships:

1. **Pregate sequencing.** The pre-merge pregate stays ON until lane
   `20261202-0547-G1599-D47-ops-harness-one-gate-list-and-class-checks` ships per-lane semgrep/gitleaks in the lane
   harness. `shipq3.sh` exports `NEXUS_SECURITY_PREGATE_PREMERGE` from the setting `security_pregate_premerge` (default 1)
   and `standalone_orchestrate.py` treats an unset value as on. Only that lane turns it off
   (`security_pregate_premerge=0` in `delivery-settings.conf`).
2. **Deploy-gate failure after the merge** is a code failure, never infrastructure: every item of the batch moves to
   `ship-queue/failed/` stamped `deploy_gate_failed_at` (no path moves such an item to `done/`, the "already on main" path
   included), `MAIN_RED` is set (`<sha>: deploy-security-gate batch/<ID>`; `main-green.sh` keeps it while main is still
   at that commit), one fix lane on origin/main marked `mainfix=1` is queued (the mark travels to its ship entry), and an
   automatic revert is marked `mainfix=1` so it may ship while main is red. A batch pipelined behind it is not merged on
   top and stays queued.
3. **WIP limit on day one.** `daily-metrics.py --write-wip-limit` writes nothing until `wip_min_stamped_items` (default
   20) shipped items carry stage timestamps, nor on a day nothing stamped went live; the previous measured value stays.
   Without a measured value the limit is `wip_default` (default 10). At rollout `delivery-settings.conf` may carry
   `wip_limit=10` (the orchestrator writes the ops state, not a lane); a set `wip_limit` overrides any measured value until
   it is removed.
4. **Cap wording** in decision (4) corrected to the real values (code default 10, launchd 12).
5. **Failure class 15 (usage limit).** A lane whose output ends with the Claude CLI's own usage-limit line ("hit your
   5-hour limit", "hit your weekly limit", "usage limit ...") is not done, whatever its exit code and duration: the brief
   is re-queued unchanged (every time) and lane starts pause until the reset time the line names
   (`lane-queue/PAUSED_UNTIL`; an unreadable time pauses `NEXUS_USAGE_LIMIT_PAUSE_S`, default one hour). A report line that
   merely names a limit does not count (the line must start with the CLI wording and be among the last three lines).
6. **Nightly e2e.** The production rollout (and so its production e2e) does not land inside `nightly_e2e_hold` (default
   `01:55-02:20`, zone `ship_window_tz`): the deploy start is held while `hold_begin - rollout_lead_min <= now <
   hold_end - rollout_lead_min`. This is the smaller change; moving the `ui2-e2e` CronJob (02:00,
   `deploy/ui2/70-e2e-job.yaml`) would be a `deploy/` change.
7. **reland/ and contained items.** `queue_port` writes `relanded_as=<port lane>` on the moved entry and `supersede`
   writes `superseded_by=<lane>` with `superseded_kind=containment|backlog`. A brief with `after=` on such an item follows
   the port lane or the containing item (`after_resolve`) and raises no AFTER-BLOCKED while that lane is pending; an item
   in `reland/` without a port lane, and a backlog-id replacement, still raise it.
8. **Express cache.** `.express-cache` entries older than 2 days are removed by the runner's 30-minute sweep.
