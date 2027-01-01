# A rollout of the change service waits for a running rule change job (G3062, 2026-12-30)

## What the deploy does now

A forward rollout whose targets include `change` asks the database once before anything is applied or drained
(`tools/delivery/module_deploy.py`, `wait_for_rule_jobs`): how many rule change jobs are in a run. The query is
read-only and returns a count only. "In a run" means state `RUNNING`, or `WAITING_FOR_PERSON` with the reason
`WAITING_FOR_VALIDATION_ANSWER` (`RuleChangeTransitions`: the only wait inside a run).

| Answer | Rollout | Ship runner log |
|---|---|---|
| 0 | goes on | nothing |
| 1 or more | asks again every 30 s, at most 45 min | `WAIT rule-change batch/<id>: ...` for start and end |
| still 1 or more after 45 min | goes on | `ALERT rule-change batch/<id>: ...` |
| unreadable | goes on | `ALERT rule-change batch/<id>: job state unreadable ...` |

- Batches without `change` are not delayed. A rollback is not delayed by this check.
- The host log carries the start line while the wait lasts; the ship log and the runner log get the lines when the
  deploy ends. The wait does not count against the deploy time limit of `hosta_deploy.sh`.

## What was already there (unchanged)

- **Drain barrier.** `change` has its own drain barrier in `module_deploy.py`: before its pod is replaced, the deploy
  waits until no `change` engine job is `CLAIMED` or `EXECUTING`, at most `--wait-limit` (`WORKER_WAIT_LIMIT_S`,
  14400 s). A run that waits for a validation answer keeps its engine job `EXECUTING`, so the barrier holds for it.
  When the limit ends, the old pod stays. So "goes on" after 45 minutes does not replace a pod under a running job:
  the drain still waits. The new check adds that no other module is rolled, and no schema migration of the new
  release runs, during those first 45 minutes.
- **Change worker on shutdown** (`Ui2ChangeMain`, hook `rule-change-drain`): on SIGTERM it marks itself draining, stops
  claiming, waits for the running job at most `UI2_WORKER_DRAIN_SECONDS` (default 840 s), then releases module
  ownership; the pod's `terminationGracePeriodSeconds` is 900 s. It does not end the run cleanly. A pod stopped
  outside the drain barrier (manual delete, node restart) therefore kills a run that needs longer than about 14
  minutes, and a validation wait can be longer. Nothing was changed there.

## A running Splunk question (G3095, Product Owner 2027-01-01: at most 10 minutes)

A forward rollout whose targets include `service` asks right before the service is replaced whether a Splunk question is
running (`wait_for_log_questions`, the same hold as above, `hold_rollout`).

| Answer | Rollout | Deploy log lines |
|---|---|---|
| 0 | goes on | nothing |
| 1 or more | asks again every 15 s, at most 10 min | `Module waiting for log question: ...`, then `WAIT log-question: ...` |
| still 1 or more after 10 min | goes on | `ALERT log-question: ...` |
| unreadable | goes on | `ALERT log-question: running state unreadable ...` |

- **How the number is read.** The service holds it in memory only. Every question already writes an audit row before it
  is sent and one with its end, so the deploy counts the start rows without an end row, per person and kind, read-only.
  A count is all that is returned. No new table, column or endpoint, and no change of the service.
- **A killed service.** Only rows written since the running service container started are counted, so a question that
  died with its process delays nothing. An end row that could not be written is forgotten after 3 hours; until then one
  release waits at most the 10 minutes.
- A question started during the last seconds before the replacement is not seen. A rollback does not wait.
- `hosta_deploy.sh` forwards the lines. The ship log and the runner log do not show them yet:
  `standalone_orchestrate.py` and `ops/ship-runner.sh` forward the `rule-change` lines only.

