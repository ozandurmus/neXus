# Pipeline watchdog on HOST-A (2026-12-02)

Status: DRAFT (PO request 2026-12-02 20:00; not a frozen contract, authorizes no device command).

## Why
The delivery pipeline (Mac launchd ship-runner and lane-runner, `tools/delivery/ops/`) was watched only by a waiter
inside the orchestrator's Claude session. On 2026-12-02 the ship-runner stalled about 2 h, a GitHub push failure was
misclassified and lanes sat idle unnoticed. The watchdog runs on HOST-A, independent of any Claude session.

## Parts
| Part | Where | What |
|---|---|---|
| `tools/delivery/ops/pipeline_state.py` | Mac | Writes `$OPS_STATE/pipeline-state.json` and pipes it to `~/pipeline-state/state.json` on the host (the target `hosta_deploy.sh` uses; one `ssh`, atomic move, 15 s bound, failures ignored). Called once per loop by `ship-runner.sh` and `lane-runner.sh` (`pipeline_state_tick` in `ops_lib.sh`, detached). |
| `tools/delivery/hosta_pipeline_watchdog.py` | HOST-A | Evaluates the rules, deduplicates, appends to `~/pipeline-state/alerts.jsonl`, optional mail. |
| `tools/delivery/hosta_pipeline_watchdog_install.sh` | Mac | Copies the watchdog and schedules it every 5 min **without sudo**: a systemd user timer if user lingering is already on, else a crontab line. A k3s CronJob was rejected (needs a hostPath mount and a python image, i.e. cluster changes). |
| `tools/delivery/ops/watchdog_pull.sh` | Mac | Fetches alerts newer than a local cursor (`$OPS_STATE/.watchdog-cursor`) and prints `WATCHDOG:` lines. `ayyas-waiter.sh` calls it at most every 300 s (`NEXUS_WATCHDOG_PULL_S`) and treats any line as an EVENT. |

## Snapshot privacy
Only allowlisted keys (`TOP_KEYS` etc. in `pipeline_state.py`, enforced by `validate_snapshot` and a test): epoch times,
counts, lane/batch names that match `[A-Za-z0-9._-]+`, a fixed failure-class token, and the first three lines of a switch
file with addresses, e-mail-like and path-like strings replaced by `[x]`. No hostnames, branches, paths or log text.

## Rules
| Code | Fires when | Subject |
|---|---|---|
| `STATE_STALE` | snapshot missing or older than 15 min (Mac runner or Mac down); other rules are skipped then | `snapshot` |
| `BATCH_DONE_NOT_BOOKED` | an inflight batch's `.out` has `DONE` for more than 10 min | batch id |
| `BATCH_INFLIGHT_LONG` | an inflight batch without `DONE` for more than 90 min | batch id |
| `LANES_IDLE` | 0 lanes running and 0 runnable briefs (after= deps shipped) for more than 15 min while lane-queue has no `PAUSED`/`PO_HOLD` | `lanes` |
| `SWITCH_EXPIRED` | a `PAUSED`/`PO_HOLD` file carries `expires=`/`until=` (ISO or epoch) in the past | `<scope>/<name>` |
| `REPEATED_FAILURE` | the same failure class on 2 different batches within 3 h (class from the `FAILED batch/` log lines: github, network, security_gate, unit_tests, preview_e2e, merge, other) | class |

`NO_REFILL` is reported in the snapshot but does not suppress `LANES_IDLE` (the P1 planner still refills).

## Settings (one block)
`SETTINGS` at the top of `hosta_pipeline_watchdog.py`; any key overridden by `~/pipeline-state/settings.json`:
`state_stale_s`, `done_not_booked_s`, `inflight_long_s`, `lanes_idle_s`, `repeat_failure_n`, `repeat_failure_window_s`,
`dedup_s` (60 min), `alerts_keep`, `mail_relay_host`, `mail_relay_port`, `mail_from`, `mail_to`.

## Dedup and notification
One alert per `code+subject` per 60 min (state in `~/pipeline-state/watchdog-state.json`). Each alert line:
`at`, `code`, `subject`, `detail`, `mail`.
Mail: unauthenticated SMTP relay named in the settings, read from nowhere else. **UNKNOWN:** whether the product's
notification mail settings (database-held) are reachable from the host without a new credential path; the watchdog does
not read the database (diagnostic-path law). With no relay configured it skips mail and records
`skipped: no mail relay configured ...` in the alert.

## Silence
`~/pipeline-state/silence`, one line per silence: `CODE [subject] until=<epoch>` (`*` silences every code). Expired lines
are ignored; silenced alerts are neither recorded nor mailed. Stop entirely: `systemctl --user disable --now
pipeline-watchdog.timer`, or remove the crontab line tagged `pipeline-watchdog`.

## Not done here
The install script and the first push were not executed (worker lane: no ssh). The PO session runs
`tools/delivery/hosta_pipeline_watchdog_install.sh` once, then checks `~/pipeline-state/state.json` appears.
