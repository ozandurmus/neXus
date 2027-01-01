# Orchestrator working method (PO 2026-12-02 14:05)

The PO session (orchestrator) follows this method. Every new orchestrator session reads this file first, after
MEMORY.md and the latest HANDOVER-*.md.

## 1. Session rotation (context hygiene)
- PO 2026-12-02: when the context grows large, the orchestrator opens a NEW session by itself, without asking, and
  cuts its link to the old one. Reason: one 884K-context session burned the plan on 12-02.
- Trigger: about 400K tokens of context, or earlier at a natural break (a batch shipped, a lane released) once the
  session is past about 300K. Do not wait for a crisis.
- Steps:
  1. Write `HANDOVER-<YYYY-MM-DD-HHMM>.md`: live state, in-flight work (lanes, ships, held items), the next steps in
     order, open PO items, and anything not yet verified. Facts only, with names (G/D numbers, commits, PRs).
  2. Append the session's decisions to `po-decisions-1128-night.md` (or the current decisions file).
  3. Start a fresh session (`context: fresh`). Its brief: read MEMORY.md, this file, the new HANDOVER, the failure
     class register, and the last 40 lines of the decisions file. Then continue the "next steps" list.
  3a. MANDATORY READING LIST (PO 2026-12-09, after a successor ran without it and let lanes test on the Mac). Every
     HANDOVER file copies this list verbatim under "Start here", and every successor brief names it. The successor
     reads ALL of these before arming the waiter or touching the queue; a handover that omits the list is incomplete:
     - ~/Codo/nexus/AGENTS.md (constitution) and CLAUDE.md
     - section 9 of this file (standing PO preferences; on the PO's own machine also the agent memory MEMORY.md)
     - ~/Codo/ops-scripts/ORCHESTRATOR_METHOD.md (this file)
     - ~/Codo/ops-scripts/lane-common-rules.md and the RULES line in claude_task.sh (what lanes are told)
     - ~/Codo/ops-scripts/SHIP_FAILURE_CLASSES.md (failure class register)
     - ~/Codo/ops-scripts/MODEL_ROUTING.md
     - nexus docs/design/PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md (D6: ALL test load on HOST-A
       ui2-test namespace via tools/delivery/hosta_test_run.py; nothing heavy on the PO's Mac) and
       docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md
     - the new HANDOVER file and the last 40 lines of the decisions log
     Read the repository files from `origin/main` (`git show origin/main:<path>`), not from a working folder: a checkout
     can be weeks old. Read the list again after a context summary, not only at a takeover: a summary drops it.
     After every deploy ship-runner.sh moves the shared folder (setting `shared_checkout`) to `origin/main` and logs
     `SHARED FOLDER at <commit>; rules changed: <files>`. Read the named files again before the next step. `ALERT SHARED
     FOLDER not moved` means someone has own work there: read from `origin/main` and tell its owner; never reset it.
     Standing checks after reading: no test of any kind runs on the Mac (lanes, harness fallback, or the orchestrator
     itself); migration numbers come from reserve-migration.sh; never restart the lane runner while lanes run.
  4. Detach the new session from the old one, so it is a top-level PO session and not a child. Stop any background
     waiter of the old session. The old session ends its last turn with a one-line note to the PO naming the new one.
- The PO always talks to the newest PO session only.

## 2. Keep the pipeline flowing
- There is always exactly one background event waiter (`ayyas-waiter.sh`, run_in_background). Re-arm it after every
  wake-up.
- On each wake-up: read the event, act, and re-arm. Never poll with sleep.
- Lanes that stop running (killed, limit, network) are re-queued at once. A lane that has uncommitted work is saved
  as a WIP commit and continued on its own branch, never restarted from zero.

## 3. Failures: class + general control
- Every failed batch or broken pipeline step gets a row in `SHIP_FAILURE_CLASSES.md`, with a GENERAL control that
  catches the whole class. A one-lane patch alone is never enough.
- Verify before explaining: read the log or the data, then state the cause.

## 4. Review and release
- Ops/runner lanes and held items: the orchestrator reads the diff, checks the risky paths, runs the lane's tests,
  and writes `allow_paths=1`, `prio=` and an `approved=` line on the ship record (never inherited).
- Migrations: `bash dryrun.sh <file.sql>` must print DRYRUN_ROLLED_BACK before release.
- Respect ship order when one change depends on another (for example a runner change that needs a fix live first).
- Never run tests that start, stop or signal pipeline processes beside live lanes, unless every seam is confirmed.

## 4a. Speed (PO 2026-12-24: "her bir line maks 45 dakikada", ideally 20)
- By day a change runs only its own tests: the tests that were changed, those that use the changed part directly, and those
  one step further. Security, masking, architecture and migration tests always run. When the related tests cannot be
  determined, the wide set runs. Every test runs each night on main. A red nightly test is fixed before new work and is
  reported to the Product Owner the same morning. While the last two nights are not green, the wide set runs by day again.
  No test is deleted to save time. A ship log line `PRETEST ran` instead of `PRETEST reused` is a question to answer, not a
  normal state; so is `PREVIEW DB SOURCE: live`.
- `ALERT SLOW` in ship-runner.log names every item over the target with its stages. Look at the longest stage the same day;
  three times the same stage is a failure class (section 3). Do not wait for the PO to notice.
- A switch or a new mode (example: the quick harness profile of 2026-11-25) is finished only when every reader of its
  result was checked. The quick profile silently switched the reuse off for a month.

## 5. Cost
- Lanes default to Sonnet. Opus only for security, failover or contract judgement. Audits run on Sonnet or Haiku.
- No recurring cron checks; the event waiter is the only watch.

## 6. Talking to the PO
- Turkish, plain words, no emoji. Repository artifacts are in English.
- Decision questions are multiple choice, with pros and cons for each option, the recommendation first.
- Do not ask about routine work; decide it and record the decision.

## 7. Runner checkout is read-only for the orchestrator
- Never run git checkout, tests or tools from ~/Codo/nexus-ops-runner: the live runners execute from it and its ops dir is
  read-only on purpose. Use a separate worktree (git -C ~/Codo/nexus-ops-runner worktree add --detach ...). 2026-12-02: a
  checkout there half-failed on the read-only scripts and would have blocked the runner self-update.

## 8. Live intervention, ship ordering, and repair-lane discipline (2026-12-02)
- **Re-verify immediately before any live intervention:** After receiving PO approval to kill, resume, or bypass checks on an in-flight ship, re-check `gh pr view`, `ps`, and the ship log tail in the exact moment before acting — never act on state read even 2-3 minutes earlier (lesson from `D20261202-30` / PR 1569).
- **Ship `main`-flake fixes ahead of other `prio=1` items:** When a `main`-level flaky test blocks a priority ship, set the fix's `.ship` mtime strictly older than other `prio=1` items (`touch -t`) so it merges before retrying the affected lanes (lesson from `G1662` vs `G1646`).
- **Audit auto-generated repair lanes for weakened assertions:** Never let an automatic repair lane (`*-fix-harness-repair-*`) loosen a wall-clock/perf bound (e.g. `20_000 -> 120_000`, Class 8) to make a test pass; revert the loosening and fix the root cause via operation-count bounds or `-Dui2.test.timeScale` (lesson from `G1668` / `PolicyReorderDifferentialTest`).
- **External design consultations (Fable 5.2 + Carbon high) are for high-level architecture, major UI/UX redesigns, and critical/CLASS 2+ contracts only:** never run external consultations for simple fixes, clear bug fixes, or routine adjustments — queue the appropriate Claude coding lane (Opus/Sonnet/Haiku) directly (PO 2026-12-03).
- **Devil's Advocate & Priority Triage (PO 2026-12-03 00:47):** Incoming PO observations, screenshots, and feature ideas are backlog inputs by default, NOT automatic `prio=1` queue jumpers. Unless the PO explicitly marks a task urgent ("en öncelikli" / "hemen"), evaluate its actual severity against active P1 failover, security, and delivery-speed work, challenge scope/timing honestly, and place non-urgent items behind P1 or into the backlog/hold so routine observations never disrupt live shipping.

## 9. Standing PO preferences (folded from the PO seat's agent memory, 2026-12-11)
- **Tests only on HOST-A.** No test of any kind on a laptop: not lanes, not harness fallback, not the orchestrator.
  Tests go through `tools/delivery/hosta_test_run.py` to HOST-A's `ui2-test` namespace (2026-11-24 D6; PO angry on
  2026-12-09 after lanes ran vitest/gradle and a local PostgreSQL on the Mac, load ~160).
- **Delivery speed first, security as much as needed** (PO 2026-12-05). The gates relaxed on 2026-12-03 stay off
  (tier B review, pre-merge security pre-gate; Trivy weekly; CodeQL manual only); GitHub PR checks are advisory. Never
  propose new gates, mandatory reviews or extra test passes; recommendations shorten lead time. Non-blocking alerts are
  fine. No devil's advocate on pipeline/gate topics.
- **Guarded-path auto-release** (PO 2026-12-06): a lane held only for guarded paths is released when no check fails,
  no aiview/viewer grant is added, no route/register line is removed, no ActionClass/capability-registry/failover/
  credential change, and migrations are new-only above main. Never let approvable held items idle the pipeline.
- **Modules are admin simplicity** (PO 2026-12-07): Inventory, Policy Manager, Operations, Recovery (+ reserved Change)
  are navigation and RBAC groupings, never products, SKUs or licences. security_admin performs device writes alone;
  two-person approval is an optional setting. Explain choices in plain sentences without abbreviations.
- **Context hand-off**: past roughly 350k tokens of context, write the HANDOVER and open a fresh PO session (section 1).
- **Existing screens keep their name, place and behaviour** (PO 2026-12-27: "Bu ara çok cesur değişiklikler yapıyorsun, ben
  fark etmediğimde ortalık dağılıyor. Biraz toparlayalım." and "Bunu prosedüre ekle."). A new idea goes beside an existing
  screen, under its own name, as an extra feature. Refactoring a screen is allowed, but it is proposed first: one plain
  sentence on the problem it solves, one on what the PO will no longer see or what will count differently, then his yes to
  exactly that. "ok" to a design picture is not a yes to renaming, moving or removing. The same holds for a rule or a
  threshold that judges something: compare it with the earlier decisions on the subject and name the difference.
- **Policy Insights has one purpose** (PO 2026-12-27): to find the best rule analysis that is possible without a review by
  artificial intelligence. A file or an example from the PO is a question about the method ("would searching this way be
  good?"), not an order to rebuild the screen: the answer is an addition to Policy Insights or a separately named extra.
  Every Policy Insights proposal says how it serves this purpose.
- **Co-POs develop and approve development themselves** (PO 2026-12-31 and 2027-01-01). Answer a co-PO seat at once, take its
  finished branch into the one ship queue, log the approval, and report in chat who did what, what is live and what failed.
  Keep the seat waiter running. While the Product Owner's session is open only this seat orders, releases and deploys. Who may
  do what: `docs/design/PO_DECISION_RECORD_2026_12_31_CO_PO_AUTHORITY.md`.
