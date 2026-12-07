<!-- RECOVERED PARTIAL 2026-12-07 from the Antigravity session transcript that read this file on 2026-12-03; the original lived only in the deleted worktree nexus-design-policy-ux. 297 of 609 lines recovered. -->
**Status:** DRAFT - external consultation, recovered 2026-12-07; not implementation authority.

#!/bin/bash
# Keeps N lanes busy without the PO session being awake (PO 2026-11-20: "gece iş yap").
# Queue: $NEXUS_OPS_STATE/lane-queue/<name>.brief (a brief) + <name>.meta (lines: base=<git ref>, model=<model>,
# adddir=<path, optional>). The runner takes the lowest-numbered brief, creates worktree $NEXUS_OPS_CODO/nexus-q-<name> on a
# new branch lane/q-<name> from <base>, runs the engine wrapper, and moves the brief to lane-queue/started/ (done/ after).
# Usage (launchd): lane-runner.sh <max-lanes> > $NEXUS_OPS_STATE/logs/lane-runner.log 2>&1 &
#
# Versioned copy (tools/delivery/ops, 2026-11-24 review). Differences from the unversioned original:
#  * every finished lane gets ONE distinct outcome (lane_outcome): OK, NO_CHANGE (exit 3, nothing to commit),
#    PERMISSION_DENIED (held with an ALERT), INFRA_ERROR (re-queued once, then held with an ALERT), QUOTA, FAILED. Exit 3 is
#    never again a catch-all that ends silently in done/.
#  * a worktree that cannot be created re-queues the brief once; the second failure becomes done/<name>.brief.FAILED_WORKTREE
#    with an ALERT line (watch-check lists it, status.sh shows its age).
#  * a lane brief carrying review_returned=1 (b-review.sh returned a BLOCK to the author) keeps that flag on its ship entry.
# Merged from the live copy on 2026-11-25 (PO decision record 2026-11-24 D2, D3):
#  * an exit-0 lane reaches the ship queue only through harness-gate.sh (typed harness exit -> ship entry, one repair turn,
#    or held); a repair turn that changed nothing (NO_CHANGE) re-runs the gate once on the original lane (second chance).
#  * with lane-queue/NO_REFILL set, the only refill is the P1 planner (exactly 3 lane briefs), see planner_due.
# After-key (2026-12-01): a brief's .meta may carry one or more `after=<lane name>` lines (the lane name as in the queue). The
# brief stays queued, and is skipped when picking the next one, until every named lane has shipped, i.e. ship-queue/done/
# <lane name>.ship exists (the marker ship-runner.sh writes). Waiting is neither a failure nor an idle alert. A base of
# origin/main is fetched before the worktree is made, so the dependency's merge is in the base. An after= lane that sits in
# ship-queue failed/ or superseded/, or that is unknown everywhere (lane queue, started, done, hold, ship queue and its
# subfolders) for more than NEXUS_AFTER_UNKNOWN_S (default 6 h), logs `ALERT AFTER-BLOCKED <brief> <dep> <reason>` once and the
# brief stays queued for the orchestrator to decide. status.sh counts waiting briefs as `briefs waiting after=: N`.
# WIP limit (PO_DECISION_RECORD_2026_12_02_DELIVERY_SPEED.md decision (4), replacing the fixed NEXUS_SHIP_QUEUE_CAP):
# the rotating refill and the P1 planner stop while the ship queue holds more than N items (wip_limit). N is the setting
# wip_limit when set, else ship-queue/WIP_LIMIT (written once a day by daily-metrics.py --write-wip-limit from the stage
# timestamps: measured ship capacity x wip_capacity_hours, never below wip_floor), else wip_floor (default 3).
# The file only defines functions when sourced (tests); it runs the loop when executed.
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
Q=$OPS_STATE/lane-queue; L=$OPS_STATE/logs; SQ=$OPS_STATE/ship-queue; REPO=$OPS_REPO
log() { ops_log "$@"; }
# AGY_ONLY mode (PO decision record 2026-11-26): while lane-queue/AGY_ONLY exists Claude is out of quota and Antigravity
# carries the pipeline alone. Never decided anywhere else: ask this function.
agy_only() { [ -e "$Q/AGY_ONLY" ]; }

running() { ps -axo command | grep -E "(^/.*Python .*argon_task_neon\.py|^/bin/bash .*claude_task\.sh)" | grep -v grep | wc -l | tr -d ' '; }
# Local Qwen lanes (engine=qwen in .meta) have their own slot: at most 1 (18 GB model on a 32 GB Mac), never
# counted against MAX, and never overridden by ENGINE_CLAUDE.
qwen_running() { ps -axo command | grep -E "^/bin/bash .*qwen_task\.sh" | grep -v grep | wc -l | tr -d ' '; }
# Engine: meta engine=claude|agy; a file lane-queue/ENGINE_CLAUDE forces Claude for every lane.
# Auto-switch: when a finished agy lane's log shows a quota/limit error, the runner creates ENGINE_CLAUDE itself.
# Only the engine's own error lines count (2026-11-26: a planner's report that merely mentioned quotas was read as a quota
# hit, switched every lane to Claude, then paused the runner): agy "error:"/"AGY_ERROR:" lines, a line that starts with
# RESOURCE_EXHAUSTED, and the Claude CLI's own limit/API-error lines. Free text written by the model never matches.
quota_hit() {
  grep -qiE '^(error: .*(quota|rate.?limit|credits? (exhausted|exceeded))|AGY_ERROR: .*(RESOURCE_EXHAUSTED|429|quota)|RESOURCE_EXHAUSTED|Claude AI usage limit reached|API Error: (429|529)|.*usage limit reached\|[0-9]+$)' "$1" 2>/dev/null
}
# Markers (looked for in the lane's log): a permission the headless agent was refused, and transient infrastructure errors
# near the end of the log (start errors, connection and gateway errors).
PERM_RE='auto-denied|\[argon\] FAILED: a permission'
INFRA_RE='failed to start conversation|empty conversation id|ECONNRESET|connection reset|connection refused|service unavailable|overloaded_error|bad gateway|network is unreachable|could not resolve host|TLS handshake timeout|^error: interrupted$'

# Failure class 15 (review 2026-12-02: a usage limit killed long lanes, which then counted as done): the Claude CLI's own
# usage-limit line ("You've hit your 5-hour limit · resets 3am (Europe/Istanbul)", "... hit your weekly limit ...",
# "Claude AI usage limit reached|<epoch>"). Only a line that STARTS with that wording and is one of the last 3 output lines
# before the exit line counts: the CLI prints it instead of the final report, while a model's report that merely names a
# limit never starts with it (2026-11-26 lesson above). agy's own RESOURCE_EXHAUSTED/AGY_ERROR lines stay QUOTA.
USAGE_LIMIT_RE="^[[:space:]]*((You('|’)ve |You have )?hit your [A-Za-z0-9 -]*limit|(Claude (AI )?)?usage limit|[A-Za-z0-9-]+ limit reached)"
# usage_limit_line <nohup-log>: that line, or nothing.
usage_limit_line() {
  grep -vE '^\[(argon|lane)\] ' "$1" 2>/dev/null | grep -v '^[[:space:]]*$' | tail -3 | grep -iE "$USAGE_LIMIT_RE" \
    | grep -vE '^[[:space:]]*(RESOURCE_EXHAUSTED|AGY_ERROR|error:)' | awk 'length($0) <= 300' | tail -1
}
# usage_reset_epoch <line>: the epoch of the reset the line names ("|<epoch>", "resets 3am (Zone/City)", "resets at 3:30pm",
# "resets Dec 4, 9am"); a line without a readable reset time gives now + NEXUS_USAGE_LIMIT_PAUSE_S (default 3600), so the
# runner looks again within the hour. NEXUS_NOW_EPOCH pins "now" (tests).
usage_reset_epoch() {
  python3 - "$1" "${NEXUS_NOW_EPOCH:-}" "${NEXUS_USAGE_LIMIT_PAUSE_S:-3600}" <<'PY' 2>/dev/null || echo $(( $(date +%s) + ${NEXUS_USAGE_LIMIT_PAUSE_S:-3600} ))
import datetime as dt, re, sys, time
line, now_s, pause = sys.argv[1], sys.argv[2], int(sys.argv[3] or 3600)
now = float(now_s) if now_s else time.time()
def out(epoch):
    print(int(epoch) if epoch > now else int(now + pause)); sys.exit(0)
m = re.search(r"\|(\d{10})\b", line)
if m:
    out(int(m.group(1)))
months = "jan feb mar apr may jun jul aug sep oct nov dec".split()
m = re.search(r"resets?\s+(?:at\s+)?(?:(" + "|".join(months) + r")[a-z]*\.?\s+(\d{1,2}),?\s+(?:at\s+)?)?"
              r"(\d{1,2})(?::(\d{2}))?\s*(am|pm)?(?:\s*\(([A-Za-z_]+(?:/[A-Za-z_+-]+)*)\))?", line, re.I)
if not m or (m.group(5) is None and m.group(4) is None):
    out(0)
mon, day, hour, minute, ampm, zone = m.groups()
hour, minute = int(hour), int(minute or 0)
if ampm:
    hour = hour % 12 + (12 if ampm.lower() == "pm" else 0)
tz = None
if zone:
    try:
        from zoneinfo import ZoneInfo
        tz = ZoneInfo(zone)
    except Exception:
        tz = None
base = dt.datetime.fromtimestamp(now, tz) if tz else dt.datetime.fromtimestamp(now).astimezone()
if mon:
    when = base.replace(month=months.index(mon[:3].lower()) + 1, day=int(day), hour=hour, minute=minute, second=0, microsecond=0)
    if when.timestamp() < now - 86400:
        when = when.replace(year=when.year + 1)
else:

> **[Recovery gap: lines 101-150 of the original were not recovered.]**

- On-demand only in the first freeze. Scheduled verify is a later slice using a new `ScheduledJobFamily`.

Action registry: `policy_verify_start` for `security_admin` and `operation_admin`; `policy_verify_read` for all signed-in roles, masked for `aiview`. `aiview` does not start verifies, even if measurement shows them to be pure reads, because they create tasks on a production management server (Q3 offers the alternative).

### 3.3 P3/P4 install lifecycle

I agree with the brief's lifecycle and add two things: a pre-check state after approval, and `OUTCOME_UNKNOWN` as a terminal distinct from `FAILED`.

```
REQUESTED → VERIFYING → VERIFY_FAILED
                      → READY_FOR_APPROVAL → APPROVED → (EXPIRED | REVOKED | DRIFTED)
APPROVED → QUEUED → PRECHECK → ABORTED_*            (no device write; no hold)
                             → [boundary crossed] INSTALLING → POST_CHECK
                                 → SUCCEEDED
                                 → FAILED | FAILED_PARTIAL_CLUSTER | FAILED_HA_DEGRADED
                                 → OUTCOME_UNKNOWN                  (hold opened)
```

- **Before the boundary** every exit is clean: `ABORTED_REVISION_DRIFT`, `ABORTED_PRE_VERIFY_FAILED`, `ABORTED_HA_NOT_HEALTHY`, `ABORTED_SWITCH_OFF`, `ABORTED_LOCK_HELD`, `ABORTED_EVIDENCE_UNKNOWN`.
- **After the boundary** nothing is retried, and every non-success opens a hold on the unit that only a `security_admin` releases with a reason.
- **Pre-check is positive-evidence only.** HA state `UNKNOWN`, a failed peer read, or a verify that is not a fresh `PASS` for the pinned revision all abort. A member's report about its peer is not enough; both members are read in the same pass.
- **The install target is the operational unit** (`CLS-ROMEO-01`). Evidence is read per member (`FW-TANGO-01`, `FW-TANGO-02`). The unit is `SUCCEEDED` only when every member independently shows the new install.
- **No automatic rollback**, as the draft says.

Single-flight, enforced in the database (a guard trigger with an advisory lock, as `ui2_failover_run_guard` does), at three levels:

| Key | Limit |
|---|---|
| Management server | One open verify or install. I recommend server-wide rather than the draft's per-domain, given the fork-storm history. |
| Operational unit | One open install; none while a failover run, readiness run, backup or hold is open on the unit. |
| Package or device group | One open verify or install. |

Policy collection, MDS export and backups on the same management server exclude installs and verifies, as the draft lists.

### 3.4 Switches and dual control

What exists today:

| Mechanism | Where | Who | Expiry |
|---|---|---|---|
| Process switch | `NEXUS_FAILOVER_MUTATION_ENABLED` | Deployment; restart needed | None |
| Vendor execution switch | `failover_vendor_execution_switch` (V297), seeded OFF, unreadable means off | `security_admin`, reason 8–500 | None |
| Scheduled family switch | `scheduled_job_family` (V203), cancels queued jobs on OFF | `operation_admin` or `security_admin`, reason 5–500, business-hours confirmation | None |

Proposed: one table `policy_install_switch`, modelled on V297, with rows by scope. Effective permission is the AND of every layer; a missing or unreadable row is OFF.

| Layer | Scope | Turn ON | Turn OFF |
|---|---|---|---|
| 0 | Deployment hard lock `UI2_POLICY_INSTALL_ENABLED` (default false) | Deployment change | Deployment change |
| 1 | Global: `verify`, `manual_install`, `scheduled_install` as three separate rows | `security_admin` | `security_admin` or `operation_admin` |
| 2 | Vendor | `security_admin` | either |
| 3 | Management container (domain, device group parent) | `security_admin` | either |
| 4 | Unit allowlist (`writes_allowed`) | `security_admin` | either |
| 5 | Schedule row (P4) | `security_admin` | either; also auto-disabled on failure |

- **ON carries owner, reason and `expires_at`.** At expiry the row reads as OFF. OFF has no expiry.
- **OFF is one click with a reason** and, I recommend, no business-hours confirmation: stopping must never be slower than starting (Q7).
- **Checked five times:** request, approval, start, worker claim, and the pre-send fence.
- **OFF does not recall a command already sent.** A run past the boundary continues to its post-check, and the screen says so.
- **Four-eyes:** requester and approver differ, both administrators, principal comparison through the existing `PrincipalCanonicalization`. The approval binds unit, member set, package, pinned revision, snapshot hash and expiry.

---

## 4. Failure detection, correlation and mail

| Layer | When | Signal | Result |
|---|---|---|---|
| L1 Task | During the run | Management task or job result | `FAILED`, or `OUTCOME_UNKNOWN` at the ceiling |
| L2 Post-check | End of the run | Direct install read on **each** member; HA role and sync on both; traffic sample against the pre-check baseline | `FAILED_PARTIAL_CLUSTER`, `FAILED_HA_DEGRADED`, `FAILED_POST_CHECK_TRAFFIC`; a member that cannot be read gives `OUTCOME_UNKNOWN (POST_CHECK_UNREACHABLE)` |
| L3 Watch window | Fixed period after success (propose 30 minutes) | Existing signals for the unit's members: reachability (`device_health`), new log-detection findings, HA readiness regressions, syslog commit events | An appended annotation `REGRESSION_AFTER_INSTALL`; the stored outcome is never rewritten |

Rules:
- L3 is temporal correlation. The wording is "observed after the install", never "caused by".
- A lost management connection is `OUTCOME_UNKNOWN` plus a hold: not a known failure, and not a success.
- Every state change appends one row to a run event table (sequence, time, kind, safe tokens). The drawer timeline, Jobs and the Changes screen read the same rows, so an install appears in Changes with requester and approver as actors.
- Mail uses one new route, `policy_install`, masked by default through `NotificationIdentity`. Verify: mail on `FAIL` and `OUTCOME_UNKNOWN`. Manual install: mail on every non-success. Scheduled install: mail on every outcome, as the draft says. Hold-opening outcomes should go out immediately, not wait for a digest; I did not confirm the router's cadence.
- The draft's sample mail carries free vendor text ("object ref unresolved"). Replace it with category, count and rule number.

---

## 5. Unified screen

### 5.1 Layout

Same grammar as the three sibling designs: one stat strip, one segmented control, one sticky toolbar, one right-hand drawer. Red is for real faults only; unknown is the hatched neutral; green means corroborated by direct evidence.

```
Operations › Policy installation
┌──────────────────────────────────────────────────────────────────────────────┐
│ Current 51   Behind 117   Unknown 14   Not applicable 9  │ Verify: ON        │
│                                                          │ Install: OFF ▸    │
├──────────────────────────────────────────────────────────────────────────────┤
│ [ Targets ] [ Runs ] [ Schedule & switches ]                                 │
│ Vendor ▾  State ▾  Last verify ▾  Group by: Package ▾   Search…              │
├──────────────────────────────────────────────────────────────────────────────┤
│ ▾ POLICY-ALPHA · DOM-BRAVO-01 · Check Point        Verify: PASS 14:02  [Verify]│
│   ▾ CLS-ROMEO-01 (2 members)      OUT_OF_DATE      Install: —                │
│       FW-TANGO-01   installed 11-28 21:14   matches package                  │
│       FW-TANGO-02   installed 11-28 21:15   matches package                  │
│   ▸ FW-TANGO-04                   INSTALLED                                  │
│ ▾ DG-CHARLIE-02 · Palo Alto                                                  │
│   ▸ CLS-JULIET-03 (2 members)     UNKNOWN · management only      [Verify]    │
└──────────────────────────────────────────────────────────────────────────────┘
```

- **Stat strip.** The seven P1 states stay in the data and the filter. The strip groups them into four: Current (`INSTALLED`, `SAVED`), Behind (`OUT_OF_DATE`, `NOT_INSTALLED`, `UNSAVED`), Unknown, Not applicable. Each number filters the table.
- **Execution pill.** Always visible, top right: verify and install state, with `LOCKED` when the deployment lock holds. Clicking it opens the switches view.
- **Hierarchy.** Package or device group, then operational unit, then members. A unit shows the worst member state and a "members differ" mark when they disagree. Actions exist at unit level and above only; a member row never carries an install action.
- **Verify button placement follows vendor reality.** Check Point: on the package header (verify is per package). Palo Alto: on the unit row (validate is per device group and device).
- **The "Not built yet" banner goes.** The server returns a `capabilities` block per vendor (`verify: ON | OFF | NOT_SUPPORTED | NOT_BUILT`, same for install), and the screen shows one quiet line only where something is absent.

### 5.2 Drawer (one per unit)

| Tab | Content |
|---|---|
| Evidence | The P1 reason, both evidence sources side by side (management claim, gateway read), per member. |
| Verify | Last result, the revision it covers, `STALE` if the package moved, errors grouped by category with rule links into Policy. |
| Install | Request, approval and run timeline from the event rows; hold state and release action. |
| Schedule | P4 only: window, pinned approval, auto-disable state. |

### 5.3 Schedule & switches view

One table of the switch layers in §3.4: scope, state, owner, reason, expiry countdown, last change. One prominent control: **Stop all installs**, which sets the three global rows OFF and cancels queued jobs. Below it the schedule rows, each with its own toggle.

### 5.4 aiview

Reads every view masked (pseudonymised unit, container and package names; counts and categories; user tokens for actors; reasons withheld, as the scheduled-jobs view already does). No verify, request, approve, start, release or switch control is rendered. The server refuses those routes for a replay viewer even when the same principal holds an administrator role, as `PanConfigSyncService.mayRun` does.

---

## 6. Measurement plan before the P2 freeze

Each item is one PO-approved command on one named pilot target, with the code and the sanitised projection reviewed first.

| # | Command | Recorded (names of fields, counts, booleans only) |
|---|---|---|
| M1 | Check Point `verify-policy` on one package in a pilot domain, plus `show-task` | Revision marker before and after: `MATCH` or `MISMATCH`; duration; field names in the task detail; error and warning counts; management server load before and after |
| M2 | Panorama `validate-only` for one device group and one firewall | Job type and result names on Panorama; whether a new job appears on the firewall (existing `pan_policy_install_show_jobs`, purpose extension needed); whether the P1 row changes state |
| M3 | A lock read on Panorama (new class 0 gate) | Lock present: yes or no |

M2 must not run until the `PaloAltoJobsParser` type rule has been read and, if needed, tightened to exclude validate jobs.

---

## 7. Decisions for the Product Owner

**Before the P2 freeze**

| # | Question | Options | Recommended |
|---|---|---|---|
| Q1 | Contract structure | (a) three contracts in order; (b) P2 separate, P3+P4 together; (c) one combined | (a) |
| Q2 | P2 vendor scope in the first freeze | (a) Check Point only; (b) Check Point then Palo Alto, each after its measurement; (c) all three | (b) |
| Q3 | Who may start a verify | (a) `security_admin` and `operation_admin`; (b) also `operator`; (c) also `aiview` | (a) |
| Q4 | If Panorama validate runs a job on the firewall | (a) still allowed, with business-hours confirmation; (b) outside business hours only; (c) Palo Alto verify dropped | (a) |
| Q5 | Scheduled verify | (a) not in the first freeze; (b) included, nightly | (a) |
| Q6 | Approve measurements M1–M3, one by one | yes / no per item | yes, M1 first |

**Before the P3 and P4 freezes**

| # | Question | Options | Recommended |
|---|---|---|---|
| Q7 | Switching OFF inside business hours | (a) one click plus reason; (b) same confirmation as today's family switches | (a) |
| Q8 | Who turns install ON | (a) one `security_admin`; (b) two administrators for the global row, one for narrower scopes | (b) |
| Q9 | Maximum ON duration | (a) 24 hours; (b) 7 days; (c) 30 days; (d) no limit | (a) for the pilot, (b) afterwards |
| Q10 | First P3 pilot | (a) Check Point, one standalone gateway; (b) Check Point, one cluster; (c) Palo Alto, one HA pair | (a), then (b) |
| Q11 | Are the enrolled FortiGates policy-managed by FortiManager? (C2) | (a) yes, all; (b) some; (c) no | Needs your answer; it also decides whether P1's `NOT_APPLICABLE` is corrected |
| Q12 | P4 timing | (a) only after an agreed count of clean P3 runs per vendor; (b) together with P3 | (a), count of 10 |
| Q13 | Per-VS `cpstat` read for install monitoring (C1) | (a) extend the purpose of the existing signed-off gate as written; (b) require the non-login form first; (c) leave virtual systems `UNKNOWN` | (b), because the frozen P1 contract says so |
| Q14 | ASA `write memory` for `UNSAVED` units | (a) out of this contract for good; (b) a separate later decision | (b) |

The draft's own questions 3, 4, 5, 8 and 9 (threat prevention, template push, Panorama rollback, window, auto-disable threshold) stay open for the P3 and P4 contracts. My positions: access only, `<include-template>` fixed to no, PAN-R2, 21:00–22:30, and auto-disable after one failure.

---

## 8. Delivery slices

| Slice | Content | Tier |
|---|---|---|
| **S0** | Measurement code for M1–M3 with sanitised projections; `PaloAltoJobsParser` type-rule audit | Opus (vendor semantics, command gate) |
| **S1** | P2 contract document; gate entries for the measured literals; closed error-category enum | Opus |
| **S2** | P2 backend: verify run and event tables, `policy_verify_start` and read actions, admission and single-flight guard, verify switch row, worker executor for Check Point | Sonnet; Opus reviews the guard and the fence |
| **S3** | P2 frontend: grouped table, stat strip, verify action, drawer Evidence and Verify tabs, `capabilities` line replacing the banner | Sonnet |
| **S4** | `policy_install` mail route and masked template | Sonnet |
| **S5** | P2 tests: parser fixtures, result-vocabulary oracle (unrecognised shape never `PASS`), aiview refusal and masking sweep, render harness fixtures | Haiku |
| **S6** | Palo Alto verify executor, after M2 | Sonnet; Opus reviews |
| **S7** | P3 amendment record, P3 contract, `GateRow` exact-literal exceptions with near-miss tests | Opus |
| **S8** | P3 backend: approval, switch table with expiry, pre-check, boundary ledger, post-check, hold and release | Opus for the executor and fences; Sonnet for services and routes |
| **S9** | P3 frontend: request and approve flow, Install tab, switches view, Stop all | Sonnet |
| **S10** | P3 tests: state-machine oracle, four-eyes and expiry, five-point switch checks, partial-cluster and unreachable-member cases | Haiku, with Opus-written oracles |
| **S11** | L3 watch window and Changes integration | Sonnet |
| **S12** | P4 amendment, schedule table, window admission, auto-disable | Opus contract; Sonnet build; Haiku tests |

S0 to S5 deliver a working Verify for Check Point without touching the class 4 boundary. Nothing from S7 onward starts before its amendment is ratified.

---

Not: Bu belge depo çıktısı olduğu için İngilizce yazıldı (AGENTS.md dil kuralı). Dosya oluşturulmadı veya değiştirilmedi; hiçbir cihaza ya da sunucuya bağlanılmadı.

> **[Recovery gap: lines 348-609 of the original were not recovered.]**

