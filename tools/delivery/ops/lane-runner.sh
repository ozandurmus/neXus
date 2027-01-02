#!/bin/bash
# Keeps N lanes busy without the PO session being awake (PO 2026-11-20: "gece iş yap").
# Queue: $NEXUS_OPS_STATE/lane-queue/<name>.brief (a brief) + <name>.meta (lines: base=<git ref>, model=<model>,
# adddir=<path, optional>). The runner takes the brief with the lowest prio= (1 first, none = 3), then the oldest name, creates worktree $NEXUS_OPS_CODO/nexus-q-<name> on a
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
# Stopped lanes (METHOD section 2: saved and continued, never restarted from zero): a lane that is put back into the queue keeps
# its own commits and uncommitted changes (one WIP commit) on lane/kept-<name>-<k> and starts again from it (keep_lane_work).
# Codex engine (PO 2027-01-01): engine=codex in the .meta, with codex_model= (default gpt-6.1-terra) and effort= (default
# medium), runs codex_task.sh. Such a lane counts in the same limit and follows the same stop, restart, kept-work, no-commit
# and infrastructure rules. ENGINE_CLAUDE and a Claude usage-limit pause do not hold it. A Codex usage limit or a refused
# model puts the brief back for Claude Sonnet and rests Codex (lane-queue/CODEX_RESTS_UNTIL) until the reset time it names,
# else one hour. A file lane-queue/CODEX_OFF turns the engine off. Off, resting or not installed: waiting engine=codex lanes
# run on Claude Sonnet.
# The file only defines functions when sourced (tests); it runs the loop when executed.
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
Q=$OPS_STATE/lane-queue; L=$OPS_STATE/logs; SQ=$OPS_STATE/ship-queue; REPO=$OPS_REPO
log() { ops_log "$@"; }
# AGY_ONLY mode (PO decision record 2026-11-26): while lane-queue/AGY_ONLY exists Claude is out of quota and Antigravity
# carries the pipeline alone. Never decided anywhere else: ask this function.
agy_only() { [ -e "$Q/AGY_ONLY" ]; }

running() { ps -axo command | grep -E "(^/.*Python .*argon_task_neon\.py|^/bin/bash .*(claude|codex)_task\.sh)" | grep -v grep | wc -l | tr -d ' '; }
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
# "resets Dec 4, 9am", "resets Jan 1, 2027 at 7pm"); a line without a readable reset time gives now +
# NEXUS_USAGE_LIMIT_PAUSE_S (default 3600), so the runner looks again within the hour. NEXUS_NOW_EPOCH pins "now" (tests).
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
m = re.search(r"resets?\s+(?:at\s+)?(?:(" + "|".join(months) + r")[a-z]*\.?\s+(\d{1,2}),?\s+(?:(\d{4}),?\s+)?(?:at\s+)?)?"
              r"(\d{1,2})(?::(\d{2}))?\s*(am|pm)?(?:\s*\(([A-Za-z_]+(?:/[A-Za-z_+-]+)*)\))?", line, re.I)
if not m or (m.group(6) is None and m.group(5) is None):
    out(0)
mon, day, year, hour, minute, ampm, zone = m.groups()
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
    if year:
        when = when.replace(year=int(year))
    elif when.timestamp() < now - 86400:
        when = when.replace(year=when.year + 1)
else:
    when = base.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if when.timestamp() <= now:
        when += dt.timedelta(days=1)
out(when.timestamp())
PY
}
# usage_paused: 0 while lane-queue/PAUSED_UNTIL names a reset time still ahead; removes it once that time has passed.
usage_paused() {
  local f="$Q/PAUSED_UNTIL" reset_at
  [ -e "$f" ] || return 1
  reset_at=$(head -1 "$f" | awk '{print $1}'); case "$reset_at" in ''|*[!0-9]*) reset_at=0;; esac
  [ "$(date +%s)" -lt "$reset_at" ] && return 0
  rm -f "$f"; log "usage-limit pause over -> lanes start again"; return 1
}
# usage_pause <epoch> <lane>: pause lane starts until <epoch> (a later reset already recorded wins).
usage_pause() {
  local f="$Q/PAUSED_UNTIL" cur
  cur=$(head -1 "$f" 2>/dev/null | awk '{print $1}'); case "$cur" in ''|*[!0-9]*) cur=0;; esac
  [ "$1" -gt "$cur" ] && printf '%s usage limit hit by %s\n' "$1" "$2" > "$f"
  return 0
}

# lane_exit_code <nohup-log>: the last "[argon] exit=" code (normalizing 128+15/128+9); returns 1 if still running.
lane_exit_code() {
  local line rc
  line=$(grep '^\[argon\] exit=' "$1" 2>/dev/null | tail -1)
  [ -n "$line" ] || return 1
  rc=${line#*exit=}; rc=${rc%% *}
  case "$rc" in 128+15) rc=143;; 128+9) rc=137;; esac
  printf '%s\n' "$rc"
}

# lane_outcome <nohup-log>: one word for how a lane ended. RUNNING = no "[argon] exit=" line yet.
lane_outcome() {
  local f=$1 rc
  rc=$(lane_exit_code "$f") || { echo RUNNING; return 0; }
  # Class 15: a usage-limit line makes the lane NOT done, whatever its exit code and duration.
  [ -n "$(usage_limit_line "$f")" ] && { echo USAGE_LIMIT; return 0; }
  [ "$rc" = 0 ] && { echo OK; return 0; }
  # Class 27 (2026-12-02): external signal (SIGTERM=143, SIGKILL=137) is treated as INFRA (save WIP and continue once).
  case "$rc" in 143|137) echo SIGNAL_KILLED; return 0;; esac
  # A refused permission also ends exit=3 ("no change"): lane 512 (fix-414, 2026-11-24) vanished into done/ silently.
  grep -qE "$PERM_RE" "$f" && { echo PERMISSION_DENIED; return 0; }
  quota_hit "$f" && { echo QUOTA; return 0; }
  tail -40 "$f" | grep -qiE "$INFRA_RE" && { echo INFRA_ERROR; return 0; }
  # exit=3 is a finished lane that found nothing to change (2026-11-22 lane 134): not an engine failure.
  [ "$rc" = 3 ] && { echo NO_CHANGE; return 0; }
  echo FAILED
}

# ---- Codex engine (PO 2027-01-01) ------------------------------------------------------------------------------------
# A Codex lane is judged only by codex_task.sh's own lines: "[codex] limit:|refused:|error: <the program's error>". The
# Claude and agy limit patterns are not applied to it, so a Codex limit never pauses or re-routes the other lanes.
CODEX_INFRA_RE="$INFRA_RE|stream disconnected before completion|error sending request|internal server error"
codex_marker() { grep -E '^\[codex\] (limit|refused): ' "$1" 2>/dev/null | tail -1; }
codex_outcome() {
  local f=$1 rc
  rc=$(lane_exit_code "$f") || { echo RUNNING; return 0; }
  case "$(codex_marker "$f")" in
    "[codex] limit: "*) echo CODEX_LIMIT; return 0;;
    "[codex] refused: "*) echo CODEX_REFUSED; return 0;;
  esac
  [ "$rc" = 0 ] && { echo OK; return 0; }
  case "$rc" in 143|137) echo SIGNAL_KILLED; return 0;; esac
  grep -E '^\[codex\] error: ' "$f" | grep -qiE "$CODEX_INFRA_RE" && { echo INFRA_ERROR; return 0; }
  [ "$rc" = 3 ] && { echo NO_CHANGE; return 0; }
  echo FAILED
}
# codex_reset_epoch <line>: the reset the limit line names ("try again at 3:45 PM", "try again at Jan 3rd, 2027 3:45 PM",
# "try again in 2 hours 5 minutes"); without a readable one now + NEXUS_CODEX_REST_S (default 3600).
codex_reset_epoch() {
  python3 - "$1" "${NEXUS_NOW_EPOCH:-}" "${NEXUS_CODEX_REST_S:-3600}" <<'PY' 2>/dev/null || echo $(( $(date +%s) + ${NEXUS_CODEX_REST_S:-3600} ))
import datetime as dt, re, sys, time
line, now_s, rest = sys.argv[1], sys.argv[2], int(sys.argv[3] or 3600)
now = float(now_s) if now_s else time.time()
def out(epoch):
    print(int(epoch) if epoch > now else int(now + rest)); sys.exit(0)
months = "jan feb mar apr may jun jul aug sep oct nov dec".split()
m = re.search(r"try again at\s+(?:(" + "|".join(months) + r")[a-z]*\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4}),?\s+)?"
              r"(\d{1,2}):(\d{2})\s*(am|pm)?", line, re.I)
if m:
    mon, day, year, hour, minute, ampm = m.groups()
    hour = int(hour)
    if ampm:
        hour = hour % 12 + (12 if ampm.lower() == "pm" else 0)
    when = dt.datetime.fromtimestamp(now).replace(hour=hour, minute=int(minute), second=0, microsecond=0)
    if mon:
        when = when.replace(year=int(year), month=months.index(mon.lower()) + 1, day=int(day))
    elif when.timestamp() <= now:
        when += dt.timedelta(days=1)
    out(when.timestamp())
m = re.search(r"try again in\s+((?:\d+(?:\.\d+)?\s*[a-z]+[,\s]*(?:and\s+)?)+)", line, re.I)
if m:
    unit = {"d": 86400, "h": 3600, "m": 60, "s": 1}
    total = sum(float(n) * (0.001 if u.lower() == "ms" else unit.get(u[0].lower(), 0))
                for n, u in re.findall(r"(\d+(?:\.\d+)?)\s*([a-z]+)", m.group(1), re.I))
    out(now + total if total else 0)
out(0)
PY
}
# codex_resting: 0 while CODEX_RESTS_UNTIL names a time still ahead; removes it once that time has passed.
codex_resting() {
  local f="$Q/CODEX_RESTS_UNTIL" until_at
  [ -e "$f" ] || return 1
  until_at=$(head -1 "$f" | awk '{print $1}'); case "$until_at" in ''|*[!0-9]*) until_at=0;; esac
  [ "$(date +%s)" -lt "$until_at" ] && return 0
  rm -f "$f"; log "Codex rest over -> engine=codex lanes run on Codex again"; return 1
}
# codex_rest <epoch> <lane>: rest Codex until <epoch> (a later time already recorded wins).
codex_rest() {
  local f="$Q/CODEX_RESTS_UNTIL" cur
  cur=$(head -1 "$f" 2>/dev/null | awk '{print $1}'); case "$cur" in ''|*[!0-9]*) cur=0;; esac
  [ "$1" -gt "$cur" ] && printf '%s after %s\n' "$1" "$2" > "$f"
  return 0
}
codex_available() {
  [ ! -e "$Q/CODEX_OFF" ] && ! codex_resting && command -v codex >/dev/null 2>&1 && [ -f "$OPS_DIR/codex_task.sh" ]
}
# codex_sonnet_meta <meta>: the model and effort lines of a Codex lane that runs on Claude Sonnet instead.
codex_sonnet_meta() {
  local m=$1 eff
  eff=$(field effort "$m" 2>/dev/null); case "$eff" in low|medium|high|xhigh|max) ;; *) eff=medium;; esac
  sed_inplace '/^claude_model=/d;/^effort=/d' "$m"
  printf 'claude_model=sonnet\neffort=%s\n' "$eff" >> "$m"
}

# Never part of a WIP commit, also where a .gitignore does not name them: secrets files, .nexus/, build output.
WIP_NEVER_RE='(^|/)(\.nexus|node_modules|build|dist|\.gradle|__pycache__)/|(^|/)(\.env(\..*)?|credentials\..*|secrets\..*|known_hosts(\..*)?|id_rsa.*|id_ed25519.*)$|\.(key|pem|p12|pfx|jks)$'
# wip_commit <worktree> <message>: commit what is uncommitted as one commit, without the files above and without what
# .gitignore names (.env.example and known_hosts.example stay in). Sets WIP_SAVED=1 when a commit was made; 1 = not saved.
wip_commit() {
  local wt=$1 msg=$2 dirty f
  WIP_SAVED=0
  dirty=$(git -C "$wt" status --porcelain 2>>"$L/lane-runner.err") || return 1
  [ -n "$dirty" ] || return 0
  git -C "$wt" add -A 2>>"$L/lane-runner.err" || return 1
  while IFS= read -r -d '' f; do
    case "$f" in *.example) continue;; esac
    printf '%s\n' "$f" | grep -qE "$WIP_NEVER_RE" || continue
    git -C "$wt" reset -q -- ":(literal)$f" 2>>"$L/lane-runner.err" || return 1
  done < <(git -C "$wt" diff --cached --name-only --no-renames --diff-filter=A -z)
  git -C "$wt" diff --cached --quiet && ! git -C "$wt" rev-parse -q --verify MERGE_HEAD >/dev/null && return 0
  git -C "$wt" commit -q --no-verify -m "$msg" 2>>"$L/lane-runner.err" || return 1
  WIP_SAVED=1
}

# wt_on_lane <worktree> <lane-branch> <base>: 0 when the worktree is on the lane branch, or is off it with a clean tree and no
# commit of its own. Anything else would be lost with the worktree: 1, KEEP_WHY says why.
wt_on_lane() {
  local wt=$1 br=$2 base=$3 head dirty
  head=$(git -C "$wt" rev-parse -q --verify HEAD 2>>"$L/lane-runner.err") || { KEEP_WHY="cannot read $wt"; return 1; }
  [ "$(git -C "$wt" symbolic-ref -q HEAD)" = "refs/heads/$br" ] && return 0
  git -C "$wt" merge-base --is-ancestor "$head" "$br" 2>/dev/null || git -C "$wt" merge-base --is-ancestor "$head" "$base" 2>/dev/null \
    || { KEEP_WHY="$wt is not on $br and holds commits of its own"; return 1; }
  dirty=$(git -C "$wt" status --porcelain 2>>"$L/lane-runner.err") || { KEEP_WHY="cannot read $wt"; return 1; }
  [ -z "$dirty" ] || { KEEP_WHY="uncommitted changes in $wt, which is not on $br"; return 1; }
}

# signal_save_wip <lane> <exit-code>: commit any uncommitted changes in the lane's worktree on its branch.
# Sets WIP_SAVED=1 if a WIP commit was created, 0 if clean or no worktree; returns 1 if git commit failed.
signal_save_wip() {
  local n=$1 rc=$2 wt="$OPS_CODO/nexus-q-$1" base
  WIP_SAVED=0
  [ -d "$wt" ] && [ -e "$wt/.git" ] || return 0
  base=$(field base "$Q/started/$n.meta" 2>/dev/null)
  wt_on_lane "$wt" "lane/q-$n" "${base:-origin/main}" || { log "NOTE $n: $KEEP_WHY"; return 1; }
  [ "$(git -C "$wt" symbolic-ref -q HEAD)" = "refs/heads/lane/q-$n" ] || return 0
  wip_commit "$wt" "WIP $n: saved after signal exit $rc"
}

# keep_lane_work <name> <meta>: before a lane is put back. Uncommitted changes become one WIP commit; a lane branch with
# commits of its own above the base it started from is copied to lane/kept-<name>-<k>, a name no cleanup deletes and no
# later start of the same lane takes. Sets KEPT_BRANCH (empty = the lane has no work of its own). 1 = the work could not
# be saved (KEEP_WHY); the caller then deletes nothing.
keep_lane_work() {
  local n=$1 meta=$2 wt="$OPS_CODO/nexus-q-$1" br="lane/q-$1" base own k=1 kept
  KEPT_BRANCH=""; KEPT_COMMITS=""; KEPT_WIP=0; KEEP_WHY=""
  base=$(field base "$meta" 2>/dev/null); base=${base:-origin/main}
  if [ -d "$wt" ] && [ -e "$wt/.git" ]; then
    wt_on_lane "$wt" "$br" "$base" || return 1
    if [ "$(git -C "$wt" symbolic-ref -q HEAD)" = "refs/heads/$br" ]; then
      wip_commit "$wt" "WIP $n: saved when the lane was stopped" || { KEEP_WHY="WIP commit failed in $wt"; return 1; }
      KEPT_WIP=$WIP_SAVED
    fi
  fi
  git -C "$REPO" rev-parse -q --verify "refs/heads/$br" >/dev/null 2>&1 || return 0
  # A base that no longer resolves cannot prove there is no work: keep the branch.
  own=$(git -C "$REPO" rev-list --count "$base..$br" 2>/dev/null) || own=""
  [ "$own" = 0 ] && return 0
  while git -C "$REPO" rev-parse -q --verify "refs/heads/lane/kept-$n-$k" >/dev/null 2>&1; do k=$((k + 1)); done
  kept="lane/kept-$n-$k"
  # A copy, not a rename: the old branch goes only after the worktree that has it checked out.
  git -C "$REPO" branch --no-track "$kept" "$br" 2>>"$L/lane-runner.err" || { KEEP_WHY="cannot create $kept from $br"; return 1; }
  KEPT_BRANCH=$kept
  if [ -n "$own" ]; then
    KEPT_COMMITS=$(git -C "$REPO" log -n 10 --format=%h "$base..$kept" | tr '\n' ' ')
    [ "$own" -gt 10 ] && KEPT_COMMITS="${KEPT_COMMITS}+$((own - 10)) more"
  else
    KEPT_COMMITS=$(git -C "$REPO" log -n 1 --format=%h "$kept")
  fi
  KEPT_COMMITS=${KEPT_COMMITS% }
}

# drop_lane_tree <name>: remove the lane's worktree and branch (after keep_lane_work, or when there is nothing to keep).
drop_lane_tree() {
  git -C "$REPO" worktree remove --force "$OPS_CODO/nexus-q-$1" 2>/dev/null; git -C "$REPO" branch -D "lane/q-$1" >/dev/null 2>&1
}

# park_lane_tree <name>: work that could not be saved. The worktree moves out of the nexus-q-* names, so neither the
# ship runner's worktree sweep nor a later lane of the same name touches it; the branch stays.
park_lane_tree() {
  local wt="$OPS_CODO/nexus-q-$1" to="$OPS_CODO/nexus-kept-$1" k=1
  [ -d "$wt" ] || return 0
  while [ -e "$to" ]; do k=$((k + 1)); to="$OPS_CODO/nexus-kept-$1-$k"; done
  if git -C "$REPO" worktree move "$wt" "$to" 2>>"$L/lane-runner.err"; then log "ALERT KEPT $1: worktree moved to $to"
  else log "ALERT KEPT $1: worktree stays at $wt (move failed; the sweep may remove it, save it now)"; fi
}

lane_exit_line() { grep '^\[argon\] exit=' "$L/q-$1.nohup" 2>/dev/null | tail -1; }
# requeue_lane <name> <started-brief>: put the brief (and meta) back in the queue and drop its worktree and branch. A lane
# with work of its own starts again from the branch that keeps it, and its brief says so. 1 = the work could not be
# saved: nothing is deleted or queued, the brief is held (ALERT).
requeue_lane() {
  local n=$1 s=$2 meta="$Q/started/$1.meta" wip=""
  if ! keep_lane_work "$n" "$meta"; then
    park_lane_tree "$n"; hold_lane "$n" "$s" "stopped lane's work could not be saved: $KEEP_WHY; nothing deleted"
    return 1
  fi
  cp "$s" "$Q/$n.brief.tmp"; [ -e "$meta" ] && cp "$meta" "$Q/$n.meta"
  if [ -n "$KEPT_BRANCH" ]; then
    { grep -v '^base=' "$meta" 2>/dev/null; echo "base=$KEPT_BRANCH"; } > "$Q/$n.meta"
    [ "$KEPT_WIP" = 1 ] && wip=" The newest one is a WIP commit saved by the runner and may be unfinished."
    { printf 'EARLIER WORK: this lane was stopped before it finished. Its work is on branch %s (your start point), commits: %s.%s\n' \
        "$KEPT_BRANCH" "$KEPT_COMMITS" "$wip"
      printf 'Check it and go on from there; do not start again from zero.\n\n'
      awk 'NR == 1 && /^EARLIER WORK: / { skip = 3 } skip > 0 { skip--; next } { print }' "$s"; } > "$Q/$n.brief.tmp"
    log "KEPT $n: $KEPT_BRANCH ($KEPT_COMMITS)$([ "$KEPT_WIP" = 1 ] && echo ' with a WIP commit') -> the queued lane starts from it"
  fi
  drop_lane_tree "$n"
  mv "$Q/$n.brief.tmp" "$Q/$n.brief"
}
# archive_lane <name> <started-brief> <outcome>: brief and meta to done/ with the outcome written beside them.
archive_lane() {
  local n=$1 s=$2 out=$3
  mkdir -p "$Q/done"
  mv "$s" "$Q/done/"; mv "$Q/started/$n.meta" "$Q/done/" 2>/dev/null
  echo "$out" > "$Q/done/$n.outcome"
  log "done $n: $(lane_exit_line "$n") [$out]"
}
# hold_lane <name> <started-brief> <why>: brief and meta to hold/ with an ALERT; a person decides.
hold_lane() {
  local n=$1 s=$2 why=$3
  mkdir -p "$Q/hold"
  mv "$s" "$Q/hold/"; mv "$Q/started/$n.meta" "$Q/hold/" 2>/dev/null
  log "ALERT HELD $n: $why"
}

# kept_work_waits <name>: 0 when the lane started from the work of a stopped one and its branch is above origin/main. Such a
# lane that adds no commit of its own (the earlier run had finished; the wrapper then says exit 3) still has work to ship.
kept_work_waits() {
  local n=$1 meta="$Q/started/$1.meta" base cont own
  base=$(field base "$meta" 2>/dev/null); cont=$(field continuation_of "$meta" 2>/dev/null)
  case "$base" in lane/kept-*) ;; *) [ -n "$cont" ] && [ "$base" = "lane/q-$cont" ] || return 1;; esac
  own=$(git -C "$REPO" rev-list --count "origin/main..lane/q-$n" 2>/dev/null) || return 1
  [ "$own" -gt 0 ]
}

# finish_lane <started-brief>: handle one lane in started/ whose engine wrapper has ended.
finish_lane() {
  local s=$1 n out age
  n=$(basename "$s" .brief)
  # runner=codex is written at start when the lane really runs on Codex (an engine=codex lane may run on Sonnet).
  if [ "$(field runner "$Q/started/$n.meta" 2>/dev/null)" = codex ]; then out=$(codex_outcome "$L/q-$n.nohup")
  else out=$(lane_outcome "$L/q-$n.nohup"); fi
  age=$(( $(date +%s) - $(file_mtime "$s") ))
  # Dead wrapper (2026-12-07 G1986-G1988): no exit line, but the recorded wrapper pid is gone -> treated as SIGNAL_KILLED.
  # A lane without a pid file (started before this change) keeps the old behaviour.
  local dead_note=""
  if [ "$out" = RUNNING ] && [ -s "$L/q-$n.pid" ] && [ "$age" -gt 120 ]; then
    local wpid; wpid=$(tr -dc '0-9' < "$L/q-$n.pid")
    if [ -n "$wpid" ] && ! kill -0 "$wpid" 2>/dev/null; then
      log "DEAD WRAPPER $n: no exit line and wrapper pid $wpid gone after ${age}s"
      out=SIGNAL_KILLED; dead_note=" (dead wrapper, no exit line)"
    fi
  fi
  [ "$out" = RUNNING ] && return 0
  rm -f "$L/q-$n.pid"
  if [ "$out" = NO_CHANGE ] && kept_work_waits "$n"; then
    log "NO_CHANGE $n: no new commit, but it holds the earlier work of the stopped lane -> goes on as finished"
    out=OK
  fi
  # AGY_ONLY planner: its briefs are in the worktree (planner-out/), not in the ops state; an agent that wrote them and made
  # no commit ends NO_CHANGE, which is as good as OK here.
  case "$out" in OK|NO_CHANGE) grep -q '^planner_out=1' "$Q/started/$n.meta" 2>/dev/null && collect_planner_out "$n";; esac
  case "$out" in
    USAGE_LIMIT)
      # Class 15 (review 2026-12-02): the brief goes back (its meta without the start-time lines; work of its own is kept), every time --
      # a usage limit is not the lane's fault -- and no lane starts until the reset time the line names.
      local uline reset_at
      uline=$(usage_limit_line "$L/q-$n.nohup"); reset_at=$(usage_reset_epoch "$uline")
      usage_pause "$reset_at" "$n"
      requeue_lane "$n" "$s" || return 0
      [ -e "$Q/$n.meta" ] && sed_inplace '/^label=/d;/^all_time=/d;/^queued_as=/d;/^agy_model=/d' "$Q/$n.meta"
      log "USAGE LIMIT in $n after ${age}s -> brief re-queued; lane starts paused until $(date -r "$reset_at" '+%F %T' 2>/dev/null || date -d "@$reset_at" '+%F %T' 2>/dev/null): $(printf '%s' "$uline" | cut -c1-160)"
      archive_lane "$n" "$s" "USAGE_LIMIT_REQUEUED"; return 0;;
    CODEX_LIMIT|CODEX_REFUSED)
      # Not the lane's fault: the brief goes back for Claude Sonnet (work of its own is kept) and Codex rests. The Claude
      # lanes are never paused by it.
      local cline until_at
      cline=$(codex_marker "$L/q-$n.nohup"); until_at=$(codex_reset_epoch "$cline")
      codex_rest "$until_at" "$n"
      requeue_lane "$n" "$s" || return 0
      codex_sonnet_meta "$Q/$n.meta"
      sed_inplace '/^engine=/d;/^pin_claude=/d;/^label=/d;/^all_time=/d;/^queued_as=/d;/^runner=/d' "$Q/$n.meta"
      printf 'engine=claude\npin_claude=1\n' >> "$Q/$n.meta"
      log "$(echo "$out" | tr '_' ' ') in $n -> brief re-queued for Claude Sonnet; Codex rests until $(date -r "$until_at" '+%F %T' 2>/dev/null || date -d "@$until_at" '+%F %T' 2>/dev/null): $(printf '%s' "$cline" | cut -c1-200)"
      archive_lane "$n" "$s" "${out}_REQUEUED"; return 0;;
    QUOTA)
      # Every lane that hit the quota goes back to the queue once (2026-11-25: the second lane of the same agy quota window
      # was archived FAILED and lost); a second quota hit on the same lane is FAILED, so a Claude quota cannot loop.
      if [ ! -e "$Q/.quota-$n" ]; then
        # An agy 429 ("Individual quota reached ... Resets in 10m") is a short per-model limit, not an exhausted account
        # (PO 2026-11-25 "antigravity'de kota sorunu yok"): mark that model for NEXUS_AGY_MODEL_REST_S and let routing pick
        # the next Gemini model; only an unknown engine switch falls back to ENGINE_CLAUDE.
        am=$(grep -E '^agy_model=' "$Q/started/$n.meta" 2>/dev/null | cut -d= -f2-)
        if [ -n "$am" ] && { agy_only || grep -qiE 'Individual quota|RESOURCE_EXHAUSTED' "$L/q-$n.nohup" 2>/dev/null; }; then
          touch "$Q/.agy-limited-$am"; log "agy $am rate-limited in $n -> other Gemini models first for a while"
        elif agy_only; then
          log "agy quota hit in $n under AGY_ONLY -> no Claude fallback; the brief is re-queued"
        else
          [ -e "$Q/ENGINE_CLAUDE" ] || { touch "$Q/ENGINE_CLAUDE"; log "agy quota hit in $n -> switching new lanes to Claude"; }
        fi
        touch "$Q/.quota-$n"; log "quota hit in $n -> re-queueing it once"
        requeue_lane "$n" "$s" || return 0
        archive_lane "$n" "$s" "QUOTA_REQUEUED"; return 0
      fi
      out=FAILED;;
    PERMISSION_DENIED)
      if [ ! -e "$Q/hold/$n.brief" ]; then
        hold_lane "$n" "$s" "agy permission auto-denied ($(grep -oE 'the "[a-z_]+" permission' "$L/q-$n.nohup" | head -1)); extend ~/.gemini/antigravity-cli/settings.json and re-queue"
        return 0
      fi
      out=FAILED;;
    INFRA_ERROR)
      # A transient start/connection error (2026-11-24: "backend returned an empty conversation id" paused all lanes for
      # 40 min) re-queues the lane once without pausing; a second one in a row holds it with an ALERT (and pauses the
      # runner when the lane died within 120 s, as a broken engine would).
      if [ ! -e "$Q/.transient-$n" ]; then
        touch "$Q/.transient-$n"; requeue_lane "$n" "$s" || return 0
        log "INFRA error in $n after ${age}s -> re-queued once: $(tail -2 "$L/q-$n.nohup" | head -1 | cut -c1-160)"
        archive_lane "$n" "$s" "INFRA_REQUEUED"; return 0
      fi
      rm -f "$Q/.transient-$n"
      [ "$age" -lt 120 ] && pause_pipeline "$Q/PAUSED" "lane runner infrastructure pause"
      hold_lane "$n" "$s" "second infrastructure error in a row ($(tail -2 "$L/q-$n.nohup" | head -1 | cut -c1-120))"; return 0;;
    SIGNAL_KILLED)
      # Class 27 (2026-12-02): external signal (SIGTERM 143 / SIGKILL 137) without a usage-limit line is treated as INFRA:
      # commit uncommitted work on the lane branch, queue at most one continuation (preserving engine/model/prio, never
      # allow_paths/approved per class 6), and hold a second signal death with an ALERT.
      local rc meta="$Q/started/$n.meta" wt="$OPS_CODO/nexus-q-$n" orig_base cont_base cont_of nn ahead=0
      rc=$(lane_exit_code "$L/q-$n.nohup" || echo 143)
      if ! signal_save_wip "$n" "$rc"; then
        park_lane_tree "$n"
        hold_lane "$n" "$s" "signal exit $rc: failed to save WIP commit in $wt; nothing deleted"; return 0
      fi
      cont_of=$(field continuation_of "$meta")
      if [ -n "$cont_of" ]; then
        hold_lane "$n" "$s" "second signal death (exit=$rc$dead_note, continuation of $cont_of)"; return 0
      fi
      orig_base=$(field base "$meta"); orig_base=${orig_base:-origin/main}
      if [ "$WIP_SAVED" = 1 ]; then
        cont_base="lane/q-$n"
      elif git -C "$REPO" rev-parse --verify "lane/q-$n" >/dev/null 2>&1; then
        ahead=$(git -C "$REPO" rev-list --count "$orig_base..lane/q-$n" 2>/dev/null || echo 1)
        if [ "${ahead:-0}" -gt 0 ]; then cont_base="lane/q-$n"; else cont_base="$orig_base"; fi
      else
        cont_base="$orig_base"
      fi
      # Drop the old worktree so it does not leak; drop the lane branch too only when it has 0 commits ahead of base.
      git -C "$REPO" worktree remove --force "$wt" 2>/dev/null || true
      [ "$cont_base" = "lane/q-$n" ] || git -C "$REPO" branch -D "lane/q-$n" >/dev/null 2>&1 || true
      nn=$(bash "$OPS_DIR/lanename.sh" "$n") || { hold_lane "$n" "$s" "signal exit $rc: failed to allocate continuation lane name"; return 0; }
      { grep -vE '^(base|allow_paths|approved|label|all_time|queued_as|agy_model|runner|continuation_of)=' "$meta" 2>/dev/null || true
        echo "base=$cont_base"
        echo "continuation_of=$n"
      } > "$Q/$nn.meta"
      { if [ "$cont_base" = "lane/q-$n" ]; then
          printf 'CONTINUATION: the previous run was killed by a signal; its work is in HEAD (WIP commit); do not start over\n\n'
        else
          printf 'CONTINUATION: the previous run was killed by a signal (clean tree; no WIP commit); do not start over\n\n'
        fi
        [ "$cont_base" = "lane/q-$n" ] && printf 'EARLIER WORK: it is on branch %s (your start point), newest commits: %s. A WIP commit may be unfinished.\n\n' \
          "$cont_base" "$(git -C "$REPO" log -n 5 --format=%h "$orig_base..$cont_base" 2>/dev/null | tr '\n' ' ' | sed 's/ $//')"
        cat "$s"
      } > "$Q/$nn.brief.tmp"
      mv "$Q/$nn.brief.tmp" "$Q/$nn.brief"
      if [ "$WIP_SAVED" = 1 ]; then
        log "SIGNAL-KILLED $n exit=$rc -> WIP saved, continued as $nn"
      else
        log "SIGNAL-KILLED $n exit=$rc -> clean tree, continued as $nn"
      fi
      local dep_brief
      for dep_brief in $(after_repoint "$n" "$nn" "$Q"); do log "NOTE AFTER-REPOINTED $dep_brief $n -> $nn"; done
      archive_lane "$n" "$s" "SIGNAL_KILLED_REQUEUED"; return 0;;
    NO_CHANGE)
      # Worktree leak (handover 2026-11-23: ~75 left behind): a lane that changed nothing needs no worktree; plain remove
      # refuses a dirty one, the branch stays.
      log "NO_CHANGE $n: finished with exit 3 and no permission or infrastructure error; nothing to ship"
      git -C "$REPO" worktree remove "$OPS_CODO/nexus-q-$n" 2>/dev/null && log "removed worktree of $n"
      archive_lane "$n" "$s" "NO_CHANGE"
      second_chance "$n"; return 0;;
  esac
  if [ "$out" = FAILED ]; then
    # Fast-fail guard (2026-11-20 incident): a lane that ended non-zero within 120 s pauses the runner and goes back to the
    # queue, so a broken engine never drains the queue.
    if [ "$age" -lt 120 ]; then
      pause_pipeline "$Q/PAUSED" "lane $n fast fail: $s"; requeue_lane "$n" "$s" || return 0
      log "FAST FAIL $n after ${age}s -> runner PAUSED, brief re-queued: $(tail -2 "$L/q-$n.nohup" | head -1 | cut -c1-160)"
      archive_lane "$n" "$s" "FAST_FAIL_REQUEUED"; return 0
    fi
    log "ALERT FAILED $n: $(lane_exit_line "$n")"
    archive_lane "$n" "$s" "FAILED"; return 0
  fi
  # OK. PO 2026-11-22 "shipler arka arkaya girecek": a lane that ended exit=0 goes on towards the ship queue on its own;
  # meta ship=no keeps review-only or PO-decision lanes out. Harness gate (PO decision record 2026-11-24 D3, wired
  # 2026-11-25): the ship entry is written by harness-gate.sh from a typed harness exit, never here. It starts after the
  # brief and meta moved to done/ (the gate and its repair turn read them there).
  local gate=""
  if ! grep -q '^ship=no' "$Q/started/$n.meta" 2>/dev/null; then
    gate=1
  else
    # A lane that never ships (ship=no: refill, review-only) needs no worktree either.
    git -C "$REPO" worktree remove "$OPS_CODO/nexus-q-$n" 2>/dev/null && log "removed worktree of $n"
  fi
  archive_lane "$n" "$s" "OK"
  if [ -n "$gate" ]; then start_harness_gate "$n"; log "harness gate started for $n"; fi
}

# collect_planner_out <name>: move the briefs an AGY_ONLY planner wrote into planner-out/ of its worktree into the lane queue
# under standard names. At most 3 briefs; only plain meta keys survive (never allow_paths, adddir or pin_claude), so a model
# cannot widen its own briefs' authority.
collect_planner_out() {
  local n=$1 wt="$OPS_CODO/nexus-q-$1" b m short nn cnt=0 k v
  [ -d "$wt/planner-out" ] || { log "planner $n: no planner-out/ in its worktree"; return 0; }
  for b in "$wt"/planner-out/*.brief; do
    [ -e "$b" ] || continue
    [ "$cnt" -ge 3 ] && break
    m=${b%.brief}.meta
    short=$(basename "$b" .brief | tr -c 'A-Za-z0-9._\n-' '-'); nn=$(bash "$OPS_DIR/lanename.sh" "$short") || continue
    { for k in base engine model claude_model effort ship; do
        v=$(grep -E "^$k=" "$m" 2>/dev/null | tail -1 | cut -d= -f2-)
        [ -z "$v" ] && case "$k" in base) v=origin/main;; engine) v=agy;; esac
        [ -n "$v" ] && echo "$k=$v"
      done; } > "$Q/$nn.meta.tmp"
    mv "$Q/$nn.meta.tmp" "$Q/$nn.meta"; cp "$b" "$Q/$nn.brief.tmp"; mv "$Q/$nn.brief.tmp" "$Q/$nn.brief"
    cnt=$((cnt + 1)); log "planner $n: queued $nn from planner-out/"
  done
  [ "$cnt" -gt 0 ] || log "ALERT planner $n wrote no brief into planner-out/"
}

# start_harness_gate <name>: the gate runs in the background (serialized by its own lock).
start_harness_gate() { ( nohup /bin/bash "$OPS_DIR/harness-gate.sh" "$1" > "$L/harness-gate-$1.nohup" 2>&1 & ); }

# second_chance <name>: a harness repair turn (meta repair_of=<original>) that changed nothing -- the lane judged the
# failures load or flakes (2026-11-25 G601) -- re-runs the gate once on the original lane. The original's meta is marked
# repair_of= first, so a second failure there is held for the PO session instead of getting another repair turn.
second_chance() {
  local n=$1 orig
  orig=$(grep -E '^repair_of=' "$Q/done/$n.meta" 2>/dev/null | tail -1 | cut -d= -f2-)
  [ -n "$orig" ] && [ -e "$Q/done/$orig.meta" ] || return 0
  grep -q '^repair_of=' "$Q/done/$orig.meta" || echo "repair_of=$orig" >> "$Q/done/$orig.meta"
  start_harness_gate "$orig"
  log "repair turn $n changed nothing -> harness gate re-run for $orig (second chance)"
}

finish_pass() { local s; for s in "$Q"/started/*.brief; do [ -e "$s" ] || continue; finish_lane "$s"; done; }

# wt_failed <queued-brief-path> <queued-name>: the worktree could not be created. First time: the brief stays queued (the
# next pass tries again). Second time: done/<name>.brief.FAILED_WORKTREE and an ALERT, never a silent drop.
wt_failed() {
  local next=$1 n=$2
  if [ ! -e "$Q/.wtretry-$n" ]; then
    touch "$Q/.wtretry-$n"; log "worktree failed for $n; brief stays queued for one retry"; return 0
  fi
  rm -f "$Q/.wtretry-$n"; mkdir -p "$Q/done"
  mv "$next" "$Q/done/$n.brief.FAILED_WORKTREE"; [ -e "$Q/$n.meta" ] && mv "$Q/$n.meta" "$Q/done/$n.meta"
  log "ALERT worktree failed twice for $n ($(tail -1 "$L/lane-runner.err" 2>/dev/null | cut -c1-120)); brief kept as done/$n.brief.FAILED_WORKTREE"
}

# lane_hour: the current hour (00-23); a function so tests can pin it.
lane_hour() { date +%H; }
# Lane cap the planner fills to (PO decision record 2026-11-24 D1: 3 parallel lanes).
PLANNER_LANES=${NEXUS_PLANNER_LANES:-3}

# planner_due <queued-briefs> <last-refill-epoch>: 0 when the P1 planner must be queued now (PO decision record 2026-11-24
# D2, enforced 2026-11-25 "beklemek tasarimda yok": the queue never waits for the PO session). Only with NO_REFILL set:
#  * no brief waits AND fewer than PLANNER_LANES lanes run (an empty queue with every slot busy is not starvation:
#    2026-11-25 the planner fired while 3 lanes ran and stacked 3 more briefs), or
#  * at 08:xx or 16:xx, when fewer than 2 briefs wait and no refill was queued in the last 2 hours.
planner_due() {
  local qn=$1 last=$2 run_n hh
  [ -e "$Q/NO_REFILL" ] || return 1
  run_n=$(ls "$Q"/started/*.brief 2>/dev/null | wc -l | tr -d ' ')
  [ "$qn" -eq 0 ] && [ "$run_n" -lt "$PLANNER_LANES" ] && return 0
  hh=$(lane_hour)
  { [ "$hh" = 08 ] || [ "$hh" = 16 ]; } && [ "$qn" -lt 2 ] && [ $(( $(date +%s) - last )) -gt 7200 ]
}

# agy_state_blob: the ops state a Claude refill/planner lane would read from outside its worktree, as inline text for an
# AGY_ONLY brief (headless agy cannot read outside its worktree). Bounded to ~40 KB: status.sh, the open brief names
# (queued, started, hold/) and project/QUEUE.md from origin/main.
agy_state_blob() {
  {
    echo "## Inlined ops state (AGY_ONLY: you cannot read files outside this worktree)"
    echo "All required ops state is already provided inline below; do NOT call read_file on paths outside your current worktree."
    echo; echo "### status.sh"; bash "$OPS_DIR/status.sh" 2>&1 | head -c 6000
    echo; echo "### open briefs (queued / started / hold)"
    { ls "$Q"/*.brief 2>/dev/null | sed 's#.*/#queued: #; s#\.brief$##'
      ls "$Q"/started/*.brief 2>/dev/null | sed 's#.*/#started: #; s#\.brief$##'
      ls "$Q"/hold/*.brief 2>/dev/null | sed 's#.*/#hold: #; s#\.brief$##'; } | head -c 6000
    echo; echo "### project/QUEUE.md (origin/main)"; git -C "$REPO" show origin/main:project/QUEUE.md 2>&1
  } | head -c 40000
}

# wip_limit (ops_lib.sh): N of decision (4) above.
# wip_refresh: recompute ship-queue/WIP_LIMIT once a day (daily-metrics.py, the last 24 h of stage timestamps).
wip_refresh() {
  [ -n "$(find "$SQ/WIP_LIMIT" -mmin -1440 2>/dev/null)" ] && return 0
  [ -n "$(find "$Q/.wip-refresh" -mmin -60 2>/dev/null)" ] && return 0   # a failing run is retried hourly, not every minute
  touch "$Q/.wip-refresh"
  python3 "$OPS_DIR/daily-metrics.py" --write-wip-limit >> "$L/wip-limit.log" 2>&1 && log "WIP limit recomputed: $(head -1 "$SQ/WIP_LIMIT" 2>/dev/null)"
  return 0
}
# wip_blocked <ship-queue-depth>: 0 (and one log line per change) while the ship queue is over the WIP limit.
wip_blocked() {
  local lim src; read -r lim src < <(wip_limit)
  if [ "$1" -gt "$lim" ]; then
    [ -e "$Q/.wip-blocked" ] || { touch "$Q/.wip-blocked"; log "WIP LIMIT: ship queue $1 > $lim ($src); refill and planner stop"; }
    return 0
  fi
  [ -e "$Q/.wip-blocked" ] && { rm -f "$Q/.wip-blocked"; log "WIP LIMIT: ship queue $1 <= $lim ($src); refill and planner resume"; }
  return 1
}

# Refill (PO 2026-11-22: work runs back to back): without NO_REFILL, with fewer than 4 briefs queued and no refill lane
# queued or running, queue one rotating refill lane (p1 -> debt -> backlog -> review), at most every 5 minutes. With
# NO_REFILL (PO 2026-11-24) the rotating refill stops and only the P1 planner runs (planner_due).
maybe_refill() {
  local qn last sq prev kind rn pd=0
  qn=$(ls "$Q"/*.brief 2>/dev/null | wc -l | tr -d ' ')
  last=$(file_mtime "$Q/.last-refill")
  sq=$(ls "$SQ"/*.ship 2>/dev/null | wc -l | tr -d ' ')
  planner_due "$qn" "$last" && pd=1
  # Do not outrun the ship pipeline: no refill and no planner while the ship queue is over the WIP limit (decision (4)).
  wip_refresh
  if { [ "$pd" = 1 ] || { [ ! -e "$Q/NO_REFILL" ] && [ "$qn" -lt 4 ]; }; } && ! wip_blocked "$sq" \
     && ! ls "$Q"/*-refill-*.brief "$Q"/started/*-refill-*.brief 2>/dev/null | grep -q . && [ $(( $(date +%s) - last )) -gt 300 ]; then
    prev=$(cat "$Q/.last-refill-kind" 2>/dev/null); case "$prev" in p1) kind=debt;; debt) kind=backlog;; backlog) kind=review;; *) kind=p1;; esac
    [ "$pd" = 1 ] && kind=p1
    rn=$(bash "$OPS_DIR/lanename.sh" "refill-$kind")  # standard name at queue time (PO 2026-11-24)
    # pin_claude=1: the planner reads the ops state outside its worktree, which headless agy refuses (read_file auto-denied,
    # 2026-11-25 G706); it is short, so it always runs on Claude.
    if agy_only; then
      # AGY_ONLY (PO 2026-11-26): no Claude, no adddir; the state is inlined below, a planner writes into planner-out/.
      printf 'base=origin/main\nengine=agy\nship=no\n' > "$Q/$rn.meta"; [ "$kind" = p1 ] && echo 'planner_out=1' >> "$Q/$rn.meta"
    else
      printf 'base=origin/main\nengine=claude\npin_claude=1\nship=no\nadddir=%s\n' "$OPS_STATE" > "$Q/$rn.meta"
    fi
    cp "$OPS_STATE/refill-${kind%b}.template" "$Q/$rn.brief.tmp" || { rm -f "$Q/$rn.meta" "$Q/$rn.brief.tmp"; log "ALERT refill template refill-${kind%b}.template missing"; return 0; }
    if [ "$pd" = 1 ]; then
      # The planner writes exactly as many briefs as the lane cap (PO 2026-11-24), whatever the template says.
      sed_inplace 's/Write 3 to 6 lane briefs/Write exactly 3 lane briefs (lane cap 3, PO 2026-11-24)/' "$Q/$rn.brief.tmp"
      grep -q 'exactly 3 lane briefs' "$Q/$rn.brief.tmp" || printf '\nWrite exactly 3 lane briefs (lane cap 3, PO 2026-11-24).\n' >> "$Q/$rn.brief.tmp"
    fi
    if agy_only; then
      { echo; agy_state_blob
        if [ "$kind" = p1 ]; then
          printf '\n## AGY_ONLY output location\nWrite the lane briefs as files in the directory planner-out/ of THIS worktree: <short-name>.brief and\n<short-name>.meta (meta lines: base=origin/main, engine=agy, model=<tier>). Always write an explicit model= in each\nplanner-out/<short-name>.meta picking the minimum required tier:\n- gemini-4-hydrogen-high: docs, checklists, bounded tests, single-file UI components, pure helpers, small ops fixes.\n- gemini-4-neon-medium: standard multi-file P1 features, API routes, sweep expansions, review fixes, ports.\n- gemini-4-neon-high: security/RBAC/masking boundaries, Flyway migrations, persistence/schema contracts, concurrency.\n- gemini-4-carbon-high: ONLY multi-module algorithmic/soundness engines or deep cross-subsystem refactors (rare; never default).\nDo not write into the ops state directory; the lane runner moves planner-out/*.brief and *.meta into the lane queue when\nthis lane ends. Do not commit planner-out/.\nA brief that builds on a lane still waiting to ship may be queued at once: add one after=<lane name> line per such lane to its\nplanner-out/<short-name>.meta (the lane name as in the queue). The runner starts that brief only once\nthat lane has shipped; a brief without after= starts as soon as a slot is free.\n'
        fi; } >> "$Q/$rn.brief.tmp"
    fi
    mv "$Q/$rn.brief.tmp" "$Q/$rn.brief"
    agy_only || case "$kind" in p1*) printf 'claude_model=sonnet\neffort=high\n' >> "$Q/$rn.meta";; esac
    touch "$Q/.last-refill"; echo "$kind" > "$Q/.last-refill-kind"
    if [ "$pd" = 1 ]; then log "queued refill $rn (planner)"; else log "queued refill $rn"; fi
  fi
}

# agy_limited <model>: a 429 on this Gemini model within NEXUS_AGY_MODEL_REST_S (default 15 min).
agy_limited() {
  local f="$Q/.agy-limited-$1"
  [ -e "$f" ] && [ $(( $(date +%s) - $(file_mtime "$f") )) -lt "${NEXUS_AGY_MODEL_REST_S:-900}" ]
}

# after_state <lane>: shipped | failed | superseded | reland | pending (known somewhere in the pipeline) | unknown, of the
# lane the dependency resolves to (after_resolve in ops_lib.sh): an item moved to reland/ follows its port lane, an item
# superseded by containment follows the item that contains it; neither raises AFTER-BLOCKED while that lane is pending.
after_state() {
  local d f
  d=$(after_resolve "$1")
  after_shipped "$d" && { echo shipped; return; }
  [ -e "$SQ/failed/$d.ship" ] && { echo failed; return; }
  [ -e "$SQ/superseded/$d.ship" ] && { echo superseded; return; }
  [ -e "$SQ/reland/$d.ship" ] && { echo reland; return; }   # no port lane was queued for it (estate, third port)
  for f in "$Q/$d.brief" "$Q/started/$d.brief" "$Q/done/$d.brief" "$Q/done/$d.brief".* "$Q/hold/$d.brief" "$SQ/$d.ship" \
           "$SQ/held/$d.ship" "$SQ"/inflight/*/"$d.ship" "$SQ/done/$d.ship"; do
    [ -e "$f" ] && { echo pending; return; }
  done
  echo unknown
}

# after_blocked <brief name> <dep> <reason>: one ALERT per brief, dependency and reason (marker file in the lane queue).
after_blocked() {
  local m="$Q/.after-$1.alerted-$3.$2"
  [ -e "$m" ] && return 0
  touch "$m"; log "ALERT AFTER-BLOCKED $1 $2 $3"
}

# after_waits <brief file>: succeeds (the brief is skipped) while an after= lane has not shipped; also raises the blocked alerts.
after_waits() {
  local n d st u m waits=1; n=$(basename "$1" .brief)
  [ -n "$(after_deps "${1%.brief}.meta")" ] || return 1
  after_waiting "${1%.brief}.meta" || { rm -f "$Q/.after-$n".*; return 1; }
  for d in $(after_deps "${1%.brief}.meta"); do
    # Class 37: a value that is not a full lane name can never be met; alert at once (once), the brief stays queued.
    # The check only adds an alert (for an unknown value); a known state still takes the normal path below.
    st=$(after_state "$d")
    if ! after_wellformed "$d" && [ "$st" = unknown ]; then
      m="$Q/.after-$n.malformed.$(printf '%s' "$d" | tr -c 'A-Za-z0-9._-' '_')"
      [ -e "$m" ] || { touch "$m"; log "ALERT AFTER-MALFORMED $n $d"; }
    fi
    case "$st" in
      shipped) ;;
      failed|superseded|reland) after_blocked "$n" "$d" "dependency-in-ship-queue-$st";;
      unknown)
        u="$Q/.after-$n.unknown.$d"; [ -e "$u" ] || touch "$u"
        [ $(( $(date +%s) - $(file_mtime "$u") )) -gt "${NEXUS_AFTER_UNKNOWN_S:-21600}" ] && after_blocked "$n" "$d" "dependency-unknown-over-$(( ${NEXUS_AFTER_UNKNOWN_S:-21600} / 3600 ))h";;
      *) rm -f "$Q/.after-$n.unknown.$d";;
    esac
  done
  return 0
}

# Pick the lowest-numbered brief whose engine has a free slot (qwen: 1 own slot; others: MAX) and start it.
# start_next_lane codex-only: while a Claude usage limit pauses lane starts, only lanes that run on Codex start.
# brief_order: the waiting briefs, lowest prio= number first (no prio= counts as 3), then by name (oldest first). Until
# 2026-12-24 the order was the name alone: prio=1 in a meta was written by everybody and read by nobody.
brief_order() {
  local b p
  for b in "$Q"/*.brief; do
    [ -e "$b" ] || continue
    p=$(field prio "${b%.brief}.meta" 2>/dev/null); case "$p" in [0-9]) ;; *) p=3;; esac
    printf '%s %s\n' "$p" "$b"
  done | sort | cut -d' ' -f2-
}
start_next_lane() {
  local b next="" n meta base model adddir engine agy_now desc tot lbl n2 wt cmodel ceffort explicit_model outside
  local only=${1:-} from_codex="" xmodel xeffort
  for b in $(brief_order); do
    after_waits "$b" && continue   # after=<lane> not shipped yet: stays queued, not a failure
    if [ "$only" = codex-only ]; then
      { grep -q '^engine=codex' "${b%.brief}.meta" 2>/dev/null && codex_available; } || continue
    fi
    if grep -q '^engine=qwen' "${b%.brief}.meta" 2>/dev/null; then
      [ "$(qwen_running)" -lt 1 ] && { next=$b; break; }
    else
      [ "$(running)" -lt "$MAX" ] && { next=$b; break; }
    fi
  done
  [ -n "$next" ] || return 0
  n=$(basename "$next" .brief); meta="$Q/$n.meta"
  base=$(grep -E '^base=' "$meta" 2>/dev/null | cut -d= -f2-); base=${base:-origin/main}
  model=$(grep -E '^model=' "$meta" 2>/dev/null | cut -d= -f2-); model=${model:-gemini-4-neon-medium}
  adddir=$(grep -E '^adddir=' "$meta" 2>/dev/null | cut -d= -f2-)
  engine=$(grep -E '^engine=' "$meta" 2>/dev/null | cut -d= -f2-)
  # An explicit model=gemini-4-* in the meta of an agy lane is kept (its effort is the model name's suffix); without it the
  # lane name picks the model below.
  # engine=codex while Codex is off, resting or missing: Claude Sonnet (under AGY_ONLY the usual agy routing).
  if [ "$engine" = codex ] && ! codex_available; then
    if agy_only; then engine=agy; else engine=claude; from_codex=1; fi
    log "NOTE $n: Codex is off, resting or not installed -> $engine"
  fi
  explicit_model=""; if [ "${engine:-agy}" = agy ] && echo "$model" | grep -qE '^gemini-4-'; then
    grep -qE '^model=' "$meta" 2>/dev/null && explicit_model=$model
  fi
  # AGY_ONLY: Claude is out of quota, so ENGINE_CLAUDE and engine=claude are ignored (qwen keeps its own slot).
  if agy_only; then
    [ "$engine" = claude ] && engine=agy
  else
    # ENGINE_CLAUDE is the Antigravity switch; the Codex switch is CODEX_OFF.
    [ -e "$Q/ENGINE_CLAUDE" ] && [ "$engine" != qwen ] && [ "$engine" != codex ] && engine=claude
  fi
  # Model routing by job kind (MODEL_ROUTING.md, PO 2026-11-23): spread lanes over the Gemini 4 models on Antigravity's own
  # quota. Not when the meta names a Claude model, ENGINE_CLAUDE is set (agy quota) or AGY_OFF exists.
  # Half and half (PO 2026-11-23 "yarı yarıya Claude ve antigravity"): at most half of the slots on Antigravity.
  agy_now=$(ps -axo command | grep -E "^/.*Python .*argon_task_neon\.py" | grep -v grep | wc -l | tr -d ' ')
  # A refill-written claude_model=haiku default no longer pins a lane to Claude (2026-11-24: debt lanes ran on Haiku while
  # Antigravity slots sat idle); only pin_claude=1 in the meta does.
  # AGY_ONLY lifts the half-and-half cap, pin_claude, ENGINE_CLAUDE and AGY_OFF: every one of the MAX slots may run on agy.
  if { agy_only || { ! grep -qE '^pin_claude=1' "$meta" 2>/dev/null && [ ! -e "$Q/ENGINE_CLAUDE" ] && [ ! -e "$Q/AGY_OFF" ] \
     && [ "$agy_now" -lt $(( (MAX + 1) / 2 )) ]; }; } && [ "$engine" != qwen ] && [ "$engine" != codex ] && [ -z "$from_codex" ]; then
    [ -n "$explicit_model" ] && engine=agy
    # PO 2026-11-24: Antigravity back, 3 parallel lanes; minimum-required tier by difficulty (MODEL_ROUTING.md).
    [ -z "$explicit_model" ] && case "$n" in
      *-docs-*|*-checklist*|*-debt-*|*-test*|*refill-backlog*|*refill-debt*) engine=agy; model=gemini-4-hydrogen-high;;
      *-state-sync*|*-neon-review-findings*|*refill-review*|*-review-*) engine=agy; model=gemini-4-neon-high;;
      # PO 2026-11-30: product (P1), port and fix lanes run on Claude; agy takes mechanical work and reviews only.
      # PO 2026-12-02: Argon expired; UI refills go to Carbon.
      *refill-ui*) engine=agy; model=gemini-4-carbon-high;;
      *-port-*|*-fix-*|*refill-p1*|*-p1-*) if agy_only || [ "$engine" = agy ]; then engine=agy; model=gemini-4-neon-medium; else engine=claude; fi;;
    esac
    # AGY_ONLY: a lane the names above did not route still goes to agy (Neon medium), never to Claude.
    if agy_only && [ -z "$explicit_model" ] && ! echo "$model" | grep -qE 'carbon|neon|hydrogen'; then engine=agy; model=gemini-4-neon-medium; fi
    agy_only && [ "$engine" != agy ] && engine=agy
    # A model marked rate-limited by a recent 429 is skipped: default down/sideways (hydrogen-high -> neon-medium ->
    # neon-high); only include carbon-high if the lane explicitly started on a carbon model, else Claude.
    if [ "$engine" = agy ] && agy_limited "$model"; then
      local alt picked="" alts="gemini-4-hydrogen-high gemini-4-neon-medium gemini-4-neon-high"
      case "$model" in gemini-4-carbon-*) alts="$alts gemini-4-carbon-high";; esac
      for alt in $alts; do
        [ "$alt" = "$model" ] && continue
        agy_limited "$alt" || { picked=$alt; break; }
      done
      if [ -n "$picked" ]; then log "agy $model rate-limited -> $n on $picked"; model=$picked
      elif agy_only; then log "every agy model rate-limited under AGY_ONLY -> $n stays queued (no Claude fallback)"; return 0
      else engine=claude; fi
    fi
  fi
  # Antigravity cap (PO 2026-11-24: 3 parallel lanes there, Carbon/Neon/Hydrogen only): a lane that is not routed to a
  # Gemini model because the cap is full runs on Claude Sonnet instead of falling back to the Argon default.
  if ! agy_only && [ "${engine:-agy}" = agy ] && { [ "$agy_now" -ge $(( (MAX + 1) / 2 )) ] || ! echo "$model" | grep -qE 'carbon|neon|hydrogen'; }; then
    engine=claude; grep -qE '^claude_model=' "$meta" 2>/dev/null || printf 'claude_model=sonnet\neffort=medium\n' >> "$meta"
  fi
  # Lane names (PO 2026-11-24): <yyyymmdd>-<HHMM>-G<all-time no>-D<day no>-<short name>. Since 2026-11-24 evening the name is
  # given when the lane is QUEUED (lanename.sh); such a name is kept as is.
  desc=$(echo "$n" | sed -E 's/^([0-9]{8}-[0-9]{4}-G[0-9]+-D[0-9]+-|[0-9]{1,5}-)//')
  if [[ "$n" =~ ^([0-9]{8})-[0-9]{4}-G([0-9]+)-D([0-9]+)- ]]; then
    n2=$n; tot=${BASH_REMATCH[2]}; lbl="L${BASH_REMATCH[1]}-${BASH_REMATCH[3]}"
  else
    read -r lbl tot < <(bash "$OPS_DIR/counter.sh" L "$n")
    n2="$(date +%Y%m%d)-$(date +%H%M)-G${tot}-D${lbl##*-}-${desc}"
  fi
  wt=$OPS_CODO/nexus-q-$n2
  # Class 38: headless agy auto-denies read_file outside the worktree, so a brief that cites such a path goes to Claude Sonnet
  # unless AGY_ONLY is set.
  if [ "${engine:-agy}" = agy ] && outside=$(brief_outside_path "$next" "$wt"); then
    if agy_only; then
      engine=agy
      log "NOTE AGY-PATH $n cites $outside -- AGY_ONLY, stays on agy"
    else
      engine=claude; sed_inplace '/^claude_model=/d' "$meta" 2>/dev/null; printf 'claude_model=sonnet\n' >> "$meta"
      log "NOTE AGY-PATH $n -> claude $outside"
    fi
  fi
  # Fresh base (council 2026-11-23: stale bases caused most port lanes). A fetch can collide with the ship chain's fetch on the
  # ref lock (2026-11-20), so retry briefly and fall back to the refs already there.
  if [ "$base" = origin/main ]; then for _ in 1 2 3; do git -C "$REPO" fetch -q origin main 2>/dev/null && break; sleep 5; done; fi
  # A leftover zero-commit lane branch (e.g. after a killed/aborted start) blocks worktree add; clean it up safely only
  # when it has 0 commits ahead of $base. Never delete a branch with >= 1 commit ahead of $base.
  if git -C "$REPO" rev-parse --verify "lane/q-$n2" >/dev/null 2>&1 \
     && [ "$(git -C "$REPO" rev-list --count "$base..lane/q-$n2" 2>/dev/null)" = "0" ]; then
    git -C "$REPO" worktree remove --force "$wt" 2>/dev/null || true
    git -C "$REPO" branch -D "lane/q-$n2" >/dev/null 2>&1 || true
    log "removed zero-commit leftover branch lane/q-$n2"
  fi
  # A leftover dir (a Gradle daemon wrote ui2/.gradle after the worktree was removed, 2026-11-24 G521) blocks the add;
  # remove it only when git does not list it as a worktree.
  if [ -d "$wt" ] && ! git -C "$REPO" worktree list --porcelain | grep -qx "worktree $wt"; then rm -rf "$wt"; fi
  if git -C "$REPO" worktree add -q -b "lane/q-$n2" "$wt" "$base" 2>>"$L/lane-runner.err"; then
    rm -f "$Q/.wtretry-$n" "$Q/.after-$n".*
    [ -d "$REPO/ui2/frontend/node_modules" ] && cp -cR "$REPO/ui2/frontend/node_modules" "$wt/ui2/frontend/" 2>/dev/null
    mv "$next" "$Q/started/$n2.brief"; [ -e "$meta" ] && mv "$meta" "$Q/started/$n2.meta"; [ "$n" != "$n2" ] && log "renamed $n -> $n2"; n=$n2
    touch "$Q/started/$n.brief"  # start time for the fast-fail guard
    printf 'label=%s\nall_time=%s\nqueued_as=%s\n' "$lbl" "$tot" "$desc" >> "$Q/started/$n.meta"
    sed_inplace '/^runner=/d' "$Q/started/$n.meta"
    [ -n "$from_codex" ] && codex_sonnet_meta "$Q/started/$n.meta"
    if [ "${engine:-agy}" = qwen ]; then
      ( nohup /bin/bash "$OPS_STATE/qwen_task.sh" "$wt" "$Q/started/$n.brief" "$model" "$adddir" > "$L/q-$n.nohup" 2>&1 & echo $! > "$L/q-$n.pid" )
      log "started $lbl #$tot $n (local qwen, base $base)"
    elif [ "$engine" = codex ]; then
      xmodel=$(field codex_model "$Q/started/$n.meta"); xmodel=${xmodel:-gpt-6.1-terra}
      xeffort=$(field effort "$Q/started/$n.meta"); xeffort=${xeffort:-medium}
      echo "runner=codex" >> "$Q/started/$n.meta"
      ( nohup /bin/bash "$OPS_DIR/codex_task.sh" "$wt" "$Q/started/$n.brief" "$xmodel" "$xeffort" > "$L/q-$n.nohup" 2>&1 & echo $! > "$L/q-$n.pid" )
      log "started $lbl #$tot $n (codex $xmodel effort $xeffort, base $base)"
    elif [ "${engine:-agy}" = claude ]; then
      cmodel=$(grep -E '^claude_model=' "$Q/started/$n.meta" 2>/dev/null | cut -d= -f2-); cmodel=${cmodel:-haiku}
      ceffort=$(grep -E '^effort=' "$Q/started/$n.meta" 2>/dev/null | cut -d= -f2-); ceffort=${ceffort:-low}
      ( nohup /bin/bash "$OPS_STATE/claude_task.sh" "$wt" "$Q/started/$n.brief" "$cmodel" "$adddir" "$ceffort" > "$L/q-$n.nohup" 2>&1 & echo $! > "$L/q-$n.pid" )
      log "started $lbl #$tot $n (claude $cmodel effort $ceffort, base $base)"
    else
      echo "agy_model=$model" >> "$Q/started/$n.meta"   # which Gemini model a 429 belongs to (agy_limited)
      ( cd "$REPO" && nohup python3 "$OPS_STATE/argon_task_neon.py" --worktree "$wt" --brief "$Q/started/$n.brief" \
          --model "$model" --effort "${model##*-}" ${adddir:+--add-dir "$adddir"} --log "$L/q-$n.log" > "$L/q-$n.nohup" 2>&1 & echo $! > "$L/q-$n.pid" )
      log "started $lbl #$tot $n ($model, base $base)"
    fi
  else
    wt_failed "$next" "$n"
  fi
}

# script_sum <file>: a content hash for the self-update check.
script_sum() { cksum < "$1" 2>/dev/null | awk '{print $1 "-" $2}'; }
# lane_reexec: replace this process with the new script; the lanes run in their own nohup processes and are never touched.
lane_reexec() { exec /bin/bash "$LANE_SELF" "$MAX"; }
# lane_self_check: re-exec when the script file changed since this process loaded it (PO 2026-11-26: a shipped runner change
# takes effect without a person restarting the runner).
lane_self_check() {
  [ -n "${LANE_SELF:-}" ] && [ -n "${LANE_SELF_SUM:-}" ] || return 0
  [ "$(script_sum "$LANE_SELF")" = "$LANE_SELF_SUM" ] && return 0
  log "lane-runner.sh changed on disk -> re-executing (running lanes keep running)"; lane_reexec
}

lane_main() {
  set -u
  MAX=${1:-3}
  LANE_SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}"); LANE_SELF_SUM=$(script_sum "$LANE_SELF")
  mkdir -p "$Q/started" "$Q/done" "$Q/hold" "$L"
  while true; do
    lane_self_check
    finish_pass
    pipeline_state_tick
    # PAUSED: no new lane starts (2026-11-20: agy quota exhausted and headless claude auth expired drained the queue).
    if [ -e "$Q/PAUSED" ]; then sleep 60; continue; fi
    # PAUSED_UNTIL: a usage limit (class 15) pauses lane starts until the reset time it named.
    # A Claude limit does not hold the Codex lanes.
    if usage_paused; then start_next_lane codex-only; sleep 60; continue; fi
    # An EMPTY ENGINE_CLAUDE is the runner's own quota switch (a person's switch carries a reason line): agy quotas reset
    # within minutes ("Resets in 10m"), so after NEXUS_AGY_QUOTA_BACKOFF_S (default 20 min) agy takes lanes again.
    if [ -e "$Q/ENGINE_CLAUDE" ] && [ ! -s "$Q/ENGINE_CLAUDE" ] \
       && [ $(( $(date +%s) - $(file_mtime "$Q/ENGINE_CLAUDE") )) -gt "${NEXUS_AGY_QUOTA_BACKOFF_S:-1200}" ]; then
      rm -f "$Q/ENGINE_CLAUDE"; log "agy quota back-off over -> agy takes lanes again"
    fi
    maybe_refill
    start_next_lane
    sleep 60
  done
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then lane_main "$@"; fi
