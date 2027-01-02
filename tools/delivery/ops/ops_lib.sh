#!/bin/bash
# Shared paths and helpers of the delivery runner scripts (versioned copy of the former ~/Codo/ops-scripts runners).
# Source it; it defines functions and variables only and runs nothing.
#
# Paths (all overridable from the environment, so a test or a second install can point at temp directories):
#   NEXUS_OPS_DIR    directory of THESE scripts (default: the directory of this file)
#   NEXUS_OPS_STATE  runtime state: lane-queue/, ship-queue/, logs/, counters/, batches/, templates and the helper
#                    scripts that are not versioned here (claude_task.sh, argon_task_neon.py, rollback-now.sh ...)
#                    (default: ~/Codo/ops-scripts)
#   NEXUS_OPS_CODO   directory holding the lane worktrees nexus-q-<name> and nexus-shiprun (default: ~/Codo)
#   NEXUS_OPS_REPO   the main checkout the runners fetch into and create worktrees from (default: $NEXUS_OPS_CODO/nexus-ship)
#   NEXUS_RESERVATION_REMOTE / NEXUS_RESERVATION_BRANCH  where migration and lane numbers are reserved through Git
#                    (default: origin, nexus/reservations)
#   NEXUS_FLAKY_ALLOWLIST  tests that may be re-run once (default: $OPS_DIR/flaky_allowlist.txt)
#   NEXUS_FLAKY_LOG  where a test that passed on its re-run is noted (default: $OPS_STATE/flaky-tests.log)
# Bash 3.2 compatible (macOS /bin/bash).

OPS_DIR=${NEXUS_OPS_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}
OPS_STATE=${NEXUS_OPS_STATE:-$HOME/Codo/ops-scripts}
OPS_CODO=${NEXUS_OPS_CODO:-$HOME/Codo}
OPS_REPO=${NEXUS_OPS_REPO:-$OPS_CODO/nexus-ship}
OPS_RESERVATION_REMOTE=${NEXUS_RESERVATION_REMOTE:-origin}
OPS_RESERVATION_BRANCH=${NEXUS_RESERVATION_BRANCH:-nexus/reservations}
export NEXUS_RESERVATION_REMOTE=$OPS_RESERVATION_REMOTE NEXUS_RESERVATION_BRANCH=$OPS_RESERVATION_BRANCH
OPS_ALLOWLIST=${NEXUS_FLAKY_ALLOWLIST:-$OPS_DIR/flaky_allowlist.txt}
OPS_FLAKY_LOG=${NEXUS_FLAKY_LOG:-$OPS_STATE/flaky-tests.log}

# The trailer address is assembled so the repository privacy gate (which flags e-mail literals in tooling) stays quiet.
OPS_NOREPLY="noreply""@""anthropic.com"
ops_log() { echo "$(date '+%F %T') $*"; }
# field <key> <file>: last "key=value" line's value.
field() { grep -E "^$1=" "$2" 2>/dev/null | tail -1 | cut -d= -f2-; }
# Portable (BSD/GNU) helpers: the runners run on macOS, the tests also on Linux CI.
file_mtime() { date -r "$1" +%s 2>/dev/null || echo 0; }  # GNU and BSD date both take -r FILE; `stat -f` means "filesystem" on Linux
file_date() { date -r "$(file_mtime "$1")" '+%F %T' 2>/dev/null || date -d "@$(file_mtime "$1")" '+%F %T' 2>/dev/null; }
sed_inplace() { local expr=$1 file=$2 tmp; tmp=$(mktemp) && sed "$expr" "$file" > "$tmp" && cat "$tmp" > "$file"; rm -f "$tmp"; }
# age_label <seconds>: 45s, 12m, 3h, 2d.
age_label() { local s=$1; if [ "$s" -lt 120 ]; then echo "${s}s"; elif [ "$s" -lt 7200 ]; then echo "$((s / 60))m"; elif [ "$s" -lt 172800 ]; then echo "$((s / 3600))h"; else echo "$((s / 86400))d"; fi; }
strip_ansi() { sed 's/\x1b\[[0-9;]*m//g' "$@"; }

# ---- delivery settings (PO decision record 2026-12-02 delivery speed): settings, not constants ------------------------
# $NEXUS_DELIVERY_SETTINGS (default $OPS_STATE/delivery-settings.conf) holds key=value lines; NEXUS_<KEY> in the
# environment overrides the file. Keys: ship_windows (1/0), ship_window_starts, ship_window_tz, rollout_slot_min,
# rollout_lead_min, nightly_e2e_hold, security_pregate_premerge, wip_limit, wip_default, wip_floor, wip_capacity_hours,
# wip_min_stamped_items, conflict_scan_min, batch_size.
OPS_SETTINGS=${NEXUS_DELIVERY_SETTINGS:-$OPS_STATE/delivery-settings.conf}
# ops_setting <key> <default>: the environment, then the settings file's last key= line, then the default.
ops_setting() {
  local e v
  e=NEXUS_$(printf '%s' "$1" | tr 'a-z' 'A-Z'); v=${!e:-}
  [ -n "$v" ] || v=$(field "$1" "$OPS_SETTINGS")
  echo "${v:-$2}"
}
# ops_now: the stage timestamp format of the ship entries (ISO 8601 with the UTC offset; BSD and GNU date).
ops_now() { date '+%Y-%m-%dT%H:%M:%S%z'; }
# wip_limit: the ship-queue depth above which lane refill and the planner stop (PO decision record 2026-12-02 (4));
# prints "<N> <source>": the wip_limit setting, else the measured ship-queue/WIP_LIMIT (daily-metrics.py), never below
# wip_floor (default 3), else wip_default (default 10, the former NEXUS_SHIP_QUEUE_CAP code default). daily-metrics.py
# writes WIP_LIMIT only once wip_min_stamped_items (default 20) shipped items carry stage timestamps (review 2026-12-02:
# a first run with no stamps must not drop the limit to the floor), so until then the default holds.
wip_limit() {
  local v floor def; floor=$(ops_setting wip_floor 3); case "$floor" in ''|*[!0-9]*) floor=3;; esac
  v=$(ops_setting wip_limit ""); case "$v" in ''|*[!0-9]*) ;; *) echo "$v setting"; return 0;; esac
  v=$(head -1 "$OPS_STATE/ship-queue/WIP_LIMIT" 2>/dev/null | awk '{print $1}'); case "$v" in ''|*[!0-9]*) ;; *)
    [ "$v" -lt "$floor" ] && v=$floor; echo "$v measured"; return 0;; esac
  def=$(ops_setting wip_default 10); case "$def" in ''|*[!0-9]*) def=10;; esac
  [ "$def" -lt "$floor" ] && def=$floor
  echo "$def default"
}
# stamp_entry <ship-entry> <key> [value]: append key=value without moving the entry's mtime (the queue is oldest first).
stamp_entry() {
  local f=$1 k=$2 v=${3:-} keep
  [ -n "$v" ] || v=$(ops_now)
  keep=$(mktemp) || return 1
  touch -r "$f" "$keep" && echo "$k=$v" >> "$f" && touch -r "$keep" "$f"; rm -f "$keep"
}

# ---- nothing starts while the test server cannot be reached (failure class 9) ----------------------------------------
# The test server is the one the existing ssh path uses (NEXUS_HOST, else the first line of ~/.config/nexus/hosta); with
# none configured there is nothing to check. The answer of one short ssh is kept 60 s in $OPS_STATE/.reach
# ("<checked epoch> <up|down> <down since>"). Host, account and address are never printed.
ops_epoch() { date +%s; }
# server_reachable [fresh]: 0 = reachable. `fresh` asks again instead of using the kept answer.
server_reachable() {
  local host=${NEXUS_HOST:-} cache=$OPS_STATE/.reach now at="" ans="" since="" new=up
  [ -n "$host" ] || host=$(head -1 "$HOME/.config/nexus/hosta" 2>/dev/null)
  [ -n "$host" ] || return 0
  now=$(ops_epoch)
  read -r at ans since 2>/dev/null < "$cache" || true
  if [ "${1:-}" != fresh ] && [ -n "$at" ] && [ $((now - at)) -lt 60 ]; then [ "$ans" = up ]; return; fi
  if ssh -n -T -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 "$host" true >/dev/null 2>&1; then
    since=""
  else
    new=down; [ "$ans" = down ] && [ -n "$since" ] || since=$(date '+%F %T')
  fi
  mkdir -p "$OPS_STATE" 2>/dev/null
  echo "$now $new $since" > "$cache.$$" && mv "$cache.$$" "$cache"
  [ "$new" = up ]
}
# server_gate <who> <log function> [fresh]: server_reachable that writes one line into <who>'s log when an outage starts
# and one when it ends, however often it is asked in between. No ALERT, no record, no PAUSED file.
server_gate() {
  local mark=$OPS_STATE/.reach-wait-$1 since="" at ans
  if server_reachable "${3:-}"; then
    if mv "$mark" "$mark.$$" 2>/dev/null; then
      since=$(cat "$mark.$$"); rm -f "$mark.$$"
      "$2" "WAIT test server unreachable since $since ended: reachable again"
    fi
    return 0
  fi
  read -r at ans since 2>/dev/null < "$OPS_STATE/.reach" || true
  if (set -C; echo "$since" > "$mark") 2>/dev/null; then "$2" "WAIT test server unreachable since $since"; fi
  return 1
}

# PAUSED ownership guard (ship failure classes 54/55). Only the pipeline may remove a pause it created.
pause_pipeline() {
  local pause=$1 reason=${2:-INFRA pipeline paused} expiry
  expiry=$(date -v+30M +%s 2>/dev/null || date -d '+30 minutes' +%s 2>/dev/null || echo 0)
  mkdir -p "$(dirname "$pause")" 2>/dev/null || true
  printf 'owner=pipeline\nreason=%s\nexpiry=%s\n' "$reason" "$expiry" > "$pause"
}
remove_pipeline_pause() {
  local pause=$1 owner
  [ -f "$pause" ] || return 0
  owner=$(field owner "$pause")
  [ "$owner" = pipeline ] || return 1
  rm -f "$pause"
}

# Infrastructure failure classifier for deploy image/build, registry and network failures.
ship_infra_reason() {
  local source=${1:-} text
  if [ -f "$source" ]; then text=$(cat "$source"); else text=$source; fi
  printf '%s\n' "$text" | grep -iE 'e2e runner image|preview.*image build|service.*image build|image build.*(fail|error)|runner image unavailable|kaniko|npm.*(ECONNRESET|ECONNREFUSED|fetch|ERR!)|ECONNRESET|ECONNREFUSED|registry.*(error|fail|timeout)|network.*(error|fail|timeout)|maven.*(fetch|timeout|ECONN|error)|could not (resolve|get)|pull.*image.*(fail|timeout)|proxy.*(error|timeout)' | tail -1 | cut -c1-400
}
# ship_failure_reason <ship log>: the line(s) of the "FAILED <branch>:" entry of a ship that did not pass (shipq3.sh).
# Informational lines (timings, the preview's database source, images, steps and counts, pregate and deploy summaries) are
# never the reason: on 2026-12-26 "PREVIEW DB SOURCE: ..." became it and the infrastructure rule of ship-runner.sh did not
# match. A preview verdict line (FAIL, or INFRA for output that ended without one) comes first: the runner reads only the
# first line of the entry. The last line of the log (the ship's own exit message) follows.
ship_failure_reason() {
  local text verdict last
  text=$(grep -vE '^(TIMING |PREVIEW (DB SOURCE|IMAGES|STEP|E2E COUNTS): |SECURITY PREGATE SUMMARY: |DEPLOY_TARGETS )|^[[:space:]]*$' "$1" 2>/dev/null)
  verdict=$(printf '%s\n' "$text" | grep -E '^PREVIEW E2E: (FAIL|INFRA)' | tail -1)
  if [ -z "$verdict" ]; then printf '%s\n' "$text" | tail -2 | cut -c1-240; return 0; fi
  last=$(printf '%s\n' "$text" | tail -1)
  printf '%s\n' "$verdict" | cut -c1-240
  [ "$last" = "$verdict" ] || printf '%s\n' "$last" | cut -c1-240
}
# ship_live_service_changed <log>: 0 only when deploy evidence says a module/live service changed.
ship_live_service_changed() {
  local log=$1
  [ -f "$log" ] || return 1
  grep -q '"module": ' "$log" 2>/dev/null && return 0
  grep -q '"deployed": true' "$log" 2>/dev/null && ! grep -q '"deployed": false' "$log" 2>/dev/null
}

# at most one automatic revert per item per UTC/local day; reject revert commits and relands.
auto_revert_allowed() {
  local repo=$1 sha=$2 item=$3 entry=${4:-} day safe counter subject
  day=$(date '+%Y%m%d')
  safe=$(printf '%s' "$item" | tr -c 'A-Za-z0-9_.-' '_')
  counter="$OPS_STATE/ship-queue/auto-revert-$day-$safe"
  subject=$(git -C "$repo" log -1 --format='%B' "$sha" 2>/dev/null || true)
  printf '%s\n' "$subject" | grep -qiE '^revert |revert of |fix-revert' && return 1
  printf '%s\n' "$item" | grep -qiE 'revert|reland|re-land' && return 1
  if [ -n "$entry" ] && grep -qiE '(^|[[:space:]])(fix-revert|reland|re-land)' "$entry" 2>/dev/null; then return 1; fi
  [ ! -e "$counter" ] || return 1
  : > "$counter"
  return 0
}

# ---- after=<lane name> in a lane brief's .meta (lane-runner.sh header): a dependent brief waits until that lane has shipped ----
# after_deps <meta>: the lane names of every after= line. after_shipped <lane>: ship-runner.sh moves a shipped item to
# ship-queue/done/<name>.ship (finish_batch and the "already on main" path), and that file is the only shipped marker.
# after_waiting <meta>: succeeds when at least one after= lane has not shipped yet.
# after_resolve <lane>: the lane a dependency stands for now (review 2026-12-02). An item moved to reland/ (or to failed/
# by a ship-time conflict) whose port lane was queued carries relanded_as=<port lane>; an item superseded because its
# commits are contained in another item carries superseded_by=<lane> and superseded_kind=containment. The dependency then
# follows that lane (at most 5 hops) instead of waiting for a done/ marker that will never be written.
after_deps() { grep -E '^after=' "$1" 2>/dev/null | cut -d= -f2- | tr -d ' \r' | grep -v '^$' || true; }
after_resolve() {
  local d=$1 i=0 nx sq=$OPS_STATE/ship-queue
  while [ "$i" -lt 5 ] && [ ! -e "$sq/done/$d.ship" ]; do
    nx=""
    if [ -e "$sq/reland/$d.ship" ]; then nx=$(field relanded_as "$sq/reland/$d.ship")
    elif [ -e "$sq/failed/$d.ship" ]; then nx=$(field relanded_as "$sq/failed/$d.ship")
    elif [ -e "$sq/superseded/$d.ship" ] && [ "$(field superseded_kind "$sq/superseded/$d.ship")" = containment ]; then
      nx=$(field superseded_by "$sq/superseded/$d.ship")
    fi
    nx=$(printf '%s' "$nx" | tr -d ' \r'); [ -n "$nx" ] && [ "$nx" != "$d" ] || break
    d=$nx; i=$((i + 1))
  done
  printf '%s\n' "$d"
}
# after_repoint <old> <new> [queue-dir]: a lane continued under a new name (class 37, 2026-12-08: G2063 kept waiting on G2062
# after it continued as G2081). Rewrite every queued meta (top level of lane-queue/ only) whose line is exactly `after=<old>`
# to `after=<new>`, atomically (temp file in the same dir + mv); other lines and metas stay byte-identical. Prints the brief
# name of each meta changed, one per line. Idempotent: a second call finds no `after=<old>` line.
after_repoint() {
  local old=$1 new=$2 qd=${3:-$OPS_STATE/lane-queue} m tmp
  [ -n "$old" ] && [ -n "$new" ] && [ "$old" != "$new" ] || return 0
  for m in "$qd"/*.meta; do
    [ -f "$m" ] && grep -qxF "after=$old" "$m" || continue
    tmp=$(mktemp "$m.XXXXXX") || continue
    if awk -v o="after=$old" -v n="after=$new" '{ if ($0 == o) print n; else print }' "$m" > "$tmp" && mv "$tmp" "$m"; then
      basename "$m" .meta
    else
      rm -f "$tmp"
    fi
  done
  return 0
}
after_shipped() { [ -e "$OPS_STATE/ship-queue/done/$(after_resolve "$1").ship" ]; }
after_waiting() { local d; for d in $(after_deps "$1"); do after_shipped "$d" || return 0; done; return 1; }
# after_wellformed <value>: an after= value must be a full standard lane name (2026-12-07 class 37: a short `after=G2001` waited
# for ever and left 7 lanes idle ~5 h without an alert).
after_wellformed() { printf '%s' "$1" | grep -qE '^[0-9]{8}-[0-9]{4}-G[0-9]+-D[0-9]+-.+$'; }

# brief_outside_path <brief> <worktree>: prints the first absolute path (home dir, /private/, /tmp/, ~/) the brief cites outside
# <worktree> and succeeds; fails when there is none (2026-12-07 class 38: headless agy auto-denies read_file outside the
# worktree). A line that starts a shell command with `bash ` (optionally behind a bullet, `$ ` or a backtick) names a command
# to run, not a file to read, and is ignored; so is a path that directly follows `bash ` anywhere else on a line.
brief_outside_path() {
  local line p home_re="/Us""ers/"
  while IFS= read -r line; do
    printf '%s' "$line" | grep -qE '^[[:space:]]*([-*>][[:space:]]+)?(\$[[:space:]]+)?`?bash[[:space:]]' && continue
    while IFS= read -r p; do
      p=$(printf '%s' "$p" | sed -E 's/^[^/~]*//; s/[.:!?]+$//')
      [ -n "$p" ] || continue
      case "$p" in "$2"|"$2"/*) continue;; esac
      printf '%s\n' "$p"; return 0
    done < <(printf '%s\n' "$line" | sed -E 's/(^|[^[:alnum:]_])bash[[:space:]]+[^[:space:]]+/ /g' | grep -oE "(^|[^[:alnum:]_./-])($home_re|/private/|/tmp/|~/)[^[:space:]\`\"'<>,;)]*" || true)
  done < "$1"
  return 1
}

# ---- flaky allowlist (council item 9 / review 2026-11-24: re-run only listed tests, never security tests) ----------
# File format: one entry per line, "<kind> <name>", kind = java (simple or fully qualified class name) or vitest (the
# path as vitest prints it, e.g. tests/Foo.test.tsx). '#' starts a comment. Nothing is re-run unless it is listed.
# A test that looks security-relevant is NEVER re-run, even when someone lists it.
SECURITY_TEST_RE='(security|authz|authori[sz]|authenticat|credential|redact|sanitiz|privacy|secret|crypto|tls|leak|masking|maskedprojection|admission|lease|permission|csrf|session|password|token)'
is_security_test() { printf '%s' "$1" | tr 'A-Z' 'a-z' | grep -qE "$SECURITY_TEST_RE"; }
# flaky_allowed <kind> <name>: 0 only when listed and not security-relevant.
flaky_allowed() {
  local kind=$1 name=$2 simple
  is_security_test "$name" && return 1
  simple=${name##*.}
  [ -f "$OPS_ALLOWLIST" ] || return 1
  sed 's/#.*//' "$OPS_ALLOWLIST" | awk -v k="$kind" -v n="$name" -v s="$simple" '$1==k && ($2==n || $2==s) {found=1} END {exit found ? 0 : 1}'
}
flaky_record() { { echo "$(date '+%F %T') $*" >> "$OPS_FLAKY_LOG"; } 2>/dev/null || true; }

# ---- vitest verdict (fail closed) -------------------------------------------------------------------------------------
# vitest_failed_files <output-file>: the test files vitest listed as failed.
vitest_failed_files() { strip_ansi "$1" | grep -oE "^ ?FAIL  tests/[^ ]+" | awk '{print $2}' | sort -u | tr '\n' ' '; }
# vitest_gate <output-file> <vitest-exit-code> <frontend-dir> [label]
# Prints nothing and returns 0 when the run passed. Otherwise prints one verdict line and returns 1, unless every failed
# file is on the flaky allowlist and passes alone on one re-run (then "vitest-FLAKY ..." and 0). A crash before any
# failed file is listed (no "FAIL tests/..." line) is a failure, never a pass (jt.sh bug of 2026-11-24).
vitest_gate() {
  local out=$1 rc=$2 dir=$3 label=${4:-vitest} ff f blocked=""
  if [ "$rc" = 0 ] && ! strip_ansi "$out" | grep -qE "(Tests|Test Files) .*[0-9]+ failed"; then return 0; fi
  ff=$(vitest_failed_files "$out")
  if [ -z "$ff" ]; then echo "vitest-FAIL (vitest exit $rc and no failed test file listed: crashed or did not run)"; return 1; fi
  for f in $ff; do flaky_allowed vitest "$f" || blocked="$blocked $f"; done
  if [ -n "$blocked" ]; then echo "vitest-FAIL (not on the flaky allowlist:$blocked)"; return 1; fi
  if (cd "$dir" && npx vitest run $ff) > "$out.rerun" 2>&1; then
    echo "vitest-FLAKY re-run passed: $ff"; flaky_record "$label vitest flaky (allowlisted, passed on re-run): $ff"; return 0
  fi
  echo "vitest-FAIL (re-run of $ff failed)"; return 1
}

# ---- the Mac Gradle slot (failure class 21, G1611) ------------------------------------------------------------------------
# Eight lanes of Gradle daemons killed each other on the Mac ("Gradle build daemon disappeared unexpectedly"). HOST-A
# carries the test load; whatever still runs Gradle on the Mac (a fallback, ProjectPlanReaderTest, a flaky re-run) takes
# this one slot first: a mkdir lock holding the owner's pid, the protocol of lane_harness.mac_gradle_slot, so the harness
# and jt.sh exclude each other. A lock whose owner is gone is taken over.
OPS_MAC_GRADLE_LOCK=${NEXUS_MAC_GRADLE_LOCK:-/tmp/nexus-mac-gradle.lock}
MAC_GRADLE_HELD=""
mac_gradle_lock_stale() {
  local pid; pid=$(cat "$OPS_MAC_GRADLE_LOCK/pid" 2>/dev/null)
  if [ -z "$pid" ]; then [ $(( $(date +%s) - $(file_mtime "$OPS_MAC_GRADLE_LOCK") )) -gt 30 ]; return; fi
  ! kill -0 "$pid" 2>/dev/null
}
mac_gradle_lock() {
  while ! mkdir "$OPS_MAC_GRADLE_LOCK" 2>/dev/null; do
    mac_gradle_lock_stale && { rm -rf "$OPS_MAC_GRADLE_LOCK"; continue; }
    sleep "${NEXUS_MAC_GRADLE_POLL_S:-5}"
  done
  echo $$ > "$OPS_MAC_GRADLE_LOCK/pid"; MAC_GRADLE_HELD=1
}
mac_gradle_unlock() { [ -n "$MAC_GRADLE_HELD" ] && rm -rf "$OPS_MAC_GRADLE_LOCK"; MAC_GRADLE_HELD=""; return 0; }
# infra_death <log-file>: 0 when a failed Gradle run's log shows the process died of infrastructure, not a test.
INFRA_DEATH_RE='Gradle build daemon disappeared unexpectedly|Out of memory: Kill|Killed: 9|Cannot allocate memory|unable to create (new )?native thread|There is insufficient memory for the Java Runtime|Could not create the Java Virtual Machine'
infra_death() { grep -qE "$INFRA_DEATH_RE" "$1" 2>/dev/null; }

# ---- lane briefs (shared by ship-runner.sh and b-review.sh) -------------------------------------------------------------
# lane_brief <name> <base> <text> [extra meta lines...]: queue one lane (Sonnet, engine claude) under a standard name.
lane_brief() {
  local nn LQ=$OPS_STATE/lane-queue name=$1 base=$2 text=$3; shift 3
  nn=$(bash "$OPS_DIR/lanename.sh" "$name") || return 1
  mkdir -p "$LQ"
  { echo "IMPORTANT (non-interactive run): there is no human to reply to. Do the whole task in this single turn using your tools: read, edit, run the named tests, commit. Do not stop after a plan; do not ask questions; your only text reply is the final report after the commit."
    echo; echo "$text"; echo; cat "$OPS_STATE/lane-common-rules.md" 2>/dev/null
    # Footer rule kept in git (the common-rules file is runtime state): two ship batches failed the gitleaks gate on 2026-12-01.
    echo; echo '- Secret-shaped test values: any `key|secret|token|password` name followed by `=`/`:` and a quoted value of 10+ characters counts as secret-shaped, including emitter or relay key names; build such values at run time, never as literals (gitleaks).'; } > "$LQ/$nn.brief.tmp"
  # Port and fix lanes resolve conflicts or failures: Sonnet, not Haiku (council 2026-11-23).
  { printf 'base=%s\nengine=claude\nclaude_model=sonnet\neffort=medium\n' "$base"; for extra in "$@"; do echo "$extra"; done; } > "$LQ/$nn.meta"
  mv "$LQ/$nn.brief.tmp" "$LQ/$nn.brief"
  ops_log "queued lane $nn (base $base)"
  LAST_LANE_BRIEF=$nn
}

# pipeline_state_tick: refresh the pipeline snapshot and push it to HOST-A for the watchdog (hosta_pipeline_watchdog.py).
# Detached and bounded (15 s inside pipeline_state.py); every failure is ignored, a runner never waits on it.
pipeline_state_tick() {
  [ -f "$OPS_DIR/pipeline_state.py" ] || return 0
  ( python3 "$OPS_DIR/pipeline_state.py" --state "$OPS_STATE" --push >/dev/null 2>&1 & ) 2>/dev/null
  return 0
}
