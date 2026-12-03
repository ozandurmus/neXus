#!/bin/bash
# Main-green gate (PO 2026-11-24 "Go"): after every change of origin/main, run the fast checks on main itself
# (project-state tools tests, frontend unit tests, tsc). Red main -> ship-queue/MAIN_RED: ship-runner then ships only
# items marked mainfix=1 (the fix for main), so nothing else lands on a broken main. Green again -> MAIN_RED removed.
# Review 2026-11-24: a failed vitest file is re-run alone ONLY when it is on flaky_allowlist.txt (never a security test);
# a vitest crash that lists no failed file is RED, not "flaky" (vitest_gate in ops_lib.sh).
# Module map step 1 (PO 2026-12-02, safeguard c): the ship's pretest runs only the scoped Java tests of a narrow diff
# (pretest_scope.py, ui2/MODULE_MAP.yaml), so main-green runs the FULL Java suite (every module but integration-tests,
# jt_java_results.py: only allowlisted flaky tests are re-run) on every new main as well. A red main writes MAIN_RED (the
# ship runner then ships only mainfix=1 items) and an ALERT line into ship-runner.log.
# Nightly full regression (safeguard d): once a day at or after nightly_regression_at (delivery setting, default 03:30)
# the same checks run on main WITH :integration-tests:test against nightly_jdbc_url (default the local PostgreSQL 16);
# "NIGHTLY GREEN <sha>" or "ALERT NIGHTLY RED <sha>: <checks>" goes to ship-runner.log. It reports; it does not set
# MAIN_RED (the per-merge run above owns that). NEXUS_MAIN_GREEN_JAVA=0 skips the Java suite (tests only).
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
REPO=$OPS_REPO; SQ=$OPS_STATE/ship-queue; LOG=$OPS_STATE/logs/main-green.log
WT=${NEXUS_MAIN_GREEN_WT:-$OPS_CODO/wt-main-green}; STATE=$OPS_STATE/counters/main-green.last
NIGHTLY_STATE=$OPS_STATE/counters/nightly-regression.last
RUNNER_LOG=$OPS_STATE/logs/ship-runner.log
MG_TMP=${NEXUS_MAIN_GREEN_TMP:-/tmp}
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }
runner_log() { echo "$(date '+%F %T') $*" >> "$RUNNER_LOG"; }

# mg_java <worktree> <output> [integration]: the full Java suite; 0 = green (jt_java_results.py "failures 0", no
# compile failure). Without "integration" the :integration-tests:test task is excluded (it needs a database).
mg_java() {
  local wt=$1 out=$2 rc res
  ( cd "$wt/ui2" || exit 1
    find . -path '*/build/test-results/test/*.xml' -delete 2>/dev/null
    if [ "${3:-}" = integration ]; then "${NEXUS_GRADLE:-./gradlew}" --no-daemon test --continue -q
    else "${NEXUS_GRADLE:-./gradlew}" --no-daemon test --continue -q -x :integration-tests:test; fi ) > "$out" 2>&1
  rc=$?
  res=$(python3 "$OPS_DIR/jt_java_results.py" "$wt/ui2" "$rc" 2>&1)
  printf '%s\n' "$res" >> "$out"
  printf '%s\n' "$res" | grep -q "failures 0" && ! grep -qE "Execution failed for task .:[a-z-]+:compile(Test)?Java" "$out"
}

# mg_check_sha <sha> [integration]: run the checks on the worktree already at <sha>; prints the failed check names
# (empty = green).
mg_check_sha() {
  local sha=$1 fails="" vrc verdict
  ( cd "$WT" && python3 -m pytest -q -p no:cacheprovider tools/tests/test_live_project_governance.py tools/tests/test_project_files_budget.py \
      tools/tests/test_cold_start_budget.py && python3 tools/delivery/build_history_index.py --check && python3 tools/delivery/project_queue.py check ) \
      > "$MG_TMP/main-green-tools.log" 2>&1 || fails="$fails tools"
  ( cd "$WT/ui2/frontend" && npx tsc --noEmit -p . ) > "$MG_TMP/main-green-tsc.log" 2>&1 || fails="$fails tsc"
  ( cd "$WT/ui2/frontend" && npx vitest run --reporter=dot ) > "$MG_TMP/main-green-vitest.log" 2>&1; vrc=$?
  verdict=$(vitest_gate "$MG_TMP/main-green-vitest.log" "$vrc" "$WT/ui2/frontend" "main ${sha:0:8}")
  case "$verdict" in
    vitest-FLAKY*) log "FLAKY ${sha:0:8}: ${verdict#*: }";;
    vitest-FAIL*) fails="$fails vitest"; log "vitest ${sha:0:8}: $verdict";;
  esac
  if [ "${NEXUS_MAIN_GREEN_JAVA:-1}" = 1 ]; then
    mg_java "$WT" "$MG_TMP/main-green-java.log" "${2:-}" || fails="$fails java"
  fi
  echo "$fails"
}

# mg_checkout <sha>: the main-green worktree at <sha>, clean, with the frontend dependencies linked.
mg_checkout() {
  [ -d "$WT" ] || git -C "$REPO" worktree add -q --detach "$WT" "$1"
  git -C "$WT" checkout -q --detach "$1" && git -C "$WT" clean -qfdx -e ui2/frontend/node_modules >/dev/null
  [ -e "$WT/ui2/frontend/node_modules" ] || ln -s "$REPO/ui2/frontend/node_modules" "$WT/ui2/frontend/node_modules"
}

# mg_first_failures: the first failing lines of the last run (test names only, no output values).
mg_first_failures() { grep -hE "^ FAIL |^FAILED |^FAIL |error TS" "$MG_TMP"/main-green-*.log 2>/dev/null | head -3 | cut -c1-200 | tr '\n' ';'; }

mg_once() {
  local sha fails first
  # Own ref, no origin/main update: a concurrent ship fetch must never see "cannot lock ref" (375, 2026-11-24).
  git -C "$REPO" fetch -q --refmap= origin +refs/heads/main:refs/main-green/main 2>/dev/null
  sha=$(git -C "$REPO" rev-parse refs/main-green/main 2>/dev/null)
  if [ -n "$sha" ] && [ "$sha" != "$(cat "$STATE" 2>/dev/null)" ]; then
    mg_checkout "$sha"
    fails=$(mg_check_sha "$sha")
    mkdir -p "$(dirname "$STATE")"; echo "$sha" > "$STATE"
    if [ -n "$fails" ]; then
      first=$(mg_first_failures)
      log "RED ${sha:0:8}:$fails | $first"
      runner_log "ALERT MAIN RED ${sha:0:8}:$fails (main-green full suite; only mainfix=1 items ship until main is green)"
      [ -e "$SQ/MAIN_RED" ] || log "MAIN_RED set: ship-runner ships only mainfix=1 items"; echo "${sha:0:8}:$fails" > "$SQ/MAIN_RED"
    elif grep -q "^${sha:0:8}: deploy-security-gate" "$SQ/MAIN_RED" 2>/dev/null; then
      # ship-runner.sh set MAIN_RED because the deploy gate blocked this very commit after its merge: these checks do not
      # run that gate, so their green does not clear it; the next commit on main (the fix or the revert) does.
      log "GREEN ${sha:0:8} (checks); MAIN_RED kept: the deploy security gate failed on this commit"
    else
      log "GREEN ${sha:0:8}"
      [ -e "$SQ/MAIN_RED" ] && { rm -f "$SQ/MAIN_RED"; log "MAIN_RED cleared"; }
    fi
  fi
}

# mg_nightly_due: 0 once a day, at or after nightly_regression_at (HH:MM, local time).
mg_nightly_due() {
  local at
  at=$(ops_setting nightly_regression_at 03:30)
  case "$at" in [0-2][0-9]:[0-5][0-9]) ;; *) at=03:30;; esac
  [ "$(cat "$NIGHTLY_STATE" 2>/dev/null)" != "$(date +%F)" ] && [ ! "$(date +%H:%M)" \< "$at" ]
}

# mg_nightly: the full regression on the current main, integration tests included; reports to ship-runner.log.
mg_nightly() {
  local sha fails url hp
  git -C "$REPO" fetch -q --refmap= origin +refs/heads/main:refs/main-green/main 2>/dev/null
  sha=$(git -C "$REPO" rev-parse refs/main-green/main 2>/dev/null)
  mkdir -p "$(dirname "$NIGHTLY_STATE")"; date +%F > "$NIGHTLY_STATE"   # once a day, even if this run dies midway
  if [ -z "$sha" ]; then runner_log "ALERT NIGHTLY NOT RUN: main unreadable"; return 0; fi
  mg_checkout "$sha"
  url=$(ops_setting nightly_jdbc_url 'jdbc:postgresql://127.0.0.1:54329/postgres?user=postgres')
  hp=$(printf '%s' "$url" | sed -n 's|^jdbc:postgresql://\([^/?]*\).*|\1|p')
  if python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()' "${hp%:*}" "${hp##*:}" 2>/dev/null; then
    fails=$(UI2_TEST_JDBC_URL="$url" mg_check_sha "$sha" integration)
  else
    fails="$(mg_check_sha "$sha") integration-database-unreachable"
  fi
  if [ -z "$fails" ]; then
    log "NIGHTLY GREEN ${sha:0:8}"
    runner_log "NIGHTLY GREEN ${sha:0:8}: full regression (Java with integration tests, vitest, tsc, project-state tools)"
  else
    log "NIGHTLY RED ${sha:0:8}:$fails | $(mg_first_failures)"
    runner_log "ALERT NIGHTLY RED ${sha:0:8}:$fails (full regression with integration tests; see logs/main-green.log)"
  fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  mkdir -p "$(dirname "$LOG")" "$SQ"
  while true; do mg_once; mg_nightly_due && mg_nightly; sleep 120; done
fi
