#!/bin/bash
# Full Java + frontend test in a given worktree; prints totals and failures.
# Usage: jt.sh <worktree> [scope-json] [base-ref]
#   scope-json  from tools/delivery/pretest_scope.py; empty or "full" runs everything
#   base-ref    the ref the ship fetched main into (refs/shipq/<log>); the diff for the project/ check is taken against
#               THIS ref, never against origin/main, which can be stale (2026-11-24 review: ProjectPlanReaderTest was
#               skipped). No base ref (or an unknown one) = the check runs: fail closed.
# Class 21 (G1611): the Java and vitest run goes to the HOST-A test pod by default (jt_hosta.py, the lane harness's own
# carrier; D20261202-13 ran this on the Mac for 75 minutes beside eight lanes); NEXUS_JT_CARRIER=mac is the deliberate,
# person-set Mac run and the only way tests run on the Mac.
# The type check (tsc, PO 2026-12-03) is a phase of that same pod run; the Mac runs it only on the Mac path below.
# Class 53 (2026-12-11: no check of any kind on the PO's Mac): the pretest's tooling TESTS (the project-state, size-budget
# and cold-start budget pytest files) are the pod's governance phase of the same run; only the two static index checks
# (build_history_index.py --check, project_queue.py check: scripts, not tests) run here. A phase the pod did not answer is
# a FAIL line from jt_hosta.py, never a Mac run; the pytest line below runs only on the NEXUS_JT_CARRIER=mac path.
# The Mac fallback is gone (PO 2026-12-09): an unreachable HOST-A, a stale image or a second infrastructure death there
# ends the pretest as `FAIL INFRA ...` (the item waits); it never runs on the Mac by itself. The output ends with one line
# for the ship log: PRETEST-CARRIER carrier=hosta|infra|mac duration_s=N.
# A Mac Gradle run that dies of infrastructure (daemon disappeared, OOM) is run once more; a second death prints
# `FAIL INFRA ...` (a carrier problem, not a test result) instead of passing or blaming a test.
# Review 2026-11-24 fixes: vitest that crashes before listing failed files fails the pretest (it passed before);
# Gradle runs with --no-daemon; only tests on flaky_allowlist.txt are ever re-run (jt_java_results.py, vitest_gate).
# NEXUS_FAILURES_JSON (shipq3.sh: logs/ship-<ID>.failures.json): the failing Java tests (from the JUnit XML, while this
# tree still holds it) and vitest tests are written there as structured records (tools/testreport/failure_record.py),
# which the ship runner's blame reads (lane G1616). Unset: nothing is written.
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
JT_TMP=${NEXUS_JT_TMP:-/tmp}
# Ship failure class 12: every test time bound is multiplied by this factor (ui2/test-support, TestTimeouts.scaled), so a
# pretest that runs under CPU contention does not fail a bound that only a loaded host exceeds. The HOST-A pod already sets
# it; the Mac path sets it here so both pretest paths agree. An explicit value in the environment wins.
export UI2_TEST_TIME_SCALE=${UI2_TEST_TIME_SCALE:-4}

# Class 21 (G1611): a Gradle run on the Mac takes the one Mac Gradle slot (ops_lib.sh) -- jt.sh runs it only when HOST-A
# is asked for (NEXUS_JT_CARRIER=mac) or for the small ProjectPlanReaderTest of the Mac path; never beside another Gradle.
jt_gradle() { local rc; mac_gradle_lock; "${NEXUS_GRADLE:-./gradlew}" --no-daemon "$@"; rc=$?; mac_gradle_unlock; return $rc; }
# jt_record <java|vitest> <ui2-dir|vitest-log>: add the failures to NEXUS_FAILURES_JSON; never fails the pretest.
jt_record() {
  [ -n "${NEXUS_FAILURES_JSON:-}" ] || return 0
  python3 "$OPS_DIR/../../testreport/failure_record.py" "$1" "$2" --record "$NEXUS_FAILURES_JSON" >/dev/null 2>&1 || true
}

jt_scope_tasks() { printf '%s' "$1" | python3 -c 'import sys,json
try:
    d=json.load(sys.stdin); print(" ".join(d["gradle_tasks"]) if d.get("scope")=="scoped" else "")
except Exception: print("")'; }
jt_scope_frontend() { printf '%s' "$1" | python3 -c 'import sys,json
try:
    d=json.load(sys.stdin); print("1" if d.get("scope")!="scoped" or d.get("frontend") else "0")
except Exception: print("1")'; }

# jt_project_changed <worktree> <base-ref>: 0 when project/ changed against the ref (or the ref is missing/unknown).
jt_project_changed() {
  local wt=$1 base=${2:-}
  if [ -z "$base" ] || ! git -C "$wt" rev-parse -q --verify "$base^{commit}" >/dev/null 2>&1; then return 0; fi
  git -C "$wt" diff --name-only "$base...HEAD" | grep -q '^project/'
}

jt_main() {
  local wt=$1 scope="${2:-}" base="${3:-${NEXUS_JT_BASE:-}}" tasks front name grc vo vrc hosta hrc ho ppr t0 why
  name=$(basename "$wt")
  tasks=$(jt_scope_tasks "$scope"); front=$(jt_scope_frontend "$scope")
  # GitHub's validate runs the project-state checks; run them before the 8-minute preview too, so a budget or governance
  # failure stops the ship (2026-11-23: six batches failed validate on project/build_history.json size). Class 53: on the
  # HOST-A path the tests are the pod's governance phase (jt_hosta.py) and only the static index checks run here.
  if [ "${NEXUS_JT_CARRIER:-hosta}" = hosta ]; then
    ( cd "$wt" && { python3 tools/delivery/build_history_index.py --check && python3 tools/delivery/project_queue.py check; } > "$JT_TMP/tools-$name.log" 2>&1 ) \
      && echo "tools-ok (index checks)" || { echo "tools-FAIL (local project-state checks)"; grep -E "^(FAILED|ERROR)|Error|stale" "$JT_TMP/tools-$name.log" | head -5; }
  else
    ( cd "$wt" && { python3 -m pytest -q -p no:cacheprovider tools/tests/test_live_project_governance.py tools/tests/test_project_files_budget.py tools/tests/test_cold_start_budget.py && python3 tools/delivery/build_history_index.py --check && python3 tools/delivery/project_queue.py check; } > "$JT_TMP/tools-$name.log" 2>&1 ) \
      && echo tools-ok || { echo tools-FAIL; grep -E "^(FAILED|ERROR)|Error" "$JT_TMP/tools-$name.log" | head -5; }
  fi
  hosta=0; t0=$(date +%s)
  if [ "${NEXUS_JT_CARRIER:-hosta}" = hosta ]; then
    ppr=""; jt_project_changed "$wt" "$base" && ppr="--project-plan-reader"
    ho=$(python3 "$OPS_DIR/jt_hosta.py" "$wt" "$scope" "$base" $ppr --governance 2>/dev/null); hrc=$?
    [ "$hrc" = 0 ] && { hosta=1; printf '%s\n' "$ho"; }
  fi
  if [ "$hosta" = 0 ] && [ "${NEXUS_JT_CARRIER:-hosta}" = hosta ]; then
    # No Mac fallback (PO 2026-12-09): HOST-A did not answer twice; this is a carrier problem, not a test result.
    why=$(printf '%s\n' "${ho:-}" | sed -n 's/^PRETEST-CARRIER .* reason=/ reason=/p' | head -1)
    echo "FAIL INFRA HOST-A could not run the pretest (carrier=hosta; no Mac fallback, an infrastructure problem, not a test result)"
    echo "PRETEST-CARRIER carrier=infra duration_s=$(( $(date +%s) - t0 ))${why}"
    return 0
  fi
  if [ "$hosta" = 1 ]; then
    [ -n "$ppr" ] && echo "ppr-ok (HOST-A :service:test)"
    # vitest, the type check and the tooling tests ran in the pod (their verdict lines are printed above); a phase the
    # pod did not answer is already a FAIL line there (class 53: never a Mac run).
    [ "$front" = 1 ] || echo "frontend tests skipped (scoped: no frontend change)"
    return 0
  fi
  # The Mac path: only NEXUS_JT_CARRIER=mac, set on purpose. One Gradle at a time (jt_gradle).
  # A project/ change is read by the Java ProjectPlanReaderTest (2026-11-23: an archive move broke main); run it.
  if jt_project_changed "$wt" "$base"; then
    ( cd "$wt/ui2" && jt_gradle -q :service:test --tests '*ProjectPlanReaderTest*' --offline > "$JT_TMP/ppr-$name.log" 2>&1 ) \
      && echo ppr-ok || echo "tools-FAIL ProjectPlanReaderTest"
  fi
  cd "$wt/ui2" || return 1
  find . -path '*/build/test-results/test/*.xml' -delete 2>/dev/null
  jt_mac_java "$tasks" "$JT_TMP/jt-$name.log"; grc=$?
  grep -oE "Execution failed for task .:[a-z-]+:compile(Test)?Java." "$JT_TMP/jt-$name.log" | sed 's/^/FAIL COMPILE /'
  if [ "$grc" != 0 ] && infra_death "$JT_TMP/jt-$name.log"; then
    echo "FAIL INFRA Gradle died on the Mac twice (carrier=mac; an infrastructure problem, not a test result)"
  else
    python3 "$OPS_DIR/jt_java_results.py" "$wt/ui2" "$grc"
    jt_record java "$wt/ui2"
  fi
  why=$(printf '%s\n' "${ho:-}" | sed -n 's/^PRETEST-CARRIER .* reason=/ reason=/p' | head -1)
  echo "PRETEST-CARRIER carrier=mac duration_s=$(( $(date +%s) - t0 ))${why}"
  [ "$front" = 1 ] || { echo "frontend tests skipped (scoped: no frontend change)"; return 0; }
  cd frontend || return 1
  [ -d node_modules ] || npm ci --silent >/dev/null 2>&1
  # A failing vitest run gates the merge (376 reached the merge as a passing FAIL line, 2026-11-24). Fail closed: a vitest
  # that crashes before it lists a failed file is a failure too (it passed as "FLAKY" before). Only allowlisted files get
  # one re-run (vitest_gate in ops_lib.sh).
  vo=$JT_TMP/vitest-$name.log; npx vitest run > "$vo" 2>&1; vrc=$?
  [ "$vrc" = 0 ] || jt_record vitest "$vo"
  grep -E "Tests |FAIL" "$vo" | head -20
  vitest_gate "$vo" "$vrc" "$PWD" jt
  jt_tsc "$wt" "$front" "$name"
}

# jt_mac_java <tasks> <log>: the Mac Gradle run of the pretest; one more run after an infrastructure death.
jt_mac_java() {
  local tasks=$1 log=$2 rc
  jt_mac_java_once() { if [ -n "$tasks" ]; then jt_gradle $tasks --continue -q; else jt_gradle test --continue -q -x :integration-tests:test; fi > "$log" 2>&1; }
  jt_mac_java_once; rc=$?
  if [ "$rc" != 0 ] && infra_death "$log"; then echo "INFRA Mac Gradle died ($(grep -oE "$INFRA_DEATH_RE" "$log" | head -1)); one more run"; jt_mac_java_once; rc=$?; fi
  return $rc
}

# jt_tsc <worktree> <frontend-wanted> <name>: the type check (prints tsc-ok / tsc-FAIL); only when the frontend is in scope.
jt_tsc() {
  [ "$2" = 1 ] || return 0
  cd "$1/ui2/frontend" || return 1
  [ -d node_modules ] || npm ci --silent >/dev/null 2>&1
  npx tsc --noEmit -p . > "$JT_TMP/tsc-$3.log" 2>&1 && echo tsc-ok || { echo tsc-FAIL; head -20 "$JT_TMP/tsc-$3.log"; }
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then jt_main "$@"; fi
