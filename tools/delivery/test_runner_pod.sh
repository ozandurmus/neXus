#!/usr/bin/env bash
# Runs only inside a ui2-test Job pod (deploy/ui2-test/40-test-run-job.yaml), started by tools/delivery/hosta_test_run.py
# (docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md, DRAFT). The pod has no network: Gradle runs --offline from the
# image's read-only dependency cache, vitest from the image's node_modules, PostgreSQL 16 is a loopback sidecar.
#
# Environment (set by the host side, validated there and again here):
#   TEST_JAVA         none | scoped | full     scoped runs TEST_GRADLE_TASKS; full runs every module's test task
#   TEST_GRADLE_TASKS ":worker:test :architecture-tests:test ..."   (scoped only; each token is :<module>:test)
#   TEST_COMPILE_TASKS, TEST_CLASS_FILTERS (":a:test=b.FooTest"), TEST_VITEST_FILES: the partial pretest's narrow run
#   TEST_VITEST_RELATED               changed ui2/frontend files: the vitest phase is `vitest related` (daytime selection)
#   TEST_INTEGRATION  0 | 1                    :integration-tests:test against the sidecar
#   TEST_INTEGRATION_TESTS "a.b.FooTest ..."   empty (the whole suite) or the only classes the integration phase runs
#   TEST_INTEGRATION_PART_MODE include|exclude with TEST_INTEGRATION_PART_CLASSES "a.b.FooTest ...": one part of a split
#   TEST_INTEGRATION_PART_CLASSES              integration phase runs only those classes, or every class but them (an init
#                                              script adds the class-file patterns to :integration-tests:test)
#   TEST_VITEST       0 | 1                    vitest run in ui2/frontend
#   TEST_TSC          0 | 1                    `tsc --noEmit -p .` in ui2/frontend (the frontend_tsc check; phase `tsc`)
#   TEST_PYTEST       0 | 1                    the Python tooling regression (checks.yaml live_tooling_regression: every test
#                                              under pytest.ini's testpaths, minus the browser test and the governance files);
#                                              phase `pytest`, with the image's own interpreter (TEST_PYTHON)
#   TEST_GOVERNANCE   0 | 1                    the project-state, size-budget and cold-start budget tests (phase `governance`)
#   TEST_BUILD        0 | 1                    the frontend production build as phase `build` (class 53: the lane harness's
#                                              frontend_build leaves the Mac); a failed build is a FAIL of that phase
#   TEST_TIME_SHIFT_DAYS  0 | 1..366           with TEST_TIME_SHIFT_FILES ("tests/a.test.tsx ..."): those vitest files run once
#   TEST_TIME_SHIFT_FILES                      more with NEXUS_TEST_CLOCK_SHIFT_DAYS set (phase `time_shift`, class 1)
#   TEST_CPU_LIMIT    whole CPUs of the runner's limit (downward API; optional). Each phase gets an equal share of it:
#                     Gradle as -Pui2.test.cpuLimit=<share> (one test fork per CPU, ui2/build.gradle.kts), vitest as
#                     UI2_VITEST_WORKERS=<share> (vite.config.ts). Unset or invalid: Gradle and vitest keep their own rule.
#   TEST_VITEST_POOL  forks | threads (optional; vite.config.ts UI2_VITEST_POOL, default forks)
#
# One re-run of a flaky Java phase (PO 2026-12-03): when the java phase ends non-zero with no compile or cache failure and
# exactly one or two failed test cases (none of them security-relevant, nothing else failed in Gradle), the failed test
# classes are run once more, each alone (`:<module>:test --tests <class>`). Only when every one of them passes does the
# phase count as passed -- its exit code is rewritten to 0, the re-run reports replace the failed ones, and the names ride
# in the summary as the phase's `flaky` list. A class that fails again, more than two failures, a compile or task failure,
# a missing report: the original result stands (FAIL), exactly as before. Only the java phase; never integration.
# stdout carries exactly one line: TESTRUN_SUMMARY {json} (TestRunSummary.java). All raw Gradle/vitest output stays in
# /tmp, an emptyDir that dies with the pod. Exit: 0 PASS, 1 FAIL, 2 ERROR, 3 IMAGE_STALE.
#
# Order: (1) the frontend bundle is built once (`npm run build`, offline, from the image's node_modules) whenever a
# phase packages :service -- the pod runs Gradle with -PfrontendPrebuilt=true, which skips the npm tasks, so without
# this step :service:processResources packages no `static/` and FrontendBundleFreshnessTest has nothing to read
# (2026-11-25, measured question 5). A failed build is ERROR frontend_build (the caller runs the same scope on the Mac,
# which shows the compiler output). (2) The java, integration and vitest phases then run side by side; each has its
# own Gradle project directory (integration works on a copy, ui2-it) and its own Gradle user home, so they never share
# a lock or a build directory, and each reports its own duration.
#
# The tsc, pytest and governance phases need no bundle and no database; they run beside the others and each reports its own
# duration (PO 2026-12-03: no heavy suite on the Mac). Their raw output stays in /tmp like every other phase's.
#
#   test_runner_pod.sh --fingerprint <root>   prints the dependency fingerprint of the tree at <root> (also used once,
#                                             by ui2/Containerfile.test-runner, to record what the image was seeded from)
set -uo pipefail

fingerprint() {
  local hasher=(sha256sum)
  command -v sha256sum >/dev/null 2>&1 || hasher=(shasum -a 256)
  (
    cd "$1" || exit 2
    for f in ui2/*.gradle.kts ui2/*/build.gradle.kts ui2/*/gradle.lockfile ui2/settings-gradle.lockfile \
             ui2/gradle.properties ui2/gradle/libs.versions.toml ui2/gradle/verification-metadata.xml \
             ui2/gradle/wrapper/gradle-wrapper.properties ui2/frontend/package.json ui2/frontend/package-lock.json \
             requirements-dev.txt; do
      if [ -f "$f" ]; then printf '%s\n' "$f"; fi
    done | LC_ALL=C sort -u | while IFS= read -r f; do "${hasher[@]}" "$f"; done
  )
}

if [ "${1:-}" = --fingerprint ]; then
  fingerprint "${2:-.}"
  exit $?
fi

workspace=${TEST_WORKSPACE:-/workspace}
seed=${TEST_RUNNER_SEED:-/opt/test-runner/seed.sha256}
summary_java=$workspace/.runner/TestRunSummary.java
# Overridable only so tools/tests/test_hosta_test_run.py can run this script off-cluster; the Job never sets them.
scratch=${TEST_SCRATCH:-/tmp}
gradle_bin=${TEST_GRADLE_BIN:-/opt/gradle/bin/gradle}
node_modules=${TEST_NODE_MODULES:-/opt/test-runner/frontend/node_modules}
python_bin=${TEST_PYTHON:-/opt/test-runner/pyvenv/bin/python}
results=$scratch/results
exec 2>"$scratch/runner-setup.log"

error_line() { printf 'TESTRUN_SUMMARY {"status":"%s","reason":"%s","phases":[]}\n' "$1" "$2"; }

case "${TEST_JAVA:-none}" in none|scoped|full) ;; *) error_line ERROR bad_scope; exit 2 ;; esac
for flag in "${TEST_INTEGRATION:-0}" "${TEST_VITEST:-0}" "${TEST_TSC:-0}" "${TEST_PYTEST:-0}" "${TEST_GOVERNANCE:-0}" "${TEST_BUILD:-0}"; do
  case "$flag" in 0|1) ;; *) error_line ERROR bad_scope; exit 2 ;; esac
done
shift_files=()
if [ "${TEST_TIME_SHIFT_DAYS:-0}" != 0 ]; then
  [[ "${TEST_TIME_SHIFT_DAYS}" =~ ^[1-9][0-9]{0,2}$ ]] && [ "$TEST_TIME_SHIFT_DAYS" -le 366 ] || { error_line ERROR bad_scope; exit 2; }
  for file in ${TEST_TIME_SHIFT_FILES:-}; do
    if [[ ! "$file" =~ ^tests/[A-Za-z0-9_./-]+\.test\.tsx?$ ]] || [[ "$file" == *..* ]]; then
      error_line ERROR bad_scope; exit 2
    fi
    shift_files+=("$file")
  done
  [ "${#shift_files[@]}" -gt 0 ] || { error_line ERROR bad_scope; exit 2; }
fi
tasks=()
if [ "${TEST_JAVA:-none}" = scoped ]; then
  for task in ${TEST_GRADLE_TASKS:-}; do
    if [[ ! "$task" =~ ^:[a-z0-9-]+:test$ ]] || [ "$task" = :integration-tests:test ]; then
      error_line ERROR bad_scope; exit 2
    fi
    tasks+=("$task")
  done
  [ "${#tasks[@]}" -gt 0 ] || { error_line ERROR bad_scope; exit 2; }
elif [ "${TEST_JAVA:-none}" = full ]; then
  tasks=(test -x :integration-tests:test)
fi

# Gradle arguments: the compile tasks (a call of their own), and each test task followed by its own class filters.
java_args=()
compile_tasks=()
for task in ${TEST_COMPILE_TASKS:-}; do
  [[ "$task" =~ ^:[a-z0-9-]+:testClasses$ ]] && [ "${TEST_JAVA:-none}" = scoped ] || { error_line ERROR bad_scope; exit 2; }
  compile_tasks+=("$task")
done
# read, not word splitting: a nested-class filter ends in `$*`, which must never meet the shell's globbing.
class_filters=()
read -r -a class_filters <<<"${TEST_CLASS_FILTERS:-}" || true
class_pattern='^:[a-z0-9-]+:test=com\.securityexpert\.([A-Za-z0-9_]+\.)*[A-Z][A-Za-z0-9_]*(\$\*)?$'
for entry in ${class_filters[@]+"${class_filters[@]}"}; do
  [[ "$entry" =~ $class_pattern ]] \
    && [ "${TEST_JAVA:-none}" = scoped ] && [[ " ${TEST_GRADLE_TASKS:-} " == *" ${entry%%=*} "* ]] \
    || { error_line ERROR bad_scope; exit 2; }
done
for task in ${tasks[@]+"${tasks[@]}"}; do
  java_args+=("$task")
  for entry in ${class_filters[@]+"${class_filters[@]}"}; do
    [ "${entry%%=*}" = "$task" ] && java_args+=(--tests "${entry#*=}")
  done
done

vitest_files=()
for file in ${TEST_VITEST_FILES:-}; do
  if [[ ! "$file" =~ ^(tests|src/product-modules/[a-z0-9-]+/tests)/[A-Za-z0-9_./-]+\.test\.tsx?$ ]] || [[ "$file" == *..* ]]; then
    error_line ERROR bad_scope; exit 2
  fi
  vitest_files+=("$file")
done

vitest_related=()
read -r -a vitest_related <<<"${TEST_VITEST_RELATED:-}" || true
for file in ${vitest_related[@]+"${vitest_related[@]}"}; do
  if [[ ! "$file" =~ ^(src|tests|e2e)/[A-Za-z0-9_./@-]+\.(tsx?|jsx?|mjs|cjs|css|json|svg)$ ]] || [[ "$file" == *..* ]]; then
    error_line ERROR bad_scope; exit 2
  fi
done

integration_filter=()
for name in ${TEST_INTEGRATION_TESTS:-}; do
  [[ "$name" =~ ^com\.securityexpert\.([A-Za-z0-9_]+\.)*[A-Z][A-Za-z0-9_]*$ ]] || { error_line ERROR bad_scope; exit 2; }
  integration_filter+=(--tests "$name")
done

part_mode=${TEST_INTEGRATION_PART_MODE:-}
part_classes=()
read -r -a part_classes <<<"${TEST_INTEGRATION_PART_CLASSES:-}" || true
if [ -n "$part_mode" ] || [ "${#part_classes[@]}" -gt 0 ]; then
  case "$part_mode" in include|exclude) ;; *) error_line ERROR bad_scope; exit 2 ;; esac
  [ "${TEST_INTEGRATION:-0}" = 1 ] && [ "${#part_classes[@]}" -gt 0 ] && [ "${#integration_filter[@]}" -eq 0 ] \
    || { error_line ERROR bad_scope; exit 2; }
  for name in "${part_classes[@]}"; do
    [[ "$name" =~ ^com\.securityexpert\.([A-Za-z0-9_]+\.)*[A-Z][A-Za-z0-9_]*$ ]] || { error_line ERROR bad_scope; exit 2; }
  done
fi

# The image must have been seeded from exactly these dependency files; otherwise nothing runs.
if [ ! -s "$seed" ] || ! fingerprint "$workspace" | cmp -s - "$seed"; then
  error_line IMAGE_STALE dependency_files_changed
  exit 3
fi

mkdir -p "$results" "${GRADLE_USER_HOME:-/tmp/gradle-home}"
gradle_home=${GRADLE_USER_HOME:-/tmp/gradle-home}
gradle=("$gradle_bin" --offline --no-daemon --console=plain -PfrontendPrebuilt=true)
# One equal CPU share per phase that runs in this pod (docs/design/TEST_SPEED_2026_12_02.md); a shard pod runs one.
concurrent=0
[ "${#tasks[@]}" -gt 0 ] && concurrent=$((concurrent + 1))
[ "${TEST_INTEGRATION:-0}" = 1 ] && concurrent=$((concurrent + 1))
[ "${TEST_VITEST:-0}" = 1 ] && concurrent=$((concurrent + 1))
[ "${#shift_files[@]}" -gt 0 ] && concurrent=$((concurrent + 1))
[ "${TEST_PYTEST:-0}" = 1 ] && concurrent=$((concurrent + 1))
cpu_share=""
if [[ "${TEST_CPU_LIMIT:-}" =~ ^[1-9][0-9]{0,2}$ ]] && [ "$concurrent" -gt 0 ]; then
  cpu_share=$(( TEST_CPU_LIMIT / concurrent ))
  [ "$cpu_share" -ge 1 ] || cpu_share=1
  gradle+=("-Pui2.test.cpuLimit=$cpu_share")
fi
vitest_env=()
[ -n "$cpu_share" ] && vitest_env+=("UI2_VITEST_WORKERS=$cpu_share")
case "${TEST_VITEST_POOL:-}" in forks|threads) vitest_env+=("UI2_VITEST_POOL=$TEST_VITEST_POOL") ;; esac
phases=()
ui2=$workspace/ui2
[ -d "$ui2" ] || { error_line ERROR no_source; exit 2; }

# A failed phase's reason token, read from its own raw log (which never leaves the pod).
reason_of() {
  if grep -qE "available for offline mode|Could not resolve all (files|dependencies)|Could not resolve [a-z]" "$1"; then
    echo offline_miss
  elif grep -qE "Execution failed for task ':[a-z0-9-]+:compile(Test)?Java'|error: " "$1"; then
    echo compile
  else
    echo none
  fi
}

# name log results... -- command...   Writes the phase's own result line to $scratch/phase-<name>.res, so it can run in
# the background; the lines are collected in a fixed order below.
run_phase() {
  local name=$1 log=$2; shift 2
  local paths=()
  while [ "$1" != -- ]; do paths+=("$1"); shift; done
  shift
  local start rc=0
  start=$(date +%s)
  "$@" >"$log" 2>&1 </dev/null || rc=$?
  local reason=none
  # Only a Gradle phase has a compile or dependency-cache failure to tell apart; another phase's output never decides it.
  case "$name" in java|integration) [ "$rc" = 0 ] || reason=$(reason_of "$log") ;; esac
  local joined
  joined=$(IFS=,; printf '%s' "${paths[*]}")
  printf '%s=%s:%s:%s:%s\n' "$name" "$rc" "$(( $(date +%s) - start ))" "$reason" "$joined" >"$scratch/phase-$name.res"
}

in_dir() { local dir=$1; shift; (cd "$dir" && exec "$@"); }

# The frontend's node_modules come from the image (read-only), linked into the workspace once for every user of it.
if [ -d "$node_modules" ] && [ ! -e "$ui2/frontend/node_modules" ]; then
  ln -s "$node_modules" "$ui2/frontend/node_modules"
fi

# The Python phases (tsc and the Java phases need none of this): the image's own interpreter, and one committed snapshot of
# the archive -- tests that list or diff tracked files need a repository, and `git archive` carries no .git.
governance_files=(tools/tests/test_live_project_governance.py tools/tests/test_project_files_budget.py tools/tests/test_cold_start_budget.py)
if [ "${TEST_PYTEST:-0}" = 1 ] || [ "${TEST_GOVERNANCE:-0}" = 1 ]; then
  [ -x "$python_bin" ] || { error_line ERROR no_python; exit 2; }
  py_path="$(dirname "$python_bin"):$PATH"
  py_tmp="$scratch/pytest_tmp"
  # In the cluster pod (emptyDir at /home/runner), keep TMPDIR outside /tmp so `/tmp` in nexus_po_tool_gate._scratch_roots()
  # does not catch `tempfile.gettempdir()/../nexus_po_escape.json`; off-cluster unit tests override TEST_SCRATCH.
  if [ -z "${TEST_SCRATCH:-}" ] && [ -d /home/runner ] && [ -w /home/runner ]; then
    py_tmp=/home/runner/pytest_tmp
  fi
  mkdir -p "$scratch/home" "$py_tmp"
  chmod 0700 "$py_tmp"
  chmod g-s "$py_tmp" 2>/dev/null || true
  printf '[safe]\n\tdirectory = *\n' > "$scratch/gitconfig"
  py_unset=(-u TEST_INTEGRATION_PART_MODE -u TEST_INTEGRATION_PART_CLASSES -u TEST_COMPILE_TASKS -u TEST_CLASS_FILTERS -u TEST_VITEST_FILES -u TEST_VITEST_RELATED -u TEST_BUILD -u TEST_TIME_SHIFT_DAYS -u TEST_TIME_SHIFT_FILES -u TEST_PYTEST_TARGETS -u TEST_JAVA -u TEST_GRADLE_TASKS -u TEST_INTEGRATION -u TEST_INTEGRATION_TESTS -u TEST_VITEST -u TEST_TSC -u TEST_PYTEST -u TEST_GOVERNANCE -u TEST_CPU_LIMIT -u TEST_VITEST_POOL -u TEST_PYTHON -u TEST_WORKSPACE -u TEST_RUNNER_SEED -u TEST_SCRATCH -u TEST_GRADLE_BIN -u TEST_NODE_MODULES -u GRADLE_USER_HOME -u GRADLE_RO_DEP_CACHE -u USER -u LOGNAME -u LNAME -u USERNAME)
  pytest_base=("$python_bin" -m pytest -q -p no:cacheprovider -o junit_family=xunit2)
  if [ ! -e "$workspace/.git" ] && command -v git >/dev/null 2>&1; then
    at=@
    ( cd "$workspace" && GIT_CONFIG_GLOBAL="$scratch/gitconfig" HOME="$scratch/home" git init -q && \
      GIT_CONFIG_GLOBAL="$scratch/gitconfig" HOME="$scratch/home" git add -A && \
      GIT_CONFIG_GLOBAL="$scratch/gitconfig" HOME="$scratch/home" git -c user.name=runner -c "user.email=runner${at}pod.invalid" commit -q -m snapshot ) >"$scratch/snapshot.log" 2>&1 || true
  fi
fi

# Which phases package :service (its processResources reads frontend/dist): :service:test, every full run, integration.
needs_bundle=0
[ "${TEST_BUILD:-0}" = 1 ] && needs_bundle=1
[ "${TEST_JAVA:-none}" = full ] && needs_bundle=1
[ "${TEST_INTEGRATION:-0}" = 1 ] && needs_bundle=1
for task in ${tasks[@]+"${tasks[@]}"}; do
  [ "$task" = :service:test ] && needs_bundle=1
done
rm -f "$scratch"/phase-*.res
if [ "$needs_bundle" = 1 ]; then
  [ -d "$ui2/frontend" ] || { error_line ERROR no_source; exit 2; }
  build_start=$(date +%s)
  build_rc=0
  in_dir "$ui2/frontend" npm run build >"$scratch/frontend.log" 2>&1 </dev/null || build_rc=$?
  if [ "${TEST_BUILD:-0}" = 1 ]; then
    printf 'build=%s:%s:none:%s\n' "$build_rc" "$(( $(date +%s) - build_start ))" "$scratch/frontend.log" >"$scratch/phase-build.res"
    # Asked for as a phase: a failed build is that phase's FAIL (nothing that needs the bundle can run after it).
    [ "$build_rc" = 0 ] || { java "$summary_java" "$(cat "$scratch/phase-build.res")"; exit $?; }
  elif [ "$build_rc" != 0 ]; then
    error_line ERROR frontend_build
    exit 2
  fi
fi

# Integration runs on its own copy of ui2/ when the java phase runs too (after the bundle exists, so the copy has it).
integration_ui2=$ui2
if [ "${TEST_INTEGRATION:-0}" = 1 ] && [ "${#tasks[@]}" -gt 0 ]; then
  integration_ui2=$workspace/ui2-it
  rm -rf "$integration_ui2"
  cp -a "$ui2" "$integration_ui2" || { error_line ERROR no_source; exit 2; }
fi

# The single re-run of 1-2 failed Java test cases (see the header). Reads and rewrites $scratch/phase-java.res; all raw
# output stays in $scratch. Anything it cannot prove leaves the phase exactly as the first run reported it.
rerun_flaky_java() {
  local res=$scratch/phase-java.res
  [ "${#tasks[@]}" -gt 0 ] && [ -f "$res" ] || return 0
  local line rc secs reason paths
  line=$(cat "$res")
  IFS=: read -r rc secs reason paths <<<"${line#java=}"
  [ "$rc" != 0 ] && [ "$reason" = none ] && [ ! -e "$scratch/compile-failed" ] || return 0
  local listing
  listing=$(java "$summary_java" --failed-classes "${java_dirs[@]}" 2>>"$scratch/runner-setup.log") || return 0
  local entries=() cases=() modules=() kind dir cls case_name module
  while IFS=$'\t' read -r kind dir cls; do
    case "$kind" in
      class) module=${dir%/build/test-results/test}; module=${module##*/}
             [[ "$module" =~ ^[a-z0-9-]+$ ]] && [[ "$cls" =~ ^[A-Za-z_$][A-Za-z0-9_$.]*$ ]] || return 0
             entries+=("$module $cls"); modules+=("$module") ;;
      case) cases+=("$dir") ;;
    esac
  done <<<"$listing"
  { [ "${#entries[@]}" -ge 1 ] && [ "${#entries[@]}" -le 2 ] && [ "${#cases[@]}" -ge 1 ]; } || return 0
  # Gradle must have failed only because of these test tasks: any other failed task keeps the first result.
  local failed_tasks wanted
  failed_tasks=$(grep -o "Execution failed for task ':[A-Za-z0-9:_-]*'" "$scratch/java.log" | sort -u)
  wanted=$(for m in "${modules[@]}"; do echo "Execution failed for task ':$m:test'"; done | sort -u)
  [ -n "$failed_tasks" ] && [ "$failed_tasks" = "$wanted" ] || return 0

  local keep=$scratch/java-first started
  started=$(date +%s)
  rm -rf "$keep" "$scratch/java-rerun"; mkdir -p "$keep" "$scratch/java-rerun"
  for dir in "${java_dirs[@]}"; do
    [ -d "$dir" ] || continue
    module=${dir%/build/test-results/test}; module=${module##*/}
    cp -a "$dir" "$keep/$module" || return 0
  done
  local entry again_rc passed=1 xml
  for entry in "${entries[@]}"; do
    module=${entry%% *}; cls=${entry#* }
    again_rc=0
    in_dir "$ui2" env GRADLE_USER_HOME="$gradle_home/java" "${gradle[@]}" ":$module:test" --tests "$cls" \
      >>"$scratch/java-rerun.log" 2>&1 </dev/null || again_rc=$?
    xml=$ui2/$module/build/test-results/test/TEST-$cls.xml
    if [ "$again_rc" = 0 ] && [ -s "$xml" ] && ! grep -qE '<(failure|error)[ >]' "$xml" && grep -qE 'tests="[1-9]' "$xml"; then
      mkdir -p "$scratch/java-rerun/$module"; cp -a "$xml" "$scratch/java-rerun/$module/"
    else
      passed=0
    fi
  done
  # Gradle may have cleaned the results directory of a re-run module: put the first run's reports back, then (only when
  # every re-run passed) lay the passing re-run reports over the failed ones.
  for dir in "${java_dirs[@]}"; do
    module=${dir%/build/test-results/test}; module=${module##*/}
    [ -d "$keep/$module" ] || continue
    rm -rf "$dir"; cp -a "$keep/$module" "$dir"
  done
  [ "$passed" = 1 ] || return 0
  for entry in "${entries[@]}"; do
    module=${entry%% *}; cls=${entry#* }
    cp -a "$scratch/java-rerun/$module/TEST-$cls.xml" "$ui2/$module/build/test-results/test/"
  done
  printf '%s\n' "${cases[@]}" >"$scratch/flaky-java.txt"
  printf 'java=0:%s:none:%s\n' "$(( secs + $(date +%s) - started ))" "$paths" >"$res"
}

if [ "${#tasks[@]}" -gt 0 ]; then
  java_dirs=()
  for module in "$ui2"/*/build.gradle.kts; do
    module=${module%/build.gradle.kts}
    [ "${module##*/}" = integration-tests ] || java_dirs+=("$module/build/test-results/test")
  done
  # Compile-only tasks never share a call with the tests: a module compiled but not tested has no order against
  # :architecture-tests:test, and Gradle's implicit-dependency check then fails that task before it runs.
  java_gradle() (
    cd "$ui2" || exit 1
    export GRADLE_USER_HOME="$gradle_home/java"
    rc=0
    if [ "${#compile_tasks[@]}" -gt 0 ]; then
      "${gradle[@]}" --continue "${compile_tasks[@]}" || { rc=$?; : >"$scratch/compile-failed"; }
    fi
    "${gradle[@]}" --continue "${java_args[@]}" || rc=$?
    exit "$rc"
  )
  rm -f "$scratch/compile-failed"
  run_phase java "$scratch/java.log" "${java_dirs[@]}" -- java_gradle &
fi
# One part of the integration phase: the class files of the named classes (and their nested ones) in or out of the task.
# The patterns are read from a file, so their number is no limit of the script language.
integration_part=()
if [ -n "$part_mode" ]; then
  for name in "${part_classes[@]}"; do
    printf '%s.class\n%s$*.class\n' "${name//.//}" "${name//.//}"
  done >"$scratch/integration-part.txt"
  cat >"$scratch/integration-part.gradle" <<GRADLE
allprojects {
    tasks.withType(Test).configureEach {
        if (path == ':integration-tests:test') {
            $part_mode(new File('$scratch/integration-part.txt').readLines())
        }
    }
}
GRADLE
  integration_part=(--init-script "$scratch/integration-part.gradle")
fi
if [ "${TEST_INTEGRATION:-0}" = 1 ]; then
  run_phase integration "$scratch/integration.log" "$integration_ui2/integration-tests/build/test-results/test" -- \
    in_dir "$integration_ui2" env GRADLE_USER_HOME="$gradle_home/integration" "${gradle[@]}" :integration-tests:test ${integration_filter[@]+"${integration_filter[@]}"} ${integration_part[@]+"${integration_part[@]}"} &
fi
if [ "${TEST_VITEST:-0}" = 1 ]; then
  [ -d "$ui2/frontend" ] || { error_line ERROR no_source; exit 2; }
  # A related selection (PO 2026-12-25) names changed files: `vitest related` runs the tests that import one of them.
  vitest_mode=(run)
  [ "${#vitest_related[@]}" -gt 0 ] && vitest_mode=(related --run)
  run_phase vitest "$scratch/vitest.log" "$results/vitest-junit.xml" -- \
    in_dir "$ui2/frontend" env ${vitest_env[@]+"${vitest_env[@]}"} ./node_modules/.bin/vitest "${vitest_mode[@]}" --reporter=junit \
    --outputFile="$results/vitest-junit.xml" ${vitest_files[@]+"${vitest_files[@]}"} \
    ${vitest_related[@]+"${vitest_related[@]}"} &
fi
if [ "${#shift_files[@]}" -gt 0 ]; then
  [ -d "$ui2/frontend" ] || { error_line ERROR no_source; exit 2; }
  run_phase time_shift "$scratch/time-shift.log" "$results/time-shift-junit.xml" -- \
    in_dir "$ui2/frontend" env ${vitest_env[@]+"${vitest_env[@]}"} NEXUS_TEST_CLOCK_SHIFT_DAYS="$TEST_TIME_SHIFT_DAYS" \
    ./node_modules/.bin/vitest run --reporter=junit --outputFile="$results/time-shift-junit.xml" "${shift_files[@]}" &
fi
if [ "${TEST_TSC:-0}" = 1 ]; then
  [ -d "$ui2/frontend" ] || { error_line ERROR no_source; exit 2; }
  # The compiler log is the phase's report (TestRunSummary reads diagnostic lines only); --pretty false keeps one plain
  # `file(line,col): error TSnnnn:` line per diagnostic.
  run_phase tsc "$scratch/tsc.log" "$scratch/tsc.log" -- \
    in_dir "$ui2/frontend" ./node_modules/.bin/tsc --noEmit --pretty false -p . &
fi
if [ "${TEST_GOVERNANCE:-0}" = 1 ]; then
  run_phase governance "$scratch/governance.log" "$results/governance-junit.xml" -- \
    in_dir "$workspace" env "${py_unset[@]}" PATH="$py_path" HOME="$scratch/home" TMPDIR="$py_tmp" GIT_CONFIG_GLOBAL="$scratch/gitconfig" PYTHONDONTWRITEBYTECODE=1 "${pytest_base[@]}" --junitxml="$results/governance-junit.xml" \
    "${governance_files[@]}" &
fi
if [ "${TEST_PYTEST:-0}" = 1 ]; then
  if [ -n "${TEST_PYTEST_TARGETS:-}" ]; then
    pytest_targets=( $TEST_PYTEST_TARGETS )
  else
    pytest_targets=(tools/tests)
  fi
  ignores=()
  for file in tools/tests/test_orchestrator_dashboard_browser.py "${governance_files[@]}"; do ignores+=("--ignore=$file"); done
  run_phase pytest "$scratch/pytest.log" "$results/pytest-junit.xml" -- \
    in_dir "$workspace" env "${py_unset[@]}" PATH="$py_path" HOME="$scratch/home" TMPDIR="$py_tmp" GIT_CONFIG_GLOBAL="$scratch/gitconfig" PYTHONDONTWRITEBYTECODE=1 "${pytest_base[@]}" -n "${cpu_share:-2}" --dist worksteal \
    --junitxml="$results/pytest-junit.xml" "${ignores[@]}" "${pytest_targets[@]}" &
fi
wait
rm -f "$scratch/flaky-java.txt"
rerun_flaky_java
flaky_arg=()
[ -s "$scratch/flaky-java.txt" ] && flaky_arg=("--flaky=$scratch/flaky-java.txt")
for name in java integration vitest tsc pytest governance build time_shift; do
  if [ -f "$scratch/phase-$name.res" ]; then phases+=("$(cat "$scratch/phase-$name.res")"); fi
done
[ "${#phases[@]}" -gt 0 ] || { error_line ERROR empty_scope; exit 2; }

java "$summary_java" ${flaky_arg[@]+"${flaky_arg[@]}"} "${phases[@]}" || exit $?
