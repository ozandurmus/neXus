#!/usr/bin/env bash
# Deploy the current origin/main to HOST-A and watch it to an end state -- never leave it hanging.
#
#   tools/delivery/hosta_deploy.sh [--targets "service policy ..."] [--apply <manifest.yaml> ...] [--skip-security REASON]
#
# What it does, every step with a hard limit:
#   1. checks --targets (default: every module) with module_deploy.py's target validation; standalone_orchestrate.py
#      passes the diff-driven list from ui2/MODULE_MAP.yaml. There is no global "a job is CLAIMED/EXECUTING" refusal:
#      run_build.sh -> module_deploy.py drains each TARGETED module only and waits for that module's barrier, printing
#      `Module waiting ...` lines meanwhile (MODULE_POD_RUNTIME_CONTRACT.md section 3); untargeted modules keep running;
#   2. passes any --apply manifests to run_build.sh, after its release snapshot;
#   3. starts ~/run_build.sh on the host (detached) and polls every 5 s (a status line every 15 s):
#        - the NEWEST image-build pod (Completed / Error),
#        - the NEW pods of the targeted modules (the ones that were not there before);
#   4. stops at the FIRST failure and prints the reason:
#        exit 1  build pod Error (last log lines shown)
#        exit 2  a new pod in CrashLoopBackOff / Error (its migration / startup error shown)
#        exit 3  over the time limit (NEXUS_DEPLOY_LIMIT_S, default 4500 s; time spent on `Module waiting` lines,
#                i.e. a targeted module draining its own jobs, is not counted)
#        exit 4  kept for the callers' retry loop (standalone_orchestrate.py retries on it); this script no longer
#                returns it
#        exit 5  run_build.sh ended without "Done." (its last lines shown) -- e.g. a targeted module could not be
#                replaced because its drain did not finish in time
#        exit 6  the push to the host repository failed
#   5. on success prints the site status, the schema version and the image digest; if the deployed diff touched a
#      test-runner dependency file (same list as tools/delivery/test_runner_pod.sh fingerprint()), rebuilds the
#      ui2-test runner image on the host (bounded 20 min, failure only logged, never failing the deploy).
# PO rule 2026-09-22: every job I start is followed to an end state; a build is ~100 s, a deploy ~3 min.

# Dependency-file set matching tools/delivery/test_runner_pod.sh fingerprint() (ship failure class 28), plus the image's own
# Containerfile: it defines what those files are built into (the Python phases, PO 2026-12-03).
TEST_RUNNER_DEPENDENCY_RE='^(ui2/[^/]+\.gradle\.kts|ui2/[^/]+/build\.gradle\.kts|ui2/[^/]+/gradle\.lockfile|ui2/settings-gradle\.lockfile|ui2/gradle\.properties|ui2/gradle/libs\.versions\.toml|ui2/gradle/verification-metadata\.xml|ui2/gradle/wrapper/gradle-wrapper\.properties|ui2/frontend/package\.json|ui2/frontend/package-lock\.json|requirements-dev\.txt|ui2/Containerfile\.test-runner)$'

diff_touches_test_runner_deps() {
  local repo=$1 prev=$2 deployed=$3
  [ -n "$prev" ] && [ -n "$deployed" ] && [ "$prev" != "$deployed" ] || return 1
  git -c safe.directory="$repo" -C "$repo" diff --name-only --no-renames "$prev" "$deployed" 2>/dev/null \
    | grep -Eq "$TEST_RUNNER_DEPENDENCY_RE"
}

# Post-deploy hook: rebuild the ui2-test runner image when the deployed diff touched a dependency file.
# Bounded to 20 min (NEXUS_TEST_RUNNER_IMAGE_TIMEOUT_S, default 1200); failure is only logged, never fails the deploy.
# Test seam: source this file and call maybe_rebuild_test_runner_image with NEXUS_TEST_RUNNER_IMAGE_SCRIPT set.
maybe_rebuild_test_runner_image() {
  local repo=$1 prev=$2 deployed=$3 timeout_s=${NEXUS_TEST_RUNNER_IMAGE_TIMEOUT_S:-1200}
  if ! diff_touches_test_runner_deps "$repo" "$prev" "$deployed"; then
    return 0
  fi
  if [[ ! "$deployed" =~ ^[0-9a-f]{40}$ ]]; then
    echo "WARNING: test-runner image rebuild skipped (invalid deployed commit); deploy remains successful" >&2
    return 0
  fi
  echo "Dependency files changed in deploy (${prev:0:12}..${deployed:0:12}); rebuilding ui2-test runner image (timeout ${timeout_s}s)..."
  local script=${NEXUS_TEST_RUNNER_IMAGE_SCRIPT:-/opt/nexus/tools/delivery/hosta_test_runner_image.py}
  local rc=0
  if command -v timeout >/dev/null 2>&1; then
    KUBECONFIG="$HOME/.kube/config" timeout "$timeout_s" \
      python3 "$script" build --commit "$deployed" --record || rc=$?
  else
    KUBECONFIG="$HOME/.kube/config" python3 -c 'import subprocess, sys
try:
    sys.exit(subprocess.run(sys.argv[2:], timeout=int(sys.argv[1])).returncode)
except subprocess.TimeoutExpired:
    sys.exit(124)' "$timeout_s" python3 "$script" build --commit "$deployed" --record || rc=$?
  fi
  if [ "$rc" -ne 0 ]; then
    echo "WARNING: test-runner image rebuild failed (exit $rc); deploy remains successful" >&2
  fi
  return 0
}

if [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi
set -uo pipefail
rollback_hint() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo 'Rollback: review the exact snapshot and use module_deploy.py --rollback with explicit targets; split-runtime global apply is refused' >&2
  fi
}
trap rollback_hint EXIT
# The host is local configuration, never a repository literal (privacy gate): NEXUS_HOST, or the first line of
# ~/.config/nexus/hosta (e.g. user@address).
HOST="${NEXUS_HOST:-$(head -1 "$HOME/.config/nexus/hosta" 2>/dev/null)}"
if [ -z "$HOST" ]; then echo "set NEXUS_HOST or write user@host to ~/.config/nexus/hosta" >&2; exit 64; fi
LIMIT="${NEXUS_DEPLOY_LIMIT_S:-4500}"
SKIP_SECURITY_B64=""
APPLY=()
TARGETS="service worker configuration compliance policy backup script-runner change packet-analysis"
while [ $# -gt 0 ]; do
  case "$1" in
    --targets) TARGETS="$2"; shift 2 ;;
    --apply) APPLY+=("$2"); shift 2 ;;
    --skip-security)
      [ $# -ge 2 ] && [ -n "${2//[[:space:]]/}" ] || { echo "--skip-security requires a reason" >&2; exit 64; }
      printf 'EMERGENCY: SECURITY GATE SKIPPED: %s\n' "$2"
      SKIP_SECURITY_B64=$(printf '%s' "$2" | base64 | tr -d '\n')
      shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 64 ;;
  esac
done

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
python3 "$REPO/tools/delivery/module_deploy.py" --validate-targets "$TARGETS" || {
  echo "no changes applied" >&2
  exit 64
}

# The Packet Analysis engine image is built with every deploy; NEXUS_BUILD_PACKET_ANALYSIS_IMAGE=0 skips it.
PA_BUILD="${NEXUS_BUILD_PACKET_ANALYSIS_IMAGE:-1}"
case "$PA_BUILD" in 0|1) ;; *) echo "NEXUS_BUILD_PACKET_ANALYSIS_IMAGE must be 0 or 1" >&2; exit 64 ;; esac
# The script execution image likewise (SCRIPT_EXECUTION_CONTRACT.md Amendment 2026-11-18 (b) item 8).
SX_BUILD="${NEXUS_BUILD_SCRIPT_EXEC_IMAGE:-1}"
case "$SX_BUILD" in 0|1) ;; *) echo "NEXUS_BUILD_SCRIPT_EXEC_IMAGE must be 0 or 1" >&2; exit 64 ;; esac

# Module e2e cadence (module_deploy.py --module-e2e): "edges" (default, PO 2026-12-03), "each", or "off" (no per-module
# e2e during the deploy; the ship's production e2e after the deploy still runs). Same set as module_deploy.MODULE_E2E_MODES.
MODULE_E2E="${NEXUS_MODULE_E2E:-edges}"
case "$MODULE_E2E" in each|edges|off) ;; *) echo "NEXUS_MODULE_E2E must be each, edges or off" >&2; exit 64 ;; esac
# Drain wait (s) for worker/policy while only yield-capable jobs hold the barrier (module_deploy.py --yield-wait-limit);
# 0 = the long --wait-limit throughout.
YIELD_WAIT="${NEXUS_YIELD_WAIT_LIMIT_S:-900}"
case "$YIELD_WAIT" in ''|*[!0-9]*) echo "NEXUS_YIELD_WAIT_LIMIT_S must be a whole number of seconds" >&2; exit 64 ;; esac

# Failure class 40: never start the deploy (its Flyway migrations) while the platform backup's pg_dump holds the database.
. "$REPO/tools/delivery/hosta_ssh.sh"
. "$REPO/tools/delivery/ops/platform_backup_wait.sh"
wait_platform_backup "$HOST"

for m in "${APPLY[@]:-}"; do
  [ -n "$m" ] && scp "${HOSTA_SSH_OPTS[@]}" -q "$m" "$HOST:/tmp/$(basename "$m")"
done
APPLY_NAMES=""
for m in "${APPLY[@]:-}"; do [ -n "$m" ] && APPLY_NAMES="$APPLY_NAMES /tmp/$(basename "$m")"; done

# Since the 2026-09-25 reinstall the host holds no GitHub credential: the code reaches it by a push to its own bare
# repository (/opt/nexus.git), which /opt/nexus (run_build.sh's checkout) pulls from. Both belong to the non-login
# service account `nexus` (docs/operations/HOST_A_RUNBOOK.md §2); the SSH account writes only through sudo -u nexus,
# so the receiving git process runs as that account.
GIT_SSH_COMMAND="ssh ${HOSTA_SSH_OPTS[*]}" git -C "$(dirname "$0")/../.." push -q --receive-pack='sudo -n -u nexus git-receive-pack' "ssh://$HOST/opt/nexus.git" main \
  || { echo "STOP: push to the host repository failed" >&2; exit 6; }

{
  printf 'TEST_RUNNER_DEPENDENCY_RE=%q\n' "$TEST_RUNNER_DEPENDENCY_RE"
  declare -f diff_touches_test_runner_deps maybe_rebuild_test_runner_image
  cat <<'REMOTE'
set -uo pipefail
export KUBECONFIG=$HOME/.kube/config
export NEXUS_SKIP_SECURITY_REASON="$(printf '%s' "$SKIP_SECURITY_B64" | base64 --decode)"
# The committed run_build.sh is canonical: install it when the host copy differs (kept as a dated backup).
if ! git --git-dir=/opt/nexus.git show main:deploy/ui2-image-build/run_build.sh | cmp -s - "$HOME/run_build.sh"; then
  cp -p "$HOME/run_build.sh" "$HOME/run_build.sh.bak-$(date -u +%Y%m%dT%H%MZ)" 2>/dev/null || true
  git --git-dir=/opt/nexus.git show main:deploy/ui2-image-build/run_build.sh > "$HOME/run_build.sh"
  chmod 0755 "$HOME/run_build.sh"
  echo "run_build.sh synchronized from main"
fi
q() { kubectl -n ui2 exec ui2-db-0 -- sh -c "psql -U \"\$POSTGRES_USER\" -d ui2 -Atc \"$1\""; }
export NEXUS_DEPLOY_APPLY_FILES="$APPLY_NAMES"
export NEXUS_DEPLOY_TARGETS="$TARGETS"
export NEXUS_BUILD_PACKET_ANALYSIS_IMAGE="$PA_BUILD"
export NEXUS_BUILD_SCRIPT_EXEC_IMAGE="$SX_BUILD"
export NEXUS_MODULE_E2E="$MODULE_E2E"
export NEXUS_YIELD_WAIT_LIMIT_S="$YIELD_WAIT"
prev_sha=$(git -c safe.directory=/opt/nexus -C /opt/nexus rev-parse HEAD 2>/dev/null || true)
before=$(kubectl -n ui2 get pods --no-headers -o custom-columns=N:.metadata.name | tr '\n' ' ')
lastbuild=$(kubectl -n ui2-build get pods --no-headers --sort-by=.metadata.creationTimestamp 2>/dev/null | grep -E '^ui2-image-build-' | tail -1 | awk '{print $1}')
nohup bash ~/run_build.sh > /tmp/nexus_build.log 2>&1 &
start=$(date +%s)
while true; do
  # Check for the end state every 5 s (was one 15 s sleep: up to 15 s of a finished deploy went unnoticed); the status
  # line below is still printed once per 15 s.
  for _ in 1 2 3; do sleep 5; grep -q '^Done\.' /tmp/nexus_build.log && break; done
  t=$(( $(date +%s) - start ))
  b=$(kubectl -n ui2-build get pods --no-headers --sort-by=.metadata.creationTimestamp 2>/dev/null | grep -E '^ui2-image-build-' | tail -1)
  bname=$(echo "$b" | awk '{print $1}'); bstate=$(echo "$b" | awk '{print $3}')
  [ "$bname" = "$lastbuild" ] && bstate="(waiting for the new build pod)"
  new=$(kubectl -n ui2 get pods --no-headers 2>/dev/null | grep -E "ui2-($(echo "$TARGETS" | tr ' ' '|'))-" | while read n r s rs rest; do case " $before " in *" $n "*) ;; *) echo "$n $r $s $rs";; esac; done)
  echo "t=${t}s build=$bstate new=[$(echo "$new" | tr '\n' ';')]"
  grep -E '^\{"snapshot": "[0-9TZ_a-f]+"\}$' /tmp/nexus_build.log || true
  # run_build.sh ended without "Done." -> it failed or stopped on purpose; say why instead of waiting out the limit
  if ! pgrep -f "bash $HOME/run_build.sh" >/dev/null && ! pgrep -f "bash ~/run_build.sh" >/dev/null && ! grep -q '^Done\.' /tmp/nexus_build.log; then
    grep '^{"passed":' /tmp/nexus_build.log || true
    echo "STOP: run_build.sh ended without Done."; tail -4 /tmp/nexus_build.log | cut -c1-220; exit 5
  fi
  # waiting for in-flight jobs before the worker changes: not a hang, and not counted against the limit
  if tail -1 /tmp/nexus_build.log | grep -q '^Module waiting'; then tail -1 /tmp/nexus_build.log; start=$(( $(date +%s) - t + 15 )); continue; fi
  if [ "$bname" != "$lastbuild" ] && [ "$bstate" = "Error" ]; then
    echo "STOP: build failed"; kubectl -n ui2-build logs "$bname" --tail=4 | cut -c1-220; exit 1
  fi
  if echo "$new" | grep -qE 'CrashLoopBackOff|Error'; then
    p=$(echo "$new" | grep -E 'CrashLoopBackOff|Error' | head -1 | awk '{print $1}')
    echo "STOP: new pod $p is crashing"
    # PO 2026-11-15: pod logs carry raw addresses on HOST-A; what this script prints leaves HOST-A, so mask here.
    kubectl -n ui2 logs "$p" --tail=400 2>/dev/null | grep -E '^Message|ERROR|Exception' | sed -E 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g' | cut -c1-220 | head -5
    exit 2
  fi
  if grep -q '^Done\.' /tmp/nexus_build.log; then echo "UP after ${t}s"; break; fi
  if [ $t -gt "$LIMIT" ]; then echo "STOP: over ${LIMIT}s"; tail -3 /tmp/nexus_build.log; exit 3; fi
done
# Already validated counts from security_host.py (or the not_configured marker); preserve it for the ship caller.
grep -E '^\{"(passed|security_gate)":' /tmp/nexus_build.log || true
grep -E '^\{"snapshot": "[0-9TZ_a-f]+"\}$' /tmp/nexus_build.log || true
# The rollout's holds (module_deploy.py hold_rollout): a running rule change job (G3062), a running Splunk question (G3095).
grep -E '^(Module waiting for rule change|WAIT rule-change|ALERT rule-change|Module waiting for log question|WAIT log-question|ALERT log-question)' /tmp/nexus_build.log || true
# Digits allowed in the name (2026-11-23): `TIMING e2e_image_ready` never reached the ship log; the ship's own filter
# (standalone_orchestrate.py) already takes [a-z_0-9]+.
grep -E '^TIMING [a-z_0-9]+ [0-9]+$' /tmp/nexus_build.log || true
# HTTPS since 2026-09-27 (HTTP answers 301); -k: the local CA is not in the host's trust store.
echo "site $(curl -sk --noproxy '*' -o /dev/null -w '%{http_code}' https://127.0.0.1/)"
echo "schema $(q "select version || ' ' || success from flyway_schema_history order by installed_rank desc limit 1")"
echo "image $(kubectl -n ui2 get deploy ui2-service -o jsonpath='{.spec.template.spec.containers[0].image}' | sed 's/.*@//' | cut -c1-19)"
deployed_sha=$(sed -nE 's/^Done\. Deployed commit: ([0-9a-f]{40}).*/\1/p' /tmp/nexus_build.log | tail -1)
[ -n "$deployed_sha" ] || deployed_sha=$(git -c safe.directory=/opt/nexus -C /opt/nexus rev-parse HEAD 2>/dev/null || true)
maybe_rebuild_test_runner_image /opt/nexus "$prev_sha" "$deployed_sha"
REMOTE
} | ssh "${HOSTA_SSH_OPTS[@]}" "$HOST" "LIMIT=$LIMIT SKIP_SECURITY_B64='$SKIP_SECURITY_B64' APPLY_NAMES='$APPLY_NAMES' TARGETS='$TARGETS' PA_BUILD='$PA_BUILD' SX_BUILD='$SX_BUILD' MODULE_E2E='$MODULE_E2E' YIELD_WAIT='$YIELD_WAIT' bash -s"
