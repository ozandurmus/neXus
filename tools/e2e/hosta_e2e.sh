#!/usr/bin/env bash
# Runs the in-cluster e2e screen suite on HOST-A (docs/design/E2E_MACHINE_IDENTITY_DRAFT.md, FROZEN):
# builds the runner image from the context the last deploy streamed, runs the Job with that image, prints a summary.
# Exit 0 = all tests passed (E2E: PASS), 1 = test failures (E2E: FAIL), 2 = build/job/transport infra failure (E2E: INFRA).
# Ship failure class 47: the remote runner is detached from the SSH session and writes under its own temp dir; if SSH
# exits 255 (transport drop), one bounded reconnect reads the matching Job's .status.succeeded and logs directly.
set -uo pipefail
MODE=${NEXUS_E2E_MODE:-quick}
case "${1:-}" in
  --help|-h) echo "Usage: bash tools/e2e/hosta_e2e.sh [--quick|--full]"; echo "NEXUS_E2E_MODE=quick|full (default quick); nightly CronJob uses full."; exit 0 ;;
  --full) MODE=full ;;
  --quick) MODE=quick ;;
  "") ;;
  *) echo "Unknown option" >&2; exit 2 ;;
esac
if [[ $# -gt 1 || ! "$MODE" =~ ^(quick|full)$ ]]; then echo "Invalid E2E mode or arguments" >&2; exit 2; fi
cd "$(dirname "$0")/../.."
. tools/delivery/hosta_ssh.sh
HOST=$(head -1 ~/.config/nexus/hosta)
RUN_ID="${NEXUS_E2E_RUN_ID:-e2e-$(date -u +%Y%m%d%H%M%S)-$$-$RANDOM}"
if [[ ! "$RUN_ID" =~ ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$ ]]; then echo "Invalid NEXUS_E2E_RUN_ID" >&2; exit 2; fi
# Module-selected quick run (module independence phase 2, step 2): NEXUS_E2E_GREP, built by tools/delivery/module_affinity.py,
# narrows the quick set to the smoke tests, the untagged tests and the tests of the touched modules. It travels base64-encoded
# (no quoting through ssh), only in quick mode, and only into the one-off Job: the nightly CronJob and --full stay whole.
GREP_B64=
if [ "$MODE" = quick ] && [ -n "${NEXUS_E2E_GREP:-}" ]; then GREP_B64=$(printf %s "$NEXUS_E2E_GREP" | base64 | tr -d '\n'); fi
if ! scp "${HOSTA_SSH_OPTS[@]}" -q deploy/ui2/70-e2e-job.yaml "$HOST":/tmp/70-e2e-job."$RUN_ID".yaml; then
  echo "E2E: INFRA scp_failed"
  exit 2
fi
ssh "${HOSTA_SSH_OPTS[@]}" "$HOST" "NEXUS_E2E_RUN_ID='$RUN_ID' bash -s -- $MODE $GREP_B64" <<'REMOTE' 2>&1 | grep -vE "Authorized|Yalnizca|^\*{10}"
set -euo pipefail
MODE=$1
GREP_B64=${2:-}
RUN_ID=$NEXUS_E2E_RUN_ID
RUN_DIR="/tmp/nexus-e2e-$RUN_ID"
mkdir -p "$RUN_DIR"
mv "/tmp/70-e2e-job.$RUN_ID.yaml" "$RUN_DIR/70-e2e-job.yaml"
cat > "$RUN_DIR/run.sh" <<'WORKER'
trap '' HUP PIPE
set -uo pipefail
MODE=$1
GREP_B64=${2:-}
RUN_ID=$3
RUN_DIR=$4
export KUBECONFIG=$HOME/.kube/config
finish() {
  printf '%s\n' "$1" > "$RUN_DIR/exit_code.tmp" && mv "$RUN_DIR/exit_code.tmp" "$RUN_DIR/exit_code"
  exit "$1"
}
build_start=$SECONDS
digest=$(python3 /opt/nexus/tools/e2e/hosta_e2e_image.py ensure) || { echo "E2E: INFRA image_build_failed"; finish 2; }
printf 'TIMING e2e_image_wait %s\n' "$((SECONDS - build_start))"
if ! python3 - "$digest" "$MODE" "$GREP_B64" "$RUN_DIR" "$RUN_ID" <<'PY'
import base64,json,os,re,sys
work = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else '/tmp'
run_id = sys.argv[5] if len(sys.argv) > 5 else ''
s = open(os.path.join(work, '70-e2e-job.yaml')).read() if work != '/tmp' else open('/tmp/70-e2e-job.yaml').read()
job = [d for d in s.split('\n---\n') if re.search(r'^kind: Job$', d, re.M)][0]
job = job.replace('nexus-ui2-e2e:SET_AT_DEPLOY', 'nexus-ui2-e2e@' + sys.argv[1]).replace('  suspend: true\n', '  suspend: false\n', 1)
job = job.replace('value: quick', 'value: ' + sys.argv[2])
if run_id:
    job = job.replace('  name: ui2-e2e\n  namespace: ui2\n',
                      '  name: ui2-e2e\n  namespace: ui2\n  labels:\n    nexus.ui2/e2e-run-id: ' + run_id + '\n', 1)
if sys.argv[3]:
    grep = base64.b64decode(sys.argv[3]).decode()
    anchor = '            - name: NEXUS_E2E_MODE\n'
    if not re.fullmatch(r'[\x20-\x7e]{1,4000}', grep) or job.count(anchor) != 1:
        print('E2E: WARN e2e_selection_not_applied')  # fail closed: the whole quick set runs
    else:
        job = job.replace(anchor, '            - name: NEXUS_E2E_GREP\n              value: ' + json.dumps(grep) + '\n' + anchor, 1)
open(os.path.join(work, '70-e2e-job.run.yaml') if work != '/tmp' else '/tmp/70-e2e-job.run.yaml', 'w').write(job)
# The nightly full suite follows the newest runner image.
cron = [d for d in s.split('\n---\n') if re.search(r'^kind: CronJob$', d, re.M)][0]
cron = cron.replace('nexus-ui2-e2e:SET_AT_DEPLOY', 'nexus-ui2-e2e@' + sys.argv[1]).replace('  suspend: true\n', '  suspend: false\n', 1)
open(os.path.join(work, '70-e2e-cron.run.yaml') if work != '/tmp' else '/tmp/70-e2e-cron.run.yaml', 'w').write(cron)
PY
then
  echo "E2E: INFRA manifest_render_failed"; finish 2
fi
# A running CronJob job shares /internal/machine-session with this run: wait for it (bounded, never deleted).
cron_active() { kubectl -n ui2 get jobs -o jsonpath='{range .items[*]}{.metadata.ownerReferences[0].kind}{" "}{.status.active}{"\n"}{end}' 2>/dev/null | grep -c '^CronJob [1-9]' || true; }
waited=0
while [ "$(cron_active)" != "0" ] && [ "$waited" -lt 180 ]; do
  [ "$waited" -eq 0 ] && echo "E2E: WAIT cron_job_active"
  waited=$((waited + 1)); sleep 10
done
run_start=$SECONDS
kubectl -n ui2 delete job ui2-e2e --ignore-not-found >/dev/null
kubectl apply -f "$RUN_DIR/70-e2e-job.run.yaml" >/dev/null || { echo "E2E: INFRA job_apply_failed"; finish 2; }
for i in $(seq 1 360); do s=$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.status.succeeded}{.status.failed}'); [ -n "$s" ] && break; sleep 10; done
kubectl -n ui2 logs job/ui2-e2e --tail=300 2>&1 | sed -E 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g' | grep -E '✘|[0-9]+ passed|[0-9]+ failed|flaky|^\s+Error:' | cut -c1-170 | head -40
printf 'TIMING e2e_run %s\n' "$((SECONDS - run_start))"
succeeded=$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.status.succeeded}' 2>/dev/null || true)
failed=$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.status.failed}' 2>/dev/null || true)
# The nightly CronJob is applied only now, guarded by an atomic lock dir so worker and reconnect apply it at most once.
if mkdir "$RUN_DIR/cron.applied.lock" 2>/dev/null; then
  kubectl apply -f "$RUN_DIR/70-e2e-cron.run.yaml" >/dev/null || echo "E2E: WARN cronjob_apply_failed"
fi
if [ "$succeeded" = "1" ]; then
  echo "E2E: PASS" > "$RUN_DIR/verdict"
  echo "E2E: PASS"
  finish 0
elif [ -n "$failed" ] && [ "$failed" != "0" ]; then
  echo "E2E: FAIL" > "$RUN_DIR/verdict"
  echo "E2E: FAIL"
  finish 1
else
  echo "E2E: INFRA job_incomplete" > "$RUN_DIR/verdict"
  echo "E2E: INFRA job_incomplete"
  finish 2
fi
WORKER
: > "$RUN_DIR/output.log"
nohup bash "$RUN_DIR/run.sh" "$MODE" "$GREP_B64" "$RUN_ID" "$RUN_DIR" </dev/null >"$RUN_DIR/output.log" 2>&1 &
worker_pid=$!
printf '%s\n' "$worker_pid" > "$RUN_DIR/worker.pid"
tail -n +1 -f "$RUN_DIR/output.log" &
tail_pid=$!
trap 'kill "$tail_pid" 2>/dev/null || true' EXIT
wait "$worker_pid" || true
sleep 1
kill "$tail_pid" 2>/dev/null || true
wait "$tail_pid" 2>/dev/null || true
rc=$(cat "$RUN_DIR/exit_code" 2>/dev/null || echo 2)
rm -rf "$RUN_DIR"
exit "$rc"
REMOTE
ssh_rc=${PIPESTATUS[0]}
if [ "$ssh_rc" -eq 0 ]; then exit 0; fi
if [ "$ssh_rc" -eq 1 ]; then exit 1; fi
if [ "$ssh_rc" -ne 255 ]; then
  [ "$ssh_rc" -ne 2 ] && echo "E2E: INFRA remote_error (exit $ssh_rc)"
  exit 2
fi

# Transport drop (ssh exit 255): reconnect once (bounded) and read the matching Job's verdict and logs directly.
echo "E2E: RECONNECT after ssh transport failure (exit 255)"
delay=${NEXUS_E2E_RECONNECT_DELAY_S:-5}
[ "$delay" -gt 0 ] 2>/dev/null && sleep "$delay"
ssh "${HOSTA_SSH_OPTS[@]}" "$HOST" "bash -s -- $RUN_ID" <<'RECONNECT' 2>&1 | grep -vE "Authorized|Yalnizca|^\*{10}"
set -uo pipefail
RUN_ID=$1
RUN_DIR="/tmp/nexus-e2e-$RUN_ID"
export KUBECONFIG=$HOME/.kube/config
worker_pid=$(cat "$RUN_DIR/worker.pid" 2>/dev/null || true)
for i in $(seq 1 60); do
  job_run_id=$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.metadata.labels.nexus\.ui2/e2e-run-id}' 2>/dev/null || true)
  [ "$job_run_id" = "$RUN_ID" ] && break
  [ -f "$RUN_DIR/exit_code" ] && break
  if [ -z "$worker_pid" ] || ! kill -0 "$worker_pid" 2>/dev/null; then break; fi
  sleep 5
done
job_run_id=$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.metadata.labels.nexus\.ui2/e2e-run-id}' 2>/dev/null || true)
if [ "$job_run_id" != "$RUN_ID" ]; then
  if [ -z "$worker_pid" ] || ! kill -0 "$worker_pid" 2>/dev/null; then rm -rf "$RUN_DIR"; fi
  echo "E2E: INFRA job_run_id_mismatch"
  exit 2
fi
for i in $(seq 1 360); do
  s=$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.status.succeeded}{.status.failed}' 2>/dev/null || true)
  [ -n "$s" ] && break
  sleep 10
done
job_run_id=$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.metadata.labels.nexus\.ui2/e2e-run-id}' 2>/dev/null || true)
if [ "$job_run_id" != "$RUN_ID" ]; then
  echo "E2E: INFRA job_run_id_mismatch"
  exit 2
fi
kubectl -n ui2 logs job/ui2-e2e --tail=300 2>&1 | sed -E 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g' | grep -E '✘|[0-9]+ passed|[0-9]+ failed|flaky|^\s+Error:' | cut -c1-170 | head -40
succeeded=$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.status.succeeded}' 2>/dev/null || true)
failed=$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.status.failed}' 2>/dev/null || true)
if [ -f "$RUN_DIR/70-e2e-cron.run.yaml" ] && mkdir "$RUN_DIR/cron.applied.lock" 2>/dev/null; then
  kubectl apply -f "$RUN_DIR/70-e2e-cron.run.yaml" >/dev/null || echo "E2E: WARN cronjob_apply_failed"
fi
if [ -z "$worker_pid" ] || ! kill -0 "$worker_pid" 2>/dev/null; then rm -rf "$RUN_DIR"; fi
if [ "$succeeded" = "1" ]; then
  echo "E2E: PASS"
  exit 0
elif [ -n "$failed" ] && [ "$failed" != "0" ]; then
  echo "E2E: FAIL"
  exit 1
else
  echo "E2E: INFRA job_incomplete"
  exit 2
fi
RECONNECT
rec_rc=${PIPESTATUS[0]}
if [ "$rec_rc" -eq 0 ]; then exit 0; fi
if [ "$rec_rc" -eq 1 ]; then exit 1; fi
[ "$rec_rc" -ne 2 ] && echo "E2E: INFRA ssh_reconnect_failed (exit $rec_rc)"
exit 2
