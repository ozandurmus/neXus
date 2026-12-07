#!/usr/bin/env bash
# Runs the in-cluster e2e screen suite on HOST-A (docs/design/E2E_MACHINE_IDENTITY_DRAFT.md, FROZEN):
# builds the runner image from the context the last deploy streamed, runs the Job with that image, prints a summary.
# Exit 0 = all tests passed, 1 = test failures, 2 = the build or the Job could not run.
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
HOST=$(head -1 ~/.config/nexus/hosta)
# Module-selected quick run (module independence phase 2, step 2): NEXUS_E2E_GREP, built by tools/delivery/module_affinity.py,
# narrows the quick set to the smoke tests, the untagged tests and the tests of the touched modules. It travels base64-encoded
# (no quoting through ssh), only in quick mode, and only into the one-off Job: the nightly CronJob and --full stay whole.
GREP_B64=
if [ "$MODE" = quick ] && [ -n "${NEXUS_E2E_GREP:-}" ]; then GREP_B64=$(printf %s "$NEXUS_E2E_GREP" | base64 | tr -d '\n'); fi
scp -q deploy/ui2/70-e2e-job.yaml "$HOST":/tmp/ || exit 2
ssh "$HOST" "bash -s -- $MODE $GREP_B64" <<'REMOTE' 2>&1 | grep -vE "Authorized|Yalnizca|^\*{10}"
set -euo pipefail
MODE=$1
GREP_B64=${2:-}
export KUBECONFIG=$HOME/.kube/config
build_start=$SECONDS
digest=$(python3 /opt/nexus/tools/e2e/hosta_e2e_image.py ensure) || exit 2
printf 'TIMING e2e_image_wait %s\n' "$((SECONDS - build_start))"
python3 - "$digest" "$MODE" "$GREP_B64" <<'PY'
import base64,json,re,sys
s=open('/tmp/70-e2e-job.yaml').read()
job=[d for d in s.split('\n---\n') if re.search(r'^kind: Job$',d,re.M)][0]
job=job.replace('nexus-ui2-e2e:SET_AT_DEPLOY','nexus-ui2-e2e@'+sys.argv[1]).replace('  suspend: true\n','  suspend: false\n',1)
job=job.replace('value: quick', 'value: '+sys.argv[2])
if sys.argv[3]:
    grep=base64.b64decode(sys.argv[3]).decode()
    anchor='            - name: NEXUS_E2E_MODE\n'
    if not re.fullmatch(r'[\x20-\x7e]{1,4000}', grep) or job.count(anchor)!=1:
        print('E2E: WARN e2e_selection_not_applied')  # fail closed: the whole quick set runs
    else:
        job=job.replace(anchor,'            - name: NEXUS_E2E_GREP\n              value: '+json.dumps(grep)+'\n'+anchor,1)
open('/tmp/70-e2e-job.run.yaml','w').write(job)
# The nightly full suite follows the newest runner image.
cron=[d for d in s.split('\n---\n') if re.search(r'^kind: CronJob$',d,re.M)][0]
cron=cron.replace('nexus-ui2-e2e:SET_AT_DEPLOY','nexus-ui2-e2e@'+sys.argv[1]).replace('  suspend: true\n','  suspend: false\n',1)
open('/tmp/70-e2e-cron.run.yaml','w').write(cron)
PY
trap 'rm -f /tmp/70-e2e-job.yaml /tmp/70-e2e-job.run.yaml /tmp/70-e2e-cron.run.yaml' EXIT
# A running CronJob job shares /internal/machine-session with this run: wait for it (bounded, never deleted).
cron_active() { kubectl -n ui2 get jobs -o jsonpath='{range .items[*]}{.metadata.ownerReferences[0].kind}{" "}{.status.active}{"\n"}{end}' 2>/dev/null | grep -c '^CronJob [1-9]' || true; }
waited=0
while [ "$(cron_active)" != "0" ] && [ "$waited" -lt 180 ]; do
  [ "$waited" -eq 0 ] && echo "E2E: WAIT cron_job_active"
  waited=$((waited + 1)); sleep 10
done
run_start=$SECONDS
kubectl -n ui2 delete job ui2-e2e --ignore-not-found >/dev/null
kubectl apply -f /tmp/70-e2e-job.run.yaml >/dev/null
for i in $(seq 1 360); do s=$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.status.succeeded}{.status.failed}'); [ -n "$s" ] && break; sleep 10; done
kubectl -n ui2 logs job/ui2-e2e --tail=300 2>&1 | sed -E 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g' | grep -E '✘|[0-9]+ passed|[0-9]+ failed|flaky|^\s+Error:' | cut -c1-170 | head -40
printf 'TIMING e2e_run %s\n' "$((SECONDS - run_start))"
verdict=1
[ "$(kubectl -n ui2 get job ui2-e2e -o jsonpath='{.status.succeeded}')" = "1" ] && verdict=0
# The nightly CronJob is applied only now, so it never overlaps the one-off job; its result does not change the verdict.
kubectl apply -f /tmp/70-e2e-cron.run.yaml >/dev/null || echo "E2E: WARN cronjob_apply_failed"
if [ "$verdict" = "0" ]; then echo "E2E: PASS"; else echo "E2E: FAIL"; exit 1; fi
REMOTE
