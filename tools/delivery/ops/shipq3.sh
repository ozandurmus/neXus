#!/bin/bash
# Usage: shipq.sh <out-file> <wait-for-out-or-""> <branch> <title> <notes> <logname> [extra ship args...]
# Waits for the previous chain, avoids job windows, unit-tests the rebased branch, then ships it.
# Pretest reuse (PO decision record 2026-11-24 D3, PO 2026-11-25 option A): when every item of the batch carries
# harness=PASS and a harness report that is a PASS for the exact tree being shipped (pretest_reuse.py, which applies the
# harness's own --reuse-report logic), the verdict is written without running jt.sh. Otherwise the pretest runs as
# before. The ship out file says which path was taken: "PRETEST reused harness report: ...", "PRETEST partial: ..." or
# "PRETEST ran: ...".
# Partial (PO 2026-12-25): when every item passed its check and only shared paths moved or both sides changed the same
# files, pretest_reuse.py answers 3 with a narrow selection (pretest_partial.py) and jt.sh runs that instead of the whole
# selection; the line is "PRETEST partial: <reason>, <n> test classes, <m> frontend files".
# NEXUS_SHIP_ITEMS names the batch's ship entries (ship-runner.sh: ship-queue/inflight/<id>).
# Single-tree reuse (PO decision record 2026-12-02 policy 7): a reused harness report turns the pretest into a smoke --
# the project-state governance checks jt.sh runs first (the tests on HOST-A, class 53; NEXUS_PRETEST_SMOKE overrides); the
# preview still builds the image from the tree and runs its e2e. Its out-file line is "PRETEST smoke ...".
# Ship windows (decision (2) of the same record): the merge never holds; only the rollout waits for its slot at a job
# window start, in standalone_orchestrate.py (_rollout_slot_wait). The settings are exported to it below.
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
S=$OPS_STATE/logs; J=$OPS_STATE; REPO=$OPS_REPO

# pretest_decide <worktree> <items-dir> [main-ref] [scope]: sets PRETEST_PATH (reused|partial|ran), PRETEST_WHY and, for
# partial, PRETEST_SELECTION; prints the log line. The partial answer needs <scope> (the batch's scope JSON).
# With main-ref (the ref the lane was rebased onto) a harness PASS is also reused when main moved without touching the
# lane (PO 2026-12-05; pretest_reuse.py): the pretest is then the smoke, never a second test pass.
pretest_decide() {
  local why="" rc=1
  PRETEST_SELECTION=""
  if [ -n "$2" ]; then
    why=$(python3 "$OPS_DIR/pretest_reuse.py" --worktree "$1" --items "$2" ${3:+--main-ref "$3"} ${4+--scope "$4"} 2>&1)
    rc=$?
  fi
  if [ "$rc" = 0 ]; then
    PRETEST_PATH=reused; PRETEST_WHY=$why; echo "PRETEST reused harness report: $why"
    return
  fi
  if [ "$rc" = 3 ]; then
    PRETEST_SELECTION=$(printf '%s\n' "$why" | tail -1)
    case "$PRETEST_SELECTION" in
      '{"scope": "partial"'*)
        PRETEST_PATH=partial; PRETEST_WHY=$(printf '%s\n' "$why" | tail -2 | head -1)
        echo "PRETEST partial: $PRETEST_WHY"
        return ;;
    esac
    PRETEST_SELECTION=""
  fi
  PRETEST_PATH=ran; PRETEST_WHY=${why:-no batch items given}; echo "PRETEST ran: $PRETEST_WHY"
}
# pretest_record <jt-output>: the line for the ship log (class 21, G1611): where the pretest ran and for how long. jt.sh's
# last PRETEST-CARRIER line (carrier=hosta | infra | mac, duration_s=N); no such line = the smoke of a reused
# harness report (the tests ran in the lane harness) or a pretest command that does not say.
pretest_record() {
  local line; line=$(grep '^PRETEST-CARRIER ' "$1" 2>/dev/null | tail -1)
  if [ -n "$line" ]; then echo "PRETEST ${line#PRETEST-CARRIER }"
  elif [ "${PRETEST_PATH:-ran}" = reused ]; then echo "PRETEST carrier=none (smoke only; the tests ran in the lane harness)"
  else echo "PRETEST carrier=unknown"; fi
}
# pretest_green <jt-output>: the jt.sh verdict (fail closed: no "failures 0" line is a failure).
pretest_green() { grep -q "failures 0" "$1" && ! grep -qE "FAIL COMPILE|tsc-FAIL|tools-FAIL|vitest-FAIL" "$1"; }
# Class 53 (2026-12-11: no check of any kind on the PO's Mac): the smoke's static index checks run here; its governance
# TESTS (project-state, size and cold-start budgets) are the governance phase of one HOST-A pod run (jt_hosta.py --smoke,
# origin pretest). HOST-A without a verdict is a failed smoke (`tools-FAIL smoke INFRA`), never a Mac run.
# PO 2026-12-10: no test on the Mac. The smoke's governance pytest is the pod's governance phase (jt_hosta.py --governance-only,
# prints tools-ok / tools-FAIL, exit 1 on a failed phase, FAIL INFRA + exit 10 without a verdict); the history index render
# and the queue check are non-test checks and stay local. The phase runs on the tree being shipped, not on the harness
# report's tree: main may have moved since the lane's run.
PRETEST_SMOKE_LOCAL='python3 tools/delivery/build_history_index.py --check && python3 tools/delivery/project_queue.py check'
PRETEST_SMOKE_MAC="python3 -m pytest -q -p no:cacheprovider tools/tests/test_live_project_governance.py tools/tests/test_project_files_budget.py && $PRETEST_SMOKE_LOCAL"
PRETEST_SMOKE_HOSTA="$PRETEST_SMOKE_LOCAL && python3 \"$OPS_DIR/jt_hosta.py\" \"\$PWD\" \"\" \"\" --governance-only"
# NEXUS_JT_CARRIER=mac (set on purpose) keeps the old Mac pytest smoke as the explicit opt-in carrier.
if [ "${NEXUS_JT_CARRIER:-hosta}" = mac ]; then PRETEST_SMOKE_DEFAULT=$PRETEST_SMOKE_MAC; else PRETEST_SMOKE_DEFAULT=$PRETEST_SMOKE_HOSTA; fi
# pretest_smoke <worktree> <output>: 0 = green; the smoke of a tree whose harness PASS report is reused.
pretest_smoke() {
  local log rc hrc=0
  log=$(cd "$1" && bash -c "${NEXUS_PRETEST_SMOKE:-$PRETEST_SMOKE_DEFAULT}" 2>&1); rc=$?
  if [ "$rc" != 0 ]; then
    hrc=$rc
    if printf '%s\n' "$log" | grep -q 'FAIL INFRA\|carrier=infra'; then hrc=10; fi
  fi
  { echo "PRETEST smoke (harness report reused: $PRETEST_WHY)"; printf '%s\n' "$log" | tail -40
    if [ "$rc" = 0 ] && [ "$hrc" = 0 ]; then echo "smoke-ok"
    elif [ "$hrc" = 10 ]; then echo "tools-FAIL smoke INFRA (HOST-A gave no governance verdict; not run on this machine)"
    else echo "tools-FAIL smoke (exit $rc, HOST-A governance exit $hrc)"; fi; } > "$2"
  [ "$rc" = 0 ] && [ "$hrc" = 0 ]
}
# pretest_execute <worktree> <scope> <base-ref> <output>: 0 = green. A reused harness PASS runs only the smoke; a partial
# one runs jt.sh with the narrow selection in place of the scope.
pretest_execute() {
  local scope=$2
  if [ "${PRETEST_PATH:-ran}" = reused ]; then pretest_smoke "$1" "$4"; return; fi
  [ "${PRETEST_PATH:-ran}" = partial ] && scope=$PRETEST_SELECTION
  bash "${NEXUS_JT:-$OPS_DIR/jt.sh}" "$1" "$scope" "$3" > "$4" 2>&1
  pretest_green "$4"
}
# pretest_run_recorded <worktree> <scope> <base-ref> <output>: pretest_execute, then its carrier line into the ship log.
pretest_run_recorded() { pretest_execute "$@"; local rc=$?; pretest_record "$4" >> "$OUT"; return $rc; }
# batch_all_hotfix <items-dir>: 0 when the batch has at least one ship entry and every entry carries hotfix=1.
batch_all_hotfix() {
  local f n=0
  [ -n "$1" ] && [ -d "$1" ] || return 1
  for f in "$1"/*.ship; do
    [ -e "$f" ] || continue
    n=$((n + 1)); grep -q '^hotfix=1' "$f" || return 1
  done
  [ "$n" -gt 0 ]
}
# prev_failed_after_merge <previous-out-file>: 0 when that ship merged (its log, <out>.log beside <out>.out, has the
# "merged" line) and ended FAILED, not SHIPPED.
prev_failed_after_merge() {
  grep -q '^FAILED' "$1" 2>/dev/null && ! grep -q '^SHIPPED' "$1" 2>/dev/null && grep -q '"merged": "' "${1%.out}.log" 2>/dev/null
}
# renumber_stale_migrations <worktree> <base-ref> [repo] [branch]: if the branch added db/migration/V<n>__*.sql at or
# below <base-ref>'s highest Flyway version, git mv them above it and update matching version literals in branch-touched files.
renumber_stale_migrations() {
  local wt=$1 base=$2 repo=${3:-} br=${4:-} msg
  msg=$(python3 - "$wt" "$base" <<'PY'
import os, re, subprocess, sys
wt, base = sys.argv[1], sys.argv[2]
def git(*args):
    return subprocess.check_output(["git", "-C", wt, *args], text=True)
mx = 0
for p in git("ls-tree", "-r", "--name-only", base).splitlines():
    m = re.search(r"db/migration/V(\d+)__", p)
    if m:
        mx = max(mx, int(m.group(1)))
stale = []
for p in git("diff", "--name-only", "--diff-filter=A", f"{base}..HEAD").splitlines():
    m = re.match(r"^(.*db/migration/)V(\d+)__(.+\.sql)$", p)
    if m and int(m.group(2)) <= mx:
        stale.append((int(m.group(2)), m.group(1), m.group(3), p))
if not stale:
    sys.exit(0)
stale.sort()
touched = [p for p in git("diff", "--name-only", f"{base}..HEAD").splitlines() if p]
renames = []
next_v = mx + 1
for old_v, prefix, tail, old_p in stale:
    new_p = f"{prefix}V{next_v}__{tail}"
    subprocess.check_call(["git", "-C", wt, "mv", old_p, new_p])
    renames.append((old_v, next_v, old_p, new_p))
    touched = [new_p if p == old_p else p for p in touched]
    next_v += 1
for rel in touched:
    fp = os.path.join(wt, rel)
    if not os.path.isfile(fp):
        continue
    try:
        raw = open(fp, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        continue
    updated = raw
    for old_v, new_v, _, _ in renames:
        updated = re.sub(rf"(?<![A-Za-z0-9_])V{old_v}__", f"V{new_v}__", updated)
        updated = re.sub(rf"(?<![A-Za-z0-9_])V{old_v}(?![A-Za-z0-9_])", f"V{new_v}", updated)
    if updated != raw:
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(updated)
        subprocess.check_call(["git", "-C", wt, "add", rel])
desc = ", ".join(f"V{o}->V{n}" for o, n, _, _ in renames)
print(f"MIGRATION auto-renumbered ({desc}) above V{mx}")
PY
  ) || return 1
  [ -n "$msg" ] || return 0
  local an ae
  an=$(git -C "$wt" config user.name 2>/dev/null || echo "nexus-ops")
  ae=$(git -C "$wt" config user.email 2>/dev/null || echo "$OPS_NOREPLY")
  ( cd "$wt" && GIT_AUTHOR_NAME="$an" GIT_AUTHOR_EMAIL="$ae" GIT_COMMITTER_NAME="$an" GIT_COMMITTER_EMAIL="$ae" \
      git commit -q --no-verify -m "Auto-renumber stale migration(s) above main" -m "$msg" ) || return 1
  if [ -n "$repo" ] && [ -n "$br" ]; then
    git -C "$repo" branch -f "$br" "$(git -C "$wt" rev-parse HEAD)" || return 1
  fi
  echo "$msg${br:+ for $br}"
}
# rebase_with_rendered_ours <worktree> <base-ref> <repo> <branch>: rebase onto <base-ref>; when plain git rebase clashes
# on rendered bookkeeping files (or project/*.json), drop the branch's rendered-file edits ("ours = re-render"), merge
# project/*.json by id and re-render on <base-ref>.
rebase_with_rendered_ours() {
  local wt=$1 base=$2 repo=$3 br=$4 mb patch rc uu jm rr msg an ae
  if git -C "$wt" rebase -q "$base" >/dev/null 2>&1; then return 0; fi
  git -C "$wt" rebase --abort >/dev/null 2>&1 || true
  mb=$(git -C "$wt" merge-base "$br" "$base" 2>/dev/null) || return 1
  msg=$(git -C "$wt" log -1 --format=%B "$br" 2>/dev/null) || return 1
  git -C "$wt" checkout -q --detach "$base" || return 1
  patch=$(mktemp)
  git -C "$wt" diff --binary "$mb" "$br" -- . \
    ':(exclude)project/QUEUE.md' \
    ':(exclude)docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md' \
    ':(exclude)docs/history/INDEX.md' \
    ':(exclude)docs/repo_inventory.csv' \
    ':(exclude)tools/security/aiview_leak_audit/routes.json' > "$patch"
  rc=0
  if [ -s "$patch" ]; then
    git -C "$wt" apply -3 --index "$patch" >/dev/null 2>&1 || rc=$?
  fi
  rm -f "$patch"
  uu=$(git -C "$wt" diff --name-only --diff-filter=U)
  jm=$(printf '%s\n' "$uu" | grep -E '^project/(backlog\.json|archive/backlog_terminal[^/]*\.json|java_product_plan\.json)$' || true)
  if [ -n "$jm" ] && (cd "$wt" && python3 "$OPS_DIR/project_json_merge.py" "$mb" "$br" $jm >/dev/null 2>&1); then
    (cd "$wt" && git add -- $jm)
    uu=$(git -C "$wt" diff --name-only --diff-filter=U)
    [ -z "$uu" ] && rc=0
  fi
  if [ "$rc" != 0 ] || [ -n "$uu" ]; then
    git -C "$wt" reset -q --hard "$base"; git -C "$wt" clean -fdq
    return 1
  fi
  rr=$(python3 "$OPS_DIR/../rendered_files.py" render --root "$wt" 2>/dev/null) || rr=""
  [ -n "$rr" ] && (cd "$wt" && git add -- $rr)
  if ! git -C "$wt" diff --cached --quiet; then
    an=$(git -C "$wt" config user.name 2>/dev/null || echo "nexus-ops")
    ae=$(git -C "$wt" config user.email 2>/dev/null || echo "$OPS_NOREPLY")
    (cd "$wt" && GIT_AUTHOR_NAME="$an" GIT_AUTHOR_EMAIL="$ae" GIT_COMMITTER_NAME="$an" GIT_COMMITTER_EMAIL="$ae" \
      git commit -q --no-verify -m "$msg") || return 1
  fi
  git -C "$repo" branch -f "$br" "$(git -C "$wt" rev-parse HEAD)" || return 1
  echo "RENDER-OURS $br: rebased onto main with ours = re-render${rr:+ ($(printf '%s\n' "$rr" | tr '\n' ' '))}"
  return 0
}
# image_transfer_fault <ship log>: 0 only when the deploy stopped because a download broke off during an image build,
# after the builder's retries (standalone_orchestrate.py writes the fixed word), and no module had changed yet. That is
# the environment's failure: no blame, no rollback, no revert; ship-runner.sh queues the entry once more.
image_transfer_fault() {
  [ -f "$1" ] && grep -qE 'deploy failed \(rc=[0-9]+\) IMAGE_TRANSFER_FAULT;' "$1" && ! ship_live_service_changed "$1"
}
# nothing_applied <ship log>: 0 only when the deploy script reported that it stopped before any change
# (standalone_orchestrate.py writes NOTHING_APPLIED from its "no changes applied") and no module had changed.
nothing_applied() {
  [ -f "$1" ] && grep -qE '^deploy failed \(rc=[0-9]+\) NOTHING_APPLIED;' "$1" && ! ship_live_service_changed "$1"
}
# Sourced (tests): functions only.
[ "${BASH_SOURCE[0]}" = "$0" ] || return 0
OUT=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); WAIT=$2; BR=$3; TITLE=$4; NOTES=$5; LOG=$6; shift 6
# Ship windows (PO decision record 2026-12-02 decision (2); supersedes the 2026-10-16 merge/deploy hold in hours
# 00/02/06/12/18 from :40 of the hour before, its 2026-11-22 narrowing and the 2026-11-23 WINDOW_TRIAL): the merge never
# holds. Only the production rollout waits, for rollout_slot_min minutes at each job window start in ship_window_starts
# (zone ship_window_tz; rollout_lead_min = minutes from the deploy start to the pod rollout). Settings, not constants.
export NEXUS_SHIP_WINDOWS="$(ops_setting ship_windows 1)"
export NEXUS_SHIP_WINDOW_STARTS="$(ops_setting ship_window_starts '00:00 02:00 06:00 12:00 18:00')"
export NEXUS_SHIP_WINDOW_TZ="$(ops_setting ship_window_tz Europe/Istanbul)"
export NEXUS_ROLLOUT_SLOT_MIN="$(ops_setting rollout_slot_min 10)"
export NEXUS_ROLLOUT_LEAD_MIN="$(ops_setting rollout_lead_min 7)"
# Nightly e2e hold (review 2026-12-02): the ui2-e2e CronJob runs at 02:00 Europe/Istanbul (deploy/ui2/70-e2e-job.yaml)
# and a deploy's production e2e running beside it makes one of them lose its machine session. The rollout (and so the
# production e2e right after it) does not land inside nightly_e2e_hold ("HH:MM-HH:MM", several separated by commas;
# "off" disables), zone ship_window_tz. A setting, not a constant; moving the CronJob would be a deploy/ change.
export NEXUS_NIGHTLY_E2E_HOLD="$(ops_setting nightly_e2e_hold '01:55-02:20')"
# Pre-merge security pregate (PO decision record 2026-12-02 decision (3), amended by the review of 2026-12-02): it stays
# ON until lane 20261202-0547-G1599-D47-ops-harness-one-gate-list-and-class-checks ships per-lane semgrep/gitleaks in the
# lane harness; only that lane may turn it off (security_pregate_premerge=0 in delivery-settings.conf).
export NEXUS_SECURITY_PREGATE_PREMERGE="$(ops_setting security_pregate_premerge 1)"
export NEXUS_PRETEST_TIMEOUT_S=9000
# GitHub's PR checks are tracking only (PO 2026-12-05): 1 = the ship does not wait for them (standalone_orchestrate.py).
export NEXUS_PR_CHECKS_ADVISORY="$(ops_setting pr_checks_advisory 0)"
[ -n "$WAIT" ] && until grep -qE "^DONE|^FAILED" "$WAIT" 2>/dev/null; do sleep 60; done
[ -n "$WAIT" ] && grep -q "^FAILED" "$WAIT" && ! grep -q "^SHIPPED" "$WAIT" && { echo "FAILED $BR: previous ship in the chain failed; stopped" >> $OUT; echo DONE >> $OUT; exit 1; }
# Wait for another ship/deploy, but never silently for hours (2026-11-04: a leftover process held a chain 01:30-06:50).
# Only real processes count: agy/claude prompts that merely mention these names do not (2026-11-15), and neither does an
# ssh whose inline command text names them (class 48, 2026-12-09: lanes run hosta_test_run.py, whose host-side script
# text mentions hosta_deploy.sh; a real deploy is the local bash process, never the bare ssh).
busy() { for p in $(pgrep -f "hosta_deploy.sh|module_deploy.py|standalone_orchestrate.py ship|tools/e2e/hosta_e2e.sh"); do ps -o comm= -p $p | grep -qE "agy|claude|[Pp]ython.*argon|node|^ssh$|/ssh$" && continue; ps -o command= -p $p | head -1 | grep -qE "argon_task|agy -p" && continue; return 0; done; return 1; }
# Pipelined (ship-runner, PO 2026-11-22): NEXUS_SHIP_AFTER names the previous ship's out file. That ship has already
# merged; this one runs its preview and unit tests during that ship's deploy, and its verdict file (which gates the
# merge) is written only after that ship ends. So no busy wait here.
AFTER=${NEXUS_SHIP_AFTER:-}
waited=0; while [ -z "$AFTER" ] && busy; do
  sleep 30; waited=$((waited + 30))
  if [ $waited -ge 900 ]; then echo "FAILED $BR: another ship/deploy still running after 15 min: $(pgrep -fl 'hosta_deploy.sh|module_deploy.py|standalone_orchestrate.py ship|tools/e2e/hosta_e2e.sh' | cut -c1-160 | tr '\n' ' ')" >> $OUT; echo DONE >> $OUT; exit 1; fi
done
# Fetch main into a ref of this ship only (--refmap= stops the opportunistic origin/main update). Two ships pipelined
# and main-green fetching into origin/main at once made one fetch fail "cannot lock ref" after a merge (375, 2026-11-24).
M=refs/shipq/$LOG
fetchm() { local i; for i in 1 2 3; do git -C "$REPO" fetch -q --refmap= origin "+refs/heads/main:$M" && return 0; sleep 5; done; return 1; }
W=$S/pretest-wt-$LOG; git -C "$REPO" worktree remove --force $W >/dev/null 2>&1
fetchm && git -C "$REPO" worktree add -q --detach $W "$BR" && rebase_with_rendered_ours "$W" "$M" "$REPO" "$BR" >> "$OUT" \
  || { echo "FAILED $BR: does not rebase on main" >> $OUT; echo DONE >> $OUT; exit 1; }
# New migrations must be above the highest version already on main; auto-renumber stale V<n>__ versions before failing closed.
if ! renumber_stale_migrations "$W" "$M" "$REPO" "$BR" >> "$OUT"; then
  echo "FAILED $BR: failed to auto-renumber stale migration(s)" >> $OUT; echo DONE >> $OUT; exit 1
fi
mx=$(git -C "$REPO" ls-tree -r --name-only $M | grep -oE 'db/migration/V[0-9]+__' | grep -oE '[0-9]+' | sort -n | tail -1)
low=$(git -C $W diff --name-only --diff-filter=A $M HEAD | grep -oE 'db/migration/V[0-9]+__' | grep -oE '[0-9]+' | awk -v m="$mx" '$1<=m' | tr '\n' ' ')
[ -z "$low" ] || { echo "FAILED $BR: new migration version(s) $low not above main's V$mx" >> $OUT; echo DONE >> $OUT; exit 1; }
# Rendered bookkeeping files first (cheap, and it may move the branch); the Java/vitest run then goes to the background
# and the ship waits for its verdict only just before the merge (--await-pretest), so it overlaps the 8-minute preview.
if ! python3 "$OPS_DIR/../rendered_files.py" check --root "$W" >/dev/null 2>&1; then
  rr=$(python3 "$OPS_DIR/../rendered_files.py" render --root "$W" 2>/dev/null) || rr=""
  if [ -n "$rr" ]; then
    (cd $W && git add -- $rr \
      && git -c user.name="$(git config user.name)" -c user.email="$(git config user.email)" commit -q -m "Re-render bookkeeping files on the current main" -m "Co-Authored-By: Claude Opus 5.5 <$OPS_NOREPLY>" \
      && git -C "$REPO" branch -f "$BR" "$(git -C $W rev-parse HEAD)") \
      && echo "INDEX re-rendered for $BR (ours = re-render): $(printf '%s\n' "$rr" | tr '\n' ' ')" >> $OUT
  fi
fi
VERDICT=$S/pretest-$LOG.verdict; rm -f $VERDICT
# Structured failure record beside the ship log (lane G1616): jt.sh writes the failing tests there; the ship runner
# completes it from the logs when the batch fails and names the culprit from it.
export NEXUS_FAILURES_JSON=$S/$LOG.failures.json; rm -f "$NEXUS_FAILURES_JSON"
ITEMS=${NEXUS_SHIP_ITEMS-$OPS_STATE/ship-queue/inflight/${LOG#ship-}}
# Scoped tests for a narrow diff (module + dependents + architecture-tests); anything unusual selects the full suite.
# The batch is scoped as the union of its lanes' scopes (module independence phase 2 step 1, PO D6 2026-12-07): every item's
# own branch is named with --lane; pretest_scope.py adds a "(batch-only)" group for any path no lane diff has, and scopes the
# whole batch diff instead when a lane's diff cannot be read. No item entries: the whole batch diff, as before.
LANE_ARGS=()
if [ -n "$ITEMS" ] && [ -d "$ITEMS" ]; then
  for f in "$ITEMS"/*.ship; do [ -e "$f" ] || continue; lb=$(grep -E '^branch=' "$f" | tail -1 | cut -d= -f2-); [ -n "$lb" ] && LANE_ARGS+=(--lane "$lb"); done
fi
SCOPE=$(cd $W && python3 tools/delivery/pretest_scope.py --repo $W --base $M --branch HEAD ${LANE_ARGS[@]+"${LANE_ARGS[@]}"} 2>/dev/null)
[ "${NEXUS_PRETEST_FULL:-0}" = 1 ] && SCOPE='{"scope": "full"}'
# One line in the ship log: the daytime related selection or the wide set, why, and the nightly state (PO 2026-12-25).
printf '%s' "$SCOPE" | python3 -c 'import json,sys
r = json.load(sys.stdin).get("related") or {}
print("TEST SELECTION %s: %s | %s" % ("related" if r.get("on") else "wide", r.get("why", "-"), r.get("nightly", "nightly: not asked")))' >> $OUT 2>/dev/null
# NEXUS_PRETEST_FULL=1 asks for the full suite: never reuse then.
[ "${NEXUS_PRETEST_FULL:-0}" = 1 ] && ITEMS=""
pretest_decide $W "$ITEMS" $M "$SCOPE" >> $OUT
( if pretest_run_recorded $W "$SCOPE" "$M" $S/pretest-$LOG.out; then
    [ -n "$AFTER" ] && until grep -q "^DONE" "$AFTER" 2>/dev/null; do sleep 15; done
    # The ship ahead was rolled back: main still holds its change until the queued revert ships, so do not merge on it.
    if [ -n "$AFTER" ] && grep -q "^ROLLED BACK" "$AFTER"; then echo "FAIL previous ship rolled back; not merged on top of it" > $VERDICT
    # The ship ahead merged and then failed (e.g. its deploy security gate): main is red until its fix ships
    # (ship-runner.sh sets MAIN_RED), so do not merge on it either.
    elif [ -n "$AFTER" ] && prev_failed_after_merge "$AFTER"; then echo "FAIL previous ship failed after its merge; not merged on top of it" > $VERDICT
    else echo PASS > $VERDICT; fi
  else echo "FAIL unit tests ($(grep -E 'java tests|FAIL' $S/pretest-$LOG.out | head -4 | tr '\n' ' '))" > $VERDICT; fi ) &
PRETEST_PID=$!
cd "$REPO" && git checkout -q main && fetchm && git merge -q --ff-only $M
# A branch pushed by an earlier attempt makes the ship's own push non-fast-forward (pre-push hook); start clean.
gh pr list --head "$BR" --state open --json number -q '.[].number' 2>/dev/null | xargs -I{} gh pr close {} --comment "Superseded by a re-ship of the same branch." >/dev/null 2>&1
git push -q origin --delete "$BR" >/dev/null 2>&1
SKIP_ARGS=()
if [ "$(ops_setting skip_deploy_security_blocker 1)" = "1" ] && ! printf '%s\n' "$@" | grep -qx -- '--skip-security'; then
  SKIP_ARGS+=(--skip-security "PO 2026-12-03: air-gapped local server; Trivy report-only")
fi
if [ "$(ops_setting skip_preview_e2e 1)" = "1" ] && ! printf '%s\n' "$@" | grep -qx -- '--no-preview-e2e'; then
  SKIP_ARGS+=(--no-preview-e2e "PO 2026-12-03: skip live-DB-copy preview until golden snapshot")
fi
# A batch whose items all carry hotfix=1 skips the preview e2e (PO 2026-12-05); production e2e and the automatic rollback stay.
if batch_all_hotfix "$ITEMS" && ! printf '%s\n' "$@" | grep -qx -- '--no-preview-e2e' \
   && ! printf '%s\n' "${SKIP_ARGS[@]}" | grep -qx -- '--no-preview-e2e'; then
  SKIP_ARGS+=(--no-preview-e2e "hotfix fast path (PO 2026-12-05)")
fi
MODULE_E2E_SETTING="$(ops_setting module_e2e edges)"
NEXUS_MODULE_E2E=${NEXUS_MODULE_E2E:-$MODULE_E2E_SETTING} python3 scripts/standalone_orchestrate.py ship --branch "$BR" --title "$TITLE" --notes "$NOTES" --await-pretest $VERDICT "${SKIP_ARGS[@]}" "$@" > $S/$LOG.log 2>&1
wait $PRETEST_PID; git -C "$REPO" worktree remove --force $W >/dev/null 2>&1
# Automatic rollback (PO 2026-11-22: "sorun varsa 5 dk da geri alabilmek"): the change reached production (merged and
# modules replaced) but the deploy failed or the production e2e did not pass -> restore the previous release, queue a
# revert of the merged commit as the next ship, and resume the runner. A failure before any module changed rolls nothing.
# Ship failure class 47: an unresolved e2e transport/infra failure ("e2e": "INFRA") does NOT roll back a good deploy
# unless the deploy itself failed; ship-runner.sh treats it as INFRA (re-queue, no blame, no fix lane).
infra_reason=""
image_fault=0; image_transfer_fault "$S/$LOG.log" && image_fault=1
# A dirty host checkout: named before the merge (host_dirty), or a deploy that changed nothing (not_applied). Neither is a
# lane's fault or an infrastructure fault: no rollback, no revert, no fix lane; ship-runner.sh pauses with the reason.
host_dirty=$(grep -m1 '^HOST_TREE_DIRTY ' "$S/$LOG.log" 2>/dev/null | cut -c1-400)
not_applied=0; nothing_applied "$S/$LOG.log" && not_applied=1
# Only a batch that did NOT pass is classified; a passing batch never pauses or rolls back on a word in its log.
if [ $image_fault = 0 ] && [ -z "$host_dirty" ] && [ $not_applied = 0 ] && ! grep -q '"e2e": "pass"' $S/$LOG.log \
   && ! { grep -q '"fast_path": "docs_only", "deployed": false' $S/$LOG.log && grep -q '"merged": "' $S/$LOG.log; }; then
  infra_reason=$(ship_infra_reason "$S/$LOG.log")
fi
if [ $image_fault = 1 ]; then
  echo "ENV_FAILURE $BR: BLAME none: IMAGE_TRANSFER_FAULT (a download broke off during an image build; nothing was rolled out)" >> $OUT
elif [ -n "$infra_reason" ]; then
  echo "INFRA $BR: $infra_reason" >> $OUT
  # Class 9: while the test server cannot be reached nothing is paused (ship-runner.sh keeps the items queued and waits);
  # a changed live service or a merged batch still pauses for a person.
  if ship_live_service_changed "$S/$LOG.log" || grep -q '"merged": "' "$S/$LOG.log" || server_reachable fresh; then
    pause_pipeline "$OPS_STATE/ship-queue/PAUSED" "INFRA $BR: $infra_reason"
  fi
  if ship_live_service_changed "$S/$LOG.log"; then
    RBMARK=$S/$LOG.rollback-mark; touch "$RBMARK"
    bash "$J/rollback-now.sh" --auto "$BR: $infra_reason" >> $S/$LOG.log 2>&1; rb=$?
    rm -f "$RBMARK"
    [ $rb -eq 0 ] && echo "ROLLED BACK $BR (live service changed): $infra_reason" >> $OUT || echo "ROLLBACK FAILED $BR: live rollback could not complete" >> $OUT
  else
    echo "INFRA $BR: live service unchanged; rollback skipped" >> $OUT
  fi
elif [ -n "$host_dirty" ]; then
  echo "$host_dirty" >> $OUT
elif [ $not_applied = 1 ]; then
  echo "NOTHING_APPLIED $BR: merged, not deployed: the deploy stopped before any change; fleet left as it is" >> $OUT
elif grep -q '"merged": "' $S/$LOG.log && ! grep -q '"e2e": "pass"' $S/$LOG.log && ! grep -q '"deployed": false' $S/$LOG.log \
   && { ! grep -q '"e2e": "INFRA"' $S/$LOG.log || grep -q 'deploy failed' $S/$LOG.log; } \
   && grep -qE '"e2e": "FAIL"|"module": "|deploy failed' $S/$LOG.log; then
  why=$(grep -E '"e2e": "FAIL"|deploy failed' $S/$LOG.log | tail -1 | cut -c1-160)
  RBMARK=$S/$LOG.rollback-mark; touch "$RBMARK"
  bash "$J/rollback-now.sh" --auto "$BR: $why" >> $S/$LOG.log 2>&1; rb=$?
  # Environment or lane (PO 2026-12-05): a production e2e that failed on named tests, and the OLD images fail the same
  # tests (the rollback's own module e2e, else one re-run of the same e2e once the old images are back) -> the lane is
  # not at fault: no fix lane, no revert; ship-runner.sh re-queues the entry once (ENV_FAILURE line).
  env_failure=0
  if grep -q '"e2e": "FAIL"' $S/$LOG.log && grep -q '^E2E FAILED TEST: ' $S/$LOG.log; then
    ENVOUT=$S/$LOG.rollback-e2e.out; : > "$ENVOUT"
    find "$S" -maxdepth 1 -name 'rollback-*.log' -newer "$RBMARK" 2>/dev/null | sort | tail -1 | xargs -I{} cat {} >> "$ENVOUT" 2>/dev/null
    if [ $rb -eq 0 ]; then
      E2E_MODE=--quick; printf '%s\n' "$@" | grep -qx -- '--full' && E2E_MODE=--full
      ( cd "$REPO" && bash tools/e2e/hosta_e2e.sh $E2E_MODE ) >> "$ENVOUT" 2>&1
    fi
    if python3 "$OPS_DIR/env_blame.py" classify --ship-log $S/$LOG.log --after "$ENVOUT" >> $S/$LOG.log 2>&1; then env_failure=1; fi
  fi
  rm -f "$RBMARK"
  if [ $rb -eq 0 ]; then
    echo "ROLLED BACK $BR $(TZ=Europe/Istanbul date +%H:%M): $why" >> $OUT
    sha=$(grep -oE '"merged": "[0-9a-f]+"' $S/$LOG.log | tail -1 | grep -oE '[0-9a-f]{7,}')
    if [ $env_failure = 1 ]; then
      # The old images fail the same tests: reverting the merge would not help. The runner resumes; two environment
      # failures in a row pause it again (ship-runner.sh).
      echo "ENV_FAILURE $BR: BLAME none: environment (old image fails the same tests)" >> $OUT
      remove_pipeline_pause "$OPS_STATE/ship-queue/PAUSED" || true
    else
    revert_guard=0
    for f in $ITEMS/*.ship; do
      [ -e "$f" ] || continue
      item=$(field name "$f"); [ -n "$item" ] || item=$(basename "$f" .ship)
      if ! auto_revert_allowed "$REPO" "$sha" "$item" "$f"; then revert_guard=1; break; fi
    done
    if [ $revert_guard = 1 ]; then
      pause_pipeline "$OPS_STATE/ship-queue/PAUSED" "LOOP_GUARD $BR: automatic revert refused"
      echo "LOOP_GUARD $BR: automatic revert refused (daily limit or revert/re-land)" >> $OUT
    else
    RW=$S/revert-wt-$LOG; fetchm && git -C "$REPO" worktree add -q --detach $RW $M \
      && (cd $RW && export GIT_AUTHOR_NAME="$(git -C "$REPO" config user.name)" GIT_AUTHOR_EMAIL="$(git -C "$REPO" config user.email)" \
          && export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL" \
          && p=$(git rev-list --parents -n1 "$sha" | wc -w); m=""; [ "$p" -gt 2 ] && m="-m 1"
          git revert --no-edit $m "$sha" >/dev/null \
          && git commit -q --amend -m "Revert $BR: production e2e or deploy failed and it was rolled back" -m "$why" -m "Co-Authored-By: Claude Opus 5.5 <$OPS_NOREPLY>") \
      && git -C "$REPO" branch -f "revert/$LOG" "$(git -C $RW rev-parse HEAD)" \
      && printf 'branch=revert/%s\nname=fix-revert-%s\nallow_paths=1\nsingle=1\ndeferred=1\n' "$LOG" "$LOG" > $OPS_STATE/ship-queue/000-fix-revert-$LOG.ship \
      && { remove_pipeline_pause "$OPS_STATE/ship-queue/PAUSED" || true; echo "REVERT queued for $sha" >> $OUT; } \
      || echo "REVERT could not be prepared for $sha; runner stays PAUSED" >> $OUT
    git -C "$REPO" worktree remove --force $RW >/dev/null 2>&1
    fi
    fi
  else
    echo "ROLLBACK FAILED $BR: runner stays PAUSED; see logs/rollback-*.log" >> $OUT
    [ $env_failure = 1 ] && echo "ENV_FAILURE $BR: BLAME none: environment (old image fails the same tests)" >> $OUT
  fi
fi
{ grep -q '"e2e": "pass"' $S/$LOG.log || { grep -q '"fast_path": "docs_only", "deployed": false' $S/$LOG.log && grep -q '"merged": "' $S/$LOG.log; }; } && echo "SHIPPED $BR $(TZ=Europe/Istanbul date +%H:%M)" >> $OUT || echo "FAILED $BR: $(ship_failure_reason "$S/$LOG.log")" >> $OUT
echo DONE >> $OUT
