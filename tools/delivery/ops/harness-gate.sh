#!/bin/bash
# Harness gate (PO decision record 2026-11-24 D3, wired 2026-11-25): a lane that ended exit 0 reaches the ship queue only
# through a passing lane harness report bound to its tree. Started by lane-runner.sh in the background, after the lane's
# brief and meta moved to lane-queue/done/:
#   harness-gate.sh <lane-name>
# Outcome by the harness's typed exit code (tools/delivery/lane_harness.py):
#   0  PASS          -> ship-queue entry (harness=PASS, harness_report=..., then the tier B review as before)
#   10 CHECK_FAILED  -> one repair turn: the brief is re-queued under a standard lane name with the failing checks
#                       appended (base = the lane's branch, repair_of=<lane>); a second failure (the meta carries
#                       repair_of=) is held for the PO session (ship-queue/held, harness=FAIL)
#                       A failed check beside a guarded path is exit 10 (lane_harness.overall_exit), never 20: it gets the
#                       repair turn, and the repaired lane is still held by its own guarded path
#   12 CONFLICT      -> queued as usual (harness=CONFLICT): the ship runner's port path handles it
#   20 HELD_FOR_PO   -> ship-queue/held with the reason (two infrastructure deaths in a row: logged as ALERT, carrier named);
#                       a lane held ONLY for guarded_paths whose diff passes the five rules of PO decision 2026-12-06
#                       (tools/delivery/guarded_auto_release.py prints RELEASE) goes to the ship queue itself with
#                       allow_paths=1 and an approved= line (gate_auto_release); a HOLD logs the checker's reasons
#   30 NO_CHANGE     -> nothing to ship
#   50 harness error -> retried once, then queued with harness=ERROR (the ship pretest still runs; never blocks on us)
#   other            -> queued with harness=ERROR (same: the pretest gates it)
# Class 9: a gate whose tests run on HOST-A waits (no slot held) while the test server cannot be reached and goes on by
# itself; a run that lost the server in the middle is INFRA: no ship or held record, no repair turn, it runs again.
# NEXUS_REACH_POLL_S: seconds between two looks while waiting (default 30; the check itself is kept 60 s).
# Harness runs that test on the Mac are serialized (one mkdir lock); runs carried to HOST-A use up to three slots.
# Class 21 (G1611): HOST-A carries all test load by default (the harness's own default carrier is hosta; the off switch
# below now says `--carrier mac` explicitly). The Mac fallback is gone (PO 2026-12-09): a failed HOST-A call is retried
# once by the harness and a second failure ends as INFRA, never a Mac run; only `--carrier mac` (a person's choice) runs
# on the Mac, one Gradle at a time (Mac Gradle slot); an infrastructure death is retried once and a second one ends as exit 20 with `infra_alert` in the report (logged here as ALERT naming the carrier).
# Class 22 (G1611): a report that is a HARNESS_ERROR or belongs to another head than the lane's is deleted before the
# harness runs again (gate_clean_report); only a report that passed for this very head is offered for reuse.
# Versioned copy (tools/delivery/ops) of the live 2026-11-25 script; paths come from ops_lib.sh. Differences: the ship
# entry keeps review_returned=1 (a returned review is reviewed again), and the file only defines functions when sourced.
# Test seams: NEXUS_LANE_HARNESS (the harness script; default: the lane worktree's own tools/delivery/lane_harness.py),
# NEXUS_HARNESS_LOCK_WAIT_S (lock poll interval, default 15), NEXUS_GUARDED_AUTO_RELEASE (checker path), NEXUS_GUARDED_BASE_REF.
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
Q=$OPS_STATE/lane-queue; SQ=$OPS_STATE/ship-queue; L=$OPS_STATE/logs; REPO=$OPS_REPO
GATE_LOCK=$OPS_STATE/.harness-lock
glog() { mkdir -p "$L"; ops_log "$@" >> "$L/lane-runner.log"; }

# gate_lock <worktree> / gate_unlock: a run whose heavy tests stay on the Mac takes the one local slot ($GATE_LOCK); a run
# that carries them to HOST-A (--carrier hosta, PO 2026-11-25 option A) takes one of NEXUS_HARNESS_HOSTA_SLOTS (default 3,
# the ui2-test quota's pod count) so HOST-A-carried gates do not queue behind each other on the Mac. A slot older than
# 40 minutes belongs to a dead run.
GATE_HELD=""
gate_try_slot() {
  local slot=$1
  [ -d "$slot" ] && [ $(( $(date +%s) - $(file_mtime "$slot") )) -gt 2400 ] && rmdir "$slot" 2>/dev/null
  mkdir "$slot" 2>/dev/null && GATE_HELD=$slot
}
gate_lock() {
  local wt=${1:-} i slots=${NEXUS_HARNESS_HOSTA_SLOTS:-3}
  while :; do
    if [ -n "$wt" ] && [ "$(gate_carrier "$wt")" = "--carrier hosta" ]; then
      for i in $(seq 1 "$slots"); do gate_try_slot "$GATE_LOCK.hosta.$i" && return 0; done
    else
      gate_try_slot "$GATE_LOCK" && return 0
    fi
    sleep "${NEXUS_HARNESS_LOCK_WAIT_S:-15}"
  done
}
gate_unlock() { [ -n "$GATE_HELD" ] && rmdir "$GATE_HELD" 2>/dev/null; GATE_HELD=""; return 0; }

# gate_integration <worktree>: hosta when the lane's own manifest hands integration to the ui2-test runner on HOST-A
# (PO 2026-11-25); older bases keep the harness's auto choice (local PostgreSQL).
gate_integration() { if grep -q 'hosta_test_run.py' "$1/tools/delivery/checks.yaml" 2>/dev/null; then echo hosta; else echo auto; fi; }
# gate_carrier <worktree>: --carrier hosta (Java, integration and vitest in one HOST-A pod; PO 2026-11-25 option A) when the
# lane's harness knows the carrier, else nothing (older bases keep the Mac run).
# $OPS_STATE/GATE_CARRIER_OFF (a file; its first line says why) turns the carrier off without a ship, e.g. while a
# HOST-A-only test difference is fixed (2026-11-25: vitest 54 Backup* failures and an aiview sweep timeout on HOST-A only).
# $OPS_STATE/GATE_QUICK (a file; first line = why) runs the harness's quick profile: every check except the heavy test
# steps, which the ship pretest still runs (PO 2026-11-25: the full gate slowed delivery while HOST-A was not ready).
gate_profile() { [ -e "$OPS_STATE/GATE_QUICK" ] && echo "--profile quick"; return 0; }
gate_carrier() {
  grep -q '^hosta_carrier_cmd:' "$1/tools/delivery/checks.yaml" 2>/dev/null || return 0
  if [ -e "$OPS_STATE/GATE_CARRIER_OFF" ]; then echo "--carrier mac"; else echo "--carrier hosta"; fi
}

# gate_clean_report <report> <worktree>: class 22. Prints "kept" or the reason the report was deleted. A report is never
# reused when it is a HARNESS_ERROR (exit_code 50), unreadable, or was made for another head than the lane's own.
gate_clean_report() {
  local report=$1 wt=$2 head verdict
  [ -e "$report" ] || { echo none; return 0; }
  head=$(git -C "$wt" rev-parse HEAD 2>/dev/null)
  verdict=$(python3 -c "import json,sys
try:
    r=json.load(open(sys.argv[1]))
except Exception:
    print('unreadable'); sys.exit(0)
if r.get('exit_code')==50 or r.get('result')=='HARNESS_ERROR':
    print('harness-error')
elif not sys.argv[2] or r.get('head')!=sys.argv[2]:
    print('stale-head')
else:
    print('kept')" "$report" "$head" 2>/dev/null)
  case "$verdict" in kept) echo kept;; *) rm -f "$report"; echo "deleted ($verdict)";; esac
}

# gate_run_harness <name> <worktree> <meta> <report>: runs the harness once; prints its exit code.
gate_run_harness() {
  local n=$1 wt=$2 meta=$3 report=$4 allow="" harness reuse=""
  harness=${NEXUS_LANE_HARNESS:-$wt/tools/delivery/lane_harness.py}
  grep -q '^allow_paths=1' "$meta" 2>/dev/null && allow=--allow-paths
  # Class 22: never an ERROR report, never one older than the lane head; what survives may be reused step by step.
  [ "$(gate_clean_report "$report" "$wt")" = kept ] && reuse="--reuse-report $report"
  # Class 52: this harness's HOST-A Jobs are labelled origin=harness (lane runs, made by the lane itself, are `lane`).
  NEXUS_TEST_ORIGIN=harness python3 "$harness" --worktree "$wt" --fetch --meta "$meta" --lane-name "$n" --queue-dir "$SQ" --report "$report" \
    --log-dir "$L/harness-$n" --jobs 3 --integration "$(gate_integration "$wt")" $(gate_carrier "$wt") $(gate_profile) $reuse --keep-going $allow > "$L/harness-$n.out" 2>&1
  echo $?
}

# gate_hotfix_fields <meta> <harness-tag>: a lane meta line hotfix=1 (PO 2026-12-05, fast delivery path) stamps hotfix=1 on
# the ship entry and, when the harness did not hold the lane (PASS), prio=1 and single=1: the ship runner then selects it
# first and ships it alone (ship-runner.sh select_batch). A held, failed or errored lane carries only the stamp, so it
# stays exactly where today's rules put it; the person's approval (allow_paths/approved) is still never copied.
gate_hotfix_fields() {
  grep -q '^hotfix=1' "$1" 2>/dev/null || return 0
  echo "hotfix=1"
  [ "$2" = PASS ] && { echo "prio=1"; echo "single=1"; }
  return 0
}

# gate_ship_entry <name> <meta> <harness-tag> <report> <dir>: the ship entry, bound to the harness report.
# Class 6 (PO decision record 2026-12-02): allow_paths, approved and prio are never copied from a lane meta into a ship
# record (the hotfix=1 lane flag is the one derived exception, gate_hotfix_fields: PASS only); only the orchestrator
# writes them on the record (G1529 shipped on an inherited allow_paths). backlog_id (the ship runner's duplicate check) and the stage timestamps queued_at (the lane ended and its gate started: the outcome
# file archive_lane wrote) and harness_done_at (now) are written here. mainfix (the fix lane ship-runner.sh queues for a
# red main, e.g. after a deploy-gate failure past the merge) travels with the entry so it may ship while MAIN_RED is set.
gate_ship_entry() {
  local n=$1 meta=$2 tag=$3 report=$4 dir=$5 q
  mkdir -p "$dir"
  q=$(date -r "$(file_mtime "$Q/done/$n.outcome")" '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null)
  [ -e "$Q/done/$n.outcome" ] && [ -n "$q" ] || q=$(ops_now)
  { echo "branch=lane/q-$n"; echo "name=$n"; grep -E '^(title|review_returned|backlog_id|mainfix)=' "$meta" 2>/dev/null
    gate_hotfix_fields "$meta" "$tag"
    echo "harness=$tag"; echo "harness_report=$report"; echo "queued_at=$q"; echo "harness_done_at=$(ops_now)"; } > "$dir/$n.ship"
}

# gate_auto_release <name> <worktree> <report>: PO decision 2026-12-06 (docs/design/PO_DECISION_RECORD_2026_12_06_GUARDED_PATH_
# AUTO_RELEASE.md, "Otomatik birak"). Prints the checker's one line (RELEASE ... / HOLD <reasons>) and returns 0 only on
# RELEASE. The checker is the trusted copy that sits next to these scripts (or the ship checkout's), never the lane's own
# copy (a lane must not edit the rules that release it); an unavailable checker, an unreadable report or any error is a HOLD.
# NEXUS_GUARDED_AUTO_RELEASE overrides the checker path (test seam); NEXUS_GUARDED_BASE_REF the base (default origin/main).
gate_auto_release() {
  local wt=$2 report=$3 checker out
  for checker in "${NEXUS_GUARDED_AUTO_RELEASE:-}" "$OPS_DIR/../guarded_auto_release.py" "$REPO/tools/delivery/guarded_auto_release.py"; do
    [ -n "$checker" ] && [ -f "$checker" ] && break; checker=""
  done
  [ -n "$checker" ] || { echo "HOLD checker not found"; return 1; }
  # Only a last line that starts with RELEASE releases (the checker prints RELEASE only together with exit 0).
  out=$(python3 "$checker" --report "$report" --worktree "$wt" --base-ref "${NEXUS_GUARDED_BASE_REF:-origin/main}" 2>&1 | tail -1)
  case "$out" in RELEASE\ rules:*) echo "$out"; return 0;; *) echo "${out:-HOLD checker printed nothing}" | cut -c1-400; return 1;; esac
}

# gate_failed_checks <report>: "- <check>: <detail>" plus bounded output_tail for every failed or errored check of the report.
gate_failed_checks() {
  python3 -c "import json,sys
try:
    r=json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
out=[]
for c in r.get('checks',[]):
    if c.get('status') not in ('fail','error'):
        continue
    out.append('- '+str(c.get('id','?'))+': '+str(c.get('detail',''))[:300])
    tail=str(c.get('output_tail') or '').strip()
    if tail:
        bounded='\n'.join(tail.splitlines()[-40:])
        if len(bounded)>2500:
            bounded=bounded[-2500:]
        out.append('  output_tail:')
        out.extend('    '+ln for ln in bounded.splitlines())
print('\n'.join(out))" "$1" 2>/dev/null
}

# gate_infra_alert <report>: the report's infra_alert (two infrastructure deaths in a row, the carrier named), or nothing.
gate_infra_alert() {
  python3 -c "import json,sys
try:
    print(str(json.load(open(sys.argv[1])).get('infra_alert') or '')[:300])
except Exception:
    pass" "$1" 2>/dev/null
}

# gate_guarded_note <report>: " | also held: <detail>" for a failed report that names a guarded path too, or nothing.
gate_guarded_note() {
  python3 -c "import json,sys
try:
    for c in json.load(open(sys.argv[1])).get('checks',[]):
        if c.get('id')=='guarded_paths' and c.get('status')=='held':
            print(' | also held: '+str(c.get('detail',''))[:200])
except Exception:
    pass" "$1" 2>/dev/null
}

# gate_tier_b <name>: production code outside the Estate UI gets a review before batching (PO 2026-11-23).
# Disabled by default per PO 2026-12-03 directive (tier_b_review=0); set tier_b_review=1 to re-enable.
gate_tier_b() {
  [ "$(ops_setting tier_b_review 0)" = "1" ] || return 1
  local n=$1 bfiles
  bfiles=$(git -C "$REPO" diff --name-only "$(git -C "$REPO" merge-base "lane/q-$n" origin/main 2>/dev/null)" "lane/q-$n" 2>/dev/null \
    | grep -E '^ui2/[^/]+/src/main/|^ui2/frontend/src/' | grep -vE '^ui2/frontend/src/estate/')
  [ -n "$bfiles" ] || return 1
  echo "review=pending" >> "$SQ/$n.ship"
  ( nohup /bin/bash "$OPS_DIR/b-review.sh" "$n" > "$L/b-review-$n.nohup" 2>&1 & )
  return 0
}

# gate_repair <name> <meta> <report> <fails>: queue the one repair turn on the lane's own branch.
gate_repair() {
  local n=$1 meta=$2 report=$3 fails=$4 g rn
  g=$(echo "$n" | grep -oE 'G[0-9]+' | head -1)
  rn=$(bash "$OPS_DIR/lanename.sh" fix)-harness-repair-${g:-lane}
  cp "$Q/done/$n.brief" "$Q/$rn.tmp" 2>/dev/null || cp "$Q/started/$n.brief" "$Q/$rn.tmp" || return 1
  printf '\n\n## Repair turn (lane harness, %s)\nThe harness rejected your commit. Fix exactly these checks on your branch, rerun them, commit:\n%s\nAll failure output is inlined above; do NOT call read_file on paths outside your worktree.\n' \
    "$(date '+%F %T')" "$fails" >> "$Q/$rn.tmp"
  { grep -vE '^(base|repair_of)=' "$meta"; echo "base=lane/q-$n"; echo "repair_of=$n"; } > "$Q/$rn.meta"
  mv "$Q/$rn.tmp" "$Q/$rn.brief"
  GATE_REPAIR_NAME=$rn
}

# gate_needs_server <worktree>: 0 when this lane's harness run has a remote part.
gate_needs_server() { [ "$(gate_carrier "$1")" = "--carrier hosta" ] || [ "$(gate_integration "$1")" = hosta ]; }
# gate_lost_server <exit code> <report>: 0 = the run did not end because of the lane: the test server does not answer, or
# the connection broke off (the host gave no result) and it answers again -- the second case once (GATE_CUT).
gate_lost_server() {
  local alert
  case "$1" in 0|12|30) return 1;; esac
  alert=$(gate_infra_alert "$2")
  [ "$1" = 20 ] && [ -z "$alert" ] && return 1   # held for a guarded path: a real verdict
  server_gate gate glog fresh || return 0
  [ "$GATE_CUT" = 0 ] || return 1
  case "$alert" in *no_host_result*) GATE_CUT=1; return 0;; esac
  return 1
}

# gate_main <name>: run the harness on a finished lane and act on its typed exit code.
gate_main() {
  local n=$1 wt meta report t0 rc secs tag fails note alert verdict remote=0
  GATE_CUT=0
  wt=$OPS_CODO/nexus-q-$n; meta=$Q/done/$n.meta; [ -e "$meta" ] || meta=$Q/started/$n.meta
  mkdir -p "$L" "$SQ"
  gate_needs_server "$wt" && remote=1
  report=$L/harness-$n.json
  trap gate_unlock EXIT
  while :; do
    while [ "$remote" = 1 ] && ! server_gate gate glog; do sleep "${NEXUS_REACH_POLL_S:-30}"; done
    gate_lock "$wt"
    # The wait for a slot can be long: look again before the run starts.
    if [ "$remote" = 1 ] && ! server_gate gate glog; then gate_unlock; continue; fi
    t0=$(date +%s)
    rc=$(gate_run_harness "$n" "$wt" "$meta" "$report")
    if [ "$rc" = 50 ] && { [ "$remote" = 0 ] || server_gate gate glog fresh; }; then
      glog "HARNESS $n error 50, retrying once"; rm -f "$report"; rc=$(gate_run_harness "$n" "$wt" "$meta" "$report")
    fi
    [ "$remote" = 1 ] && gate_lost_server "$rc" "$report" || break
    glog "HARNESS INFRA $n: the run lost the test server; it runs again once the server answers (no repair turn)"
    rm -f "$report"; gate_unlock
  done
  secs=$(( $(date +%s) - t0 ))
  case "$rc" in
    0|12|50)
      tag=PASS; [ "$rc" = 12 ] && tag=CONFLICT; [ "$rc" = 50 ] && tag=ERROR
      gate_ship_entry "$n" "$meta" "$tag" "$report" "$SQ"
      if gate_tier_b "$n"; then glog "HARNESS $tag $n in ${secs}s -> ship-queued (tier B review pending)"
      else glog "HARNESS $tag $n in ${secs}s -> ship-queued"; fi;;
    10)
      fails=$(gate_failed_checks "$report"); note=$(gate_guarded_note "$report")
      if grep -q '^repair_of=' "$meta" 2>/dev/null; then
        gate_ship_entry "$n" "$meta" FAIL "$report" "$SQ/held"
        glog "HARNESS FAIL $n (after repair turn) in ${secs}s -> held for PO session: $(echo "$fails" | head -2 | tr '\n' ' ' | cut -c1-200)$note"
      elif gate_repair "$n" "$meta" "$report" "$fails"; then
        glog "HARNESS FAIL $n in ${secs}s -> repair turn queued ($GATE_REPAIR_NAME): $(echo "$fails" | head -2 | tr '\n' ' ' | cut -c1-200)$note"
      else
        gate_ship_entry "$n" "$meta" FAIL "$report" "$SQ/held"
        glog "ALERT HARNESS FAIL $n: no brief for a repair turn -> held for PO session"
      fi;;
    20)
      alert=$(gate_infra_alert "$report")
      if [ -n "$alert" ]; then
        gate_ship_entry "$n" "$meta" HELD "$report" "$SQ/held"
        glog "ALERT HARNESS INFRA $n in ${secs}s -> held for PO session: $alert"
      elif verdict=$(gate_auto_release "$n" "$wt" "$report"); then
        # PO decision 2026-12-06: the one place besides the orchestrator that writes allow_paths/approved on a ship record,
        # and only for a lane held solely for guarded_paths that passed the checker's five rules.
        gate_ship_entry "$n" "$meta" HELD "$report" "$SQ"
        { echo "allow_paths=1"; echo "approved=auto-guarded-release 2026-12-06 rules:$(echo "$verdict" | sed -n 's/^RELEASE rules:\([^ ]*\).*/\1/p')"; } >> "$SQ/$n.ship"
        glog "HARNESS AUTO-RELEASED $n (guarded paths: $(echo "$verdict" | sed -n 's/.* guarded:\([0-9]*\).*/\1/p')) in ${secs}s -> ship-queued"
        gate_tier_b "$n" || true
      else
        gate_ship_entry "$n" "$meta" HELD "$report" "$SQ/held"
        glog "HARNESS HELD $n in ${secs}s -> held for PO session: $(tail -3 "$L/harness-$n.out" 2>/dev/null | tr '\n' ' ' | cut -c1-200) | auto-release: $verdict"
      fi;;
    30) glog "HARNESS NO_CHANGE $n: nothing to ship";;
    *)  # The live script skipped the tier B review here; an unexpected harness exit must not bypass it.
        gate_ship_entry "$n" "$meta" ERROR "$report" "$SQ"; gate_tier_b "$n"
        glog "HARNESS exit $rc $n in ${secs}s -> ship-queued (harness=ERROR; pretest still gates)";;
  esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then set -u; gate_main "${1:?lane name}"; fi
