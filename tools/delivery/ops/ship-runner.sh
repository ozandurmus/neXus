#!/bin/bash
# Ships finished lanes back to back without a Claude session awake (PO 2026-11-22: "shipler arka arkaya girecek").
# Queue: $NEXUS_OPS_STATE/ship-queue/<name>.ship, lines: branch=<ref>, name=<lane name>, optional allow_paths=1,
# single=1, retries=<n>. lane-runner.sh writes one for every lane that ends exit=0 with a commit.
# Each round: up to BATCH items (oldest first) become ONE commit on origin/main in $NEXUS_OPS_CODO/nexus-shiprun (each lane's
# own diff from its merge-base); a lane that conflicts is left out and gets a port lane; then shipq3.sh ships it
# (scoped unit tests, preview e2e, security gate, merge, deploy, prod e2e) and the runner waits for its DONE line.
# SHIPPED: lane worktrees removed (PO 2026-11-20), items to done/. FAILED: a multi-lane batch is split (single=1);
# a single lane goes to failed/ with one fix lane; an infrastructure failure (VPN, security gate, busy deploy) keeps
# the item queued and pauses the runner after the second one in a row (ship-queue/PAUSED; delete it to resume).
# Versioned copy (tools/delivery/ops, 2026-11-24 review): the state-sync trigger is replaced by record_fold_hook (a no-op);
# a lane the runner gives up on (no second fix, no third port) is logged as ALERT and listed by status.sh and watch-check.sh.
# The file only defines functions when sourced (tests); it runs the loop when executed.
# launchd: com.securityexpert.overwatch.ship-runner (KeepAlive), log $NEXUS_OPS_STATE/logs/ship-runner.log
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
SQ=$OPS_STATE/ship-queue; LQ=$OPS_STATE/lane-queue; L=$OPS_STATE/logs; J=$OPS_STATE
WT=$OPS_CODO/nexus-shiprun; REPO=$OPS_REPO
log() { ops_log "$@"; }
# Paths a lane must not change without a person looking (allow_paths=1 in the .ship file overrides).
# Tier C (PO 2026-11-23): security-relevant runtime code and its tests are held for a person too: device transport,
# credentials, failover, authorization, redaction/sanitizer, security, job claim/lease and endpoint admission.
GUARD='^(\.github/|\.githooks/|deploy/|scripts/|tools/delivery/|security/|ui2/service/src/main/resources/db/migration/|ui2/capability-registry/src/main/resources/capabilities/|ui2/sanitizer/)|^ui2/[^/]+/src/(main|test)/java/.*/(transport|credential|failover|authz|redaction|security|lease|admission)/|Allowlist\.java$|GateRegistry'
# Rendered files: on conflict take the current tree's copy and re-render after all lanes are applied.
GEN='^(docs/design/DECISION_RECORD_SUCCESSOR_INDEX\.md|ui2/service/src/test/resources/authorization/route-authorization-decision-table\.golden\.txt|tools/security/aiview_leak_audit/routes\.json|project/QUEUE\.md)$'
PROJECT_JSON='^project/(backlog\.json|archive/backlog_terminal\.json|java_product_plan\.json)$'
# AGY_ONLY mode (PO decision record 2026-11-26): while lane-queue/AGY_ONLY exists a held guarded-path item gets an external
# Neon review (scripts/consult_argon.py) instead of waiting for the Claude PO session.
agy_only() { [ -e "$LQ/AGY_ONLY" ]; }
# Always held for a person, whatever the review says: a db/migration/V*.sql added or changed (the live BEGIN/ROLLBACK dry-run is
# a PO-session duty), anything under deploy/ or .github/, and any change to the AGY_ONLY logic itself.
AGY_ALWAYS_HELD='(^|/)db/migration/V[^/]*\.sql$|^(deploy|\.github)/'
# agy_only_person_needed <mb> <br> <files>: 0 (and the reason on stdout) when the diff must stay held for a person.
agy_only_person_needed() {
  local mb=$1 br=$2 files=$3 hit
  hit=$(echo "$files" | grep -E "$AGY_ALWAYS_HELD" | head -3 | tr '\n' ' ')
  [ -n "$hit" ] && { echo "migration/deploy/.github path ($hit)"; return 0; }
  hit=$({ git diff --name-only -G'AGY_ONLY' "$mb" "$br"; echo "$files" | grep -E 'PO_DECISION_RECORD_.*AGY_ONLY'; } | sort -u | head -3 | tr '\n' ' ')
  [ -n "$hit" ] && { echo "change to the AGY_ONLY logic ($hit)"; return 0; }
  return 1
}
# agy_only_guard_review <name> <ship-entry> <branch> <merge-base> <files>: run from inside the ship worktree. 0 = the Neon review
# said PASS and the entry now carries allow_paths=1 and the approval line; 1 = stays held.
agy_only_guard_review() {
  local n=$1 f=$2 br=$3 mb=$4 files=$5 why dir prompt out guarded
  if why=$(agy_only_person_needed "$mb" "$br" "$files"); then log "AGY_ONLY: $n stays held for a person: $why"; return 1; fi
  guarded=$(echo "$files" | grep -E "$GUARD" | tr '\n' ' ')
  dir=$(pwd)/docs/.agy-only-review; mkdir -p "$dir"; out=$dir/review-$n.md; prompt=$dir/brief-$n.md
  { echo "You are the external reviewer of a change that touches guarded paths of a bank firewall-operations product, written by a small"
    echo "model. The pipeline would hold it for a person; you decide whether it may ship. Look only for concrete defects: wrong behaviour,"
    echo "a broken invariant, a security or privacy regression, a weakened or deleted test, swallowed errors, real-looking hostnames, IPs,"
    echo "serials or secret-shaped literals. A change that loosens a guard, a gate, an allowlist or an authorization check is a BLOCK."
    echo "Ignore style. End with exactly one line: 'VERDICT: PASS' or 'VERDICT: BLOCK'."
    echo "Guarded paths this change touches: $guarded"
    echo; echo "The change (git diff against origin/main, truncated at 60000 characters):"
    git diff "$mb" "$br" -- . ':(exclude)*.lock' | head -c 60000; } > "$prompt"
  python3 "${NEXUS_CONSULT_ARGON:-$(pwd)/scripts/consult_argon.py}" --brief "$prompt" --output "$out" --model gemini-4-neon-xhigh --effort xhigh >/dev/null 2>&1
  if grep -qE '^VERDICT: PASS$' "$out" 2>/dev/null && ! grep -qE '^VERDICT: BLOCK' "$out"; then
    echo "allow_paths=1" >> "$f"; echo "approved=agy-neon-xhigh AGY_ONLY exception PO 2026-11-26" >> "$f"
    cp "$out" "$L/review-guarded-$n.md" 2>/dev/null; rm -rf "$dir"; log "AGY_ONLY: Neon xhigh PASS for guarded paths of $n; released"; return 0
  fi
  cp "$out" "$L/review-guarded-$n.md" 2>/dev/null; rm -rf "$dir"
  log "AGY_ONLY: Neon review of $n gave no PASS ($(grep -E '^VERDICT' "$L/review-guarded-$n.md" 2>/dev/null | tail -1 || true)); stays held"; return 1
}
# Another ship or deploy (a peer session's chain included); agent prompts that only mention the names do not count.
busy() {
  for p in $(pgrep -f 'shipq3[.]sh|ship-after[.]sh|hosta_deploy[.]sh|module_deploy[.]py|standalone_orchestrate[.]py ship|hosta_e2e[.]sh'); do
    ps -o comm= -p "$p" | grep -qE 'agy|claude|node' && continue
    ps -o command= -p "$p" | head -1 | grep -qE 'argon_task|agy -p|claude -p' && continue
    # A Claude shell whose command text merely names shipq3.sh blocked the runner 08:43-10:05 on 2026-11-23.
    ps -o command= -p "$p" | head -1 | grep -qE 'shell-snapshots|^/bin/zsh -c' && continue
    return 0
  done; return 1; }
in_hold() { [ "${NEXUS_SHIP_WINDOWS:-1}" = 1 ] || return 1; local h m hn; h=$(TZ=Europe/Istanbul date +%H); m=$(TZ=Europe/Istanbul date +%M); hn=$(( (10#$h + 1) % 24 ))
  case $h in 00|06|12|18|02) return 0;; esac
  case $hn in 0|6|12|18) [ $((10#$m)) -ge 20 ] && return 0;; esac; return 1; }
rm_lane_wt() { local n=$1; [ -d "$OPS_CODO/nexus-q-$n" ] && git -C "$REPO" worktree remove --force "$OPS_CODO/nexus-q-$n" 2>/dev/null; return 0; }
# Sweep (2026-11-30: 142 worktrees, ~70 GB, filled the Mac disk): rm_lane_wt runs only on SHIPPED, port and no-op, so failed,
# superseded, held and fix lanes kept their worktrees. Every 30 minutes remove a lane worktree older than 2 hours whose lane is
# not running (no lane-queue/started/<name>.brief). The ship uses the lane branch, never the worktree, so nothing queued is lost.
sweep_lane_wts() {
  local stamp="$J/.lane-wt-sweep" d n c=0
  [ -n "$(find "$stamp" -mmin -30 2>/dev/null)" ] && return 0
  touch "$stamp"
  for d in "$OPS_CODO"/nexus-q-*; do
    [ -d "$d" ] || continue
    n=${d##*/nexus-q-}
    [ -e "$LQ/started/$n.brief" ] && continue
    # A harness gate runs after the lane left started/ and can take 20+ minutes: never sweep under it.
    pgrep -f "harness-gate.sh $n" >/dev/null 2>&1 && continue
    [ -n "$(find "$d" -maxdepth 0 -mmin -120 2>/dev/null)" ] && continue
    git -C "$REPO" worktree remove --force "$d" >/dev/null 2>&1 || rm -rf "$d"; c=$((c+1))
  done
  git -C "$REPO" worktree prune >/dev/null 2>&1
  [ "$c" -gt 0 ] && log "SWEEP removed $c lane worktree(s) of lanes not running"
  # Orphaned vitest WORKERS ("node (vitest N)", parent gone, ppid 1) of killed lanes keep their heap (~20 GB on 2026-11-30).
  # Never the vitest main ("node (vitest)"): a nohup'd pretest's main also has ppid 1 (D20261130-42 was killed that way).
  local p k=0
  for p in $(ps -axo pid=,ppid=,etime=,command= 2>/dev/null | awk '$2==1 && $3 ~ /[0-9]+:[0-9]+:|^[1-9][0-9]:/ && /node \(vitest [0-9]+\)/ {print $1}'); do
    kill "$p" 2>/dev/null && k=$((k+1))
  done
  [ "$k" -gt 0 ] && log "SWEEP stopped $k orphaned vitest worker(s)"
  return 0
}
# strip_worktree_paths: rewrite file:// or absolute/relative worktree prefixes down to repo-relative paths.
strip_worktree_paths() {
  sed -E 's#file://[^[:space:])>"'\''`]*((nexus-q-|pretest-wt-ship-)[^/]+|nexus-shiprun)/##g; s#[^[:space:]("'\''`<>]*((nexus-q-|pretest-wt-ship-)[^/]+|nexus-shiprun)/##g'
}
# inline_log_tail <label> <path>: bounded diagnostic excerpt (matching FAIL/Error lines + last 30 lines) with worktree prefixes stripped.
inline_log_tail() {
  local label=$1 path=$2 hits tail_out
  [ -s "$path" ] || return 0
  hits=$(grep -iE 'FAIL|ERROR|Exception|AssertionError|Traceback' "$path" | tail -n 30 | strip_worktree_paths | head -c 1800 || true)
  tail_out=$(tail -n 30 "$path" | strip_worktree_paths | tail -c 1800)
  printf '\n### %s (bounded inline excerpt)\n' "$label"
  if [ -n "$hits" ] && [ "$hits" != "$tail_out" ]; then
    printf 'Matching FAIL/Error lines:\n%s\n' "$hits"
  fi
  printf 'Last 30 lines:\n%s\n' "$tail_out"
}
# ci_log_filter: stdin = `gh run view --log-failed` text. Strips the job/step/timestamp columns, keeps lines matching the
# failure markers plus the next 3, drops any line with token/password, caps at 60 lines and 6000 bytes.
ci_log_filter() {
  local T=$'\t'
  sed -E "s/^[^$T]*$T[^$T]*$T//; s/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z ?//" \
    | grep -E -A3 'FAILED|AssertionFailedError|Exception|expected:|Caused by|ERROR:' 2>/dev/null \
    | grep -v -E '^--$' | grep -v -iE 'token|password' | head -n 60 | head -c 6000 || true
}
# ci_failed_excerpt <why>: when the failure reason names failed PR checks, a bounded excerpt of the failed GitHub Actions
# logs. Never fails the caller: any gh problem becomes one "CI log excerpt unavailable" line.
ci_failed_excerpt() {
  local why=$1 pr runs rid out err
  [[ "$why" == *"pull request checks failed ("* ]] || return 0
  pr=$(printf '%s' "$why" | sed -nE 's#.*pull request checks failed \([^)]*/pull/([0-9]+)[^)]*\).*#\1#p' | head -1)
  [ -n "$pr" ] || { printf '\n### CI failed test lines\nCI log excerpt unavailable: no PR number in the failure reason\n'; return 0; }
  err=$(mktemp 2>/dev/null || echo /tmp/ci-excerpt.$$)
  if ! runs=$(cd "$REPO" && gh pr checks "$pr" --json name,state,link --jq '.[] | select(.state=="FAILURE" or .state=="FAILED" or .state=="ERROR") | .link' 2>"$err"); then
    printf '\n### CI failed test lines\nCI log excerpt unavailable: %s\n' "$(head -c 200 "$err" | tr '\n' ' ')"; rm -f "$err"; return 0
  fi
  rm -f "$err"
  runs=$(printf '%s\n' "$runs" | sed -nE 's#.*/actions/runs/([0-9]+).*#\1#p' | sort -u)
  [ -n "$runs" ] || { printf '\n### CI failed test lines\nCI log excerpt unavailable: no failed check run found\n'; return 0; }
  for rid in $runs; do
    printf '\n### CI failed test lines (run %s)\n' "$rid"
    if out=$(cd "$REPO" && gh run view "$rid" --log-failed 2>&1); then
      out=$(printf '%s\n' "$out" | ci_log_filter)
      [ -n "$out" ] && printf '%s\n' "$out" || printf 'CI log excerpt unavailable: no matching lines\n'
    else
      printf 'CI log excerpt unavailable: %s\n' "$(printf '%s' "$out" | head -c 200 | tr '\n' ' ')"
    fi
  done
  return 0
}
# Finish an in-flight batch whose shipq3 wrote DONE: SHIPPED items to done/, a failure back to the queue (retry, split,
# blame or a fix lane). In-flight items live in ship-queue/inflight/<ID>/ so a pipelined batch cannot pick them again.
finish_batch() {
  local ID=$1 D="$SQ/inflight/$1" OUT="$L/ship-$1.out" ok=() names=() f i why culprit names_in hits br mb b n clean_why diag sec_summary="" sec_pregate_blocked=0 secfix=""
  grep -q '^DONE' "$OUT" 2>/dev/null || return 0
  for f in "$D"/*.ship; do [ -e "$f" ] || continue; ok+=("$f"); names+=("$(field name "$f")"); done
  [ ${#ok[@]} -eq 0 ] && { rm -rf "$D"; return 0; }
  if grep -q '^SHIPPED' "$OUT"; then
    infra=0; log "SHIPPED batch/$ID: ${names[*]}"
    for i in "${!ok[@]}"; do mv "${ok[$i]}" "$SQ/done/"; rm_lane_wt "${names[$i]}"; done
    # State sync used to queue a Sonnet lane here after every 2 shipped batches (13 lanes/day, 18 % of all lane starts on
    # 2026-11-24). The records are now folded deterministically from what merged (a later lane); until then this is a no-op.
    record_fold_hook "${names[*]}"
    # A shipped change to the runner scripts takes effect once no batch is in flight (self_update_if_idle).
    git -C "$REPO" diff --name-only "batch/$ID~1" "batch/$ID" 2>/dev/null | grep -q '^tools/delivery/ops/' && SELF_UPDATE=1
    rm -rf "$D"; return 0
  fi
  # Back into the queue (mv keeps the mtime, so the order holds); the decisions below annotate or move them there.
  for i in "${!ok[@]}"; do mv "${ok[$i]}" "$SQ/"; ok[$i]="$SQ/$(basename "${ok[$i]}")"; done
  rm -rf "$D"
  why=$(grep -E '^FAILED|not merged|did not pass|could not open the pull request|HTTP (429|5[0-9][0-9])|Too Many Requests' "$OUT" | tail -3 | tr '\n' ' ' | cut -c1-400); log "FAILED batch/$ID: $why"
  # A failed batch never merges under its own ID again (retry/split ship new IDs): close its PR so GitHub lists only live work (4 stale PRs 2026-11-23).
  ( cd "$REPO" && gh pr list --head "batch/$ID" --state open --json number -q ".[].number" 2>/dev/null | xargs -I{} gh pr close {} --comment "Batch failed; its changes are retried or split into later batches by the ship runner." >/dev/null 2>&1 )
  # A unit-test or compile failure is never infrastructure: its summary quotes test titles, and one title holding "SSH"
  # matched the ssh pattern and paused the runner (2026-11-24, 414 compile error).
  # A preview e2e that names a failing test is the lane's fault, not infrastructure: the security pregate is then
  # "cancelled" because the preview failed (G778 paused the runner twice on 2026-11-26). A preview that fails without a
  # named test (VPN down, image pull) stays infrastructure.
  # A security pregate summary with scan_errors=0 and blocking>0 is a code/secret finding on the branch, not infra.
  sec_summary=$(grep '^SECURITY PREGATE SUMMARY:' "$L/ship-$ID.log" 2>/dev/null | tail -1 || true)
  if [ -n "$sec_summary" ] \
     && printf '%s\n' "$sec_summary" | grep -qE '"passed":[[:space:]]*false([^a-zA-Z0-9_]|$)' \
     && printf '%s\n' "$sec_summary" | grep -qE '"scan_errors":[[:space:]]*0([^0-9]|$)' \
     && printf '%s\n' "$sec_summary" | grep -qE '"blocking":[[:space:]]*[1-9][0-9]*([^0-9]|$)'; then
    sec_pregate_blocked=1
  fi
  if ! echo "$why" | grep -q 'unit tests did not pass' && ! grep -q '^PREVIEW E2E FAILED TEST:' "$L/ship-$ID.log" 2>/dev/null \
     && [ "$sec_pregate_blocked" -eq 0 ] \
     && echo "$why" | grep -qiE 'preview e2e failed|security gate|still running|rebase|could not resolve|Connection|timed out|ssh|previous ship rolled back|GraphQL|api.github.com|pull request not merged|still pending|cancelled|could not open the pull request|HTTP (429|5[0-9][0-9])|Too Many Requests|Bad Gateway'; then
    infra=$((infra + 1))
    if [ "$infra" -ge 2 ]; then touch "$SQ/PAUSED"; log "PAUSED: two infrastructure failures in a row; items stay queued (rm $SQ/PAUSED to resume)"; fi
    return 0
  fi
  infra=0
  # Blame: when the failure names files (test or source) that exactly one lane of the batch touched, fail only that lane
  # and keep the others queued as they were (2026-11-22: one test word split a 3-lane batch into 3 single ships).
  culprit=""
  if [ ${#ok[@]} -gt 1 ]; then
    names_in=$( { echo "$why"; cat "$L/pretest-ship-$ID.verdict" 2>/dev/null; } | grep -oE '/[A-Za-z0-9_-]{6,}(\.(tsx?|java|kts?))?' | sed 's#^/##; s#\.[a-z]*$##' | sort -u)
    hits=()
    for i in "${!ok[@]}"; do
      br=$(field branch "${ok[$i]}"); mb=$(git -C "$REPO" merge-base "$br" origin/main)
      for b in $names_in; do git -C "$REPO" diff --name-only "$mb" "$br" | grep -q "/$b[^/]*\$" && { hits+=("$i"); break; }; done
    done
    [ ${#hits[@]} -eq 1 ] && culprit=${hits[0]}
  fi
  # No lane touched any file the failure names (2026-11-22 20:50: ScriptRunBrokerTest, a process-timing test, failed under
  # load): likely flaky. Retry the same batch once before splitting it.
  # A batch that was rolled back in production is never retried whole: it goes straight to single ships.
  if [ -z "$culprit" ] && [ ${#ok[@]} -gt 1 ] && [ ${#hits[@]} -eq 0 ] && ! grep -qs '^retried=1' "${ok[@]}" && ! grep -q '^ROLLED BACK' "$OUT"; then
    for f in "${ok[@]}"; do echo "retried=1" >> "$f"; done; log "no lane touched the failing files; retrying the batch once"; return 0
  fi
  if [ -n "$culprit" ]; then
    log "blame: ${names[$culprit]} (failure names its files); the other lanes stay queued"
    ok=("${ok[$culprit]}"); names=("${names[$culprit]}")
  fi
  if [ ${#ok[@]} -gt 1 ]; then
    for f in "${ok[@]}"; do echo "single=1" >> "$f"; done; log "batch split: lanes ship one by one"
  else
    f=${ok[0]}; n=${names[0]}; br=$(field branch "$f"); mv "$f" "$SQ/failed/"
    # Pipeline fix lanes (NN-fix-<lane>) get no second fix; review-fix lanes (NN-fix-review-*) are new work and may.
    case "$n" in *[0-9]-port-[0-9]*|*[0-9]-fix-[0-9]*) log "ALERT no second fix for $n; left in failed/";;
      *) migfix=""; [[ "$why" == *"not above main"* ]] && migfix=$'\n'"This failure is a migration number clash: rebase onto origin/main, get a new number with bash $OPS_DIR/reserve-migration.sh fix-$n, git mv the migration to that V number, replace every reference to the old number in this branch's files, run the migration/schema tests, commit."
         secfix=""; [ "$sec_pregate_blocked" -eq 1 ] && secfix=$'\n'"$(printf '%s' "$sec_summary" | strip_worktree_paths)"
         extra=""; grep -q '^allow_paths=1' "$SQ/failed/$(basename "$f")" && extra="allow_paths=1"   # a fix lane inherits the person's guarded-path approval (271 held 2026-11-23)
         clean_why=$(printf '%s' "$why" | strip_worktree_paths)
         diag=$(inline_log_tail "pretest-ship-$ID.out" "$L/pretest-ship-$ID.out"; inline_log_tail "ship-$ID.log" "$L/ship-$ID.log"; ci_failed_excerpt "$why" || true)
         lane_brief "fix-$n" "$br" "# Task: make lane $n pass the ship pipeline
Always read/edit files using repo-relative paths inside your current worktree; never call read_file on paths outside it.
This worktree is branch $br (finished lane $n). Shipping it failed: $clean_why${secfix}
Find the failing test or check from the failure summary (and any inline diagnostic excerpts below), fix it in this branch's
changes (not by weakening the test), run that test and the module's tests, commit.${migfix}${diag}" ${extra:+"$extra"};;
    esac; rm_lane_wt "$n"
  fi
}
# record_fold_hook <names>: called once per SHIPPED batch. A no-op for now: the state-sync lanes it replaces are gone, and
# the deterministic record fold (build_history, backlog, CURRENT_STATE from the merged commits) comes in a later lane.
record_fold_hook() { :; }

infra=0; SELF_UPDATE=0
# The checkout the runner scripts run from.
runner_checkout() { git -C "$OPS_DIR" rev-parse --show-toplevel 2>/dev/null; }
# runner_reexec: replace this process with the new script (a function so tests can stub it).
runner_reexec() { exec /bin/bash "$SHIP_SELF" "$BATCH0"; }
# self_update_if_idle: after a SHIPPED batch touched tools/delivery/ops/, update the runner checkout to origin/main and
# re-exec, but only when no batch is in flight (a re-exec never orphans a ship in progress). Same with or without AGY_ONLY.
self_update_if_idle() {
  [ "$SELF_UPDATE" = 1 ] || return 0
  [ "$(ls -d "$SQ"/inflight/*/ 2>/dev/null | wc -l | tr -d ' ')" -eq 0 ] || return 0
  local co; co=$(runner_checkout) || return 0
  [ -n "$co" ] || return 0
  if git -C "$co" fetch -q origin main 2>/dev/null; then :; fi
  # main may change files in any read-only directory under tools/: unlock exactly those, then lock them again.
  local ro=() d err line
  while IFS= read -r d; do ro+=("$d"); done < <(find "$co/tools" -type d ! -perm -u+w 2>/dev/null)
  for d in ${ro[@]+"${ro[@]}"}; do chmod -R u+w "$d" 2>/dev/null; done
  chmod -R u+w "$co/tools/delivery/ops" 2>/dev/null
  err=$(git -C "$co" checkout -q --detach origin/main 2>&1 >/dev/null); local rc=$?
  if [ "$rc" -ne 0 ] && [ -n "$(git -C "$co" status --porcelain --untracked-files=no 2>/dev/null)" ]; then err="local edits present"; fi
  for d in ${ro[@]+"${ro[@]}"}; do [ -d "$d" ] && chmod -R a-w "$d" 2>/dev/null; done
  chmod -R a-w "$co/tools/delivery/ops" 2>/dev/null
  if [ "$rc" -eq 0 ]; then
    SELF_UPDATE=0; log "runner checkout updated to origin/main -> re-executing"; runner_reexec
  else
    line=$(printf '%s' "$err" | head -n 1 | sed -E -e "s#$co/##g" -e "s#(^|[ (\"'])/[^ )\"']+#\\1<path>#g" | cut -c1-300)
    log "ALERT runner checkout update failed ($line); keeping the running scripts"; SELF_UPDATE=0
  fi
}
ship_main() {
  set -u
  BATCH=${1:-3}; BATCH0=$BATCH
  SHIP_SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
  mkdir -p "$SQ/done" "$SQ/failed" "$SQ/held" "$SQ/inflight" "$J/batches"
  log "ship-runner started (batch $BATCH)"
  while true; do
    for d in "$SQ"/inflight/*/; do [ -d "$d" ] && finish_batch "$(basename "$d")"; done
    self_update_if_idle
    sweep_lane_wts
    [ -e "$SQ/PAUSED" ] && { sleep 60; continue; }
    # Pipelined ships (PO 2026-11-22): at most two batches in flight; a new one starts only once the one in flight has
    # merged, so its preview and unit tests run during that batch's deploy and prod e2e, and it merges after it ends.
    inflight=$(ls -d "$SQ"/inflight/*/ 2>/dev/null | wc -l | tr -d ' ')
    [ "$inflight" -ge 2 ] && { sleep 30; continue; }
    AFTER=""
    if [ "$inflight" -eq 1 ]; then
      prev=$(basename "$(ls -d "$SQ"/inflight/*/)")
      # The orchestrator's "merged" line is block-buffered (seen 2026-11-22 23:01): ask GitHub for the PR state instead.
      pr=$(grep -oE 'https://github.com/[^"]+/pull/[0-9]+' "$L/ship-$prev.log" 2>/dev/null | tail -1)
      { grep -q '"merged": "' "$L/ship-$prev.log" 2>/dev/null || { [ -n "$pr" ] && [ "$(cd "$REPO" && gh pr view "$pr" --json state -q .state 2>/dev/null)" = MERGED ]; }; } || { sleep 30; continue; }
      AFTER=$L/ship-$prev.out
    fi
    # Port and fix lanes first (oldest first), then the rest oldest first: a port waits behind newer lanes, main moves on
    # and it clashes again (2026-11-22: ports 77/78 re-conflicted after queueing 90 minutes).
    # Deferred lanes lead: otherwise a stream of new fix lanes clashing with them starves them (2026-11-22: 131 deferred 4x).
    items=(); while IFS= read -r f; do items+=("$f"); done < <( { P=$(grep -l '^prio=1' "$SQ"/*.ship 2>/dev/null); [ -n "$P" ] && ls -tr $P 2>/dev/null; ls "$SQ"/*-state-sync*.ship 2>/dev/null; D=$(grep -l '^deferred=1' "$SQ"/*.ship 2>/dev/null); [ -n "$D" ] && ls -tr $D 2>/dev/null; ls -tr "$SQ"/*.ship 2>/dev/null | grep -vxF "$D" | grep -E '/([0-9]+-|[0-9]{8}-[0-9]{4}-G[0-9]+-D[0-9]+-)(port|fix)-'; ls -tr "$SQ"/*.ship 2>/dev/null | grep -vxF "$D" | grep -vE '/([0-9]+-|[0-9]{8}-[0-9]{4}-G[0-9]+-D[0-9]+-)(port|fix)-'; } | awk 'NF && !seen[$0]++' )
    [ ${#items[@]} -eq 0 ] && { sleep 60; continue; }
    [ -z "$AFTER" ] && busy && { sleep 60; continue; }
    # Do not build a batch inside a ship hold (shipq3 would sit on it while newer lanes finish): hours 00/02/06/12/18
    # and after :20 of the hour before 00/06/12/18 (job windows, PO 2026-10-16).
    # No batch hold here any more: shipq3 holds only the merge and deploy (2026-11-22), the preview runs in any hour.
    # Gather: with lanes still running, give a short batch up to 3 minutes to fill (was 10; PO 2026-11-22 fast fixes) before shipping it.
    age=$(( $(date +%s) - $(file_mtime "${items[0]}") ))
    if [ ${#items[@]} -lt "$BATCH" ] && [ "$age" -lt 180 ] && pgrep -f "claude_task[.]sh|argon_task_neon[.]py" >/dev/null; then sleep 60; continue; fi
    # PO 2026-11-24 "tek tek": while ship-queue/ONE_BY_ONE exists every ship carries one item.
    if [ -e "$SQ/ONE_BY_ONE" ]; then BATCH=1; else BATCH=$BATCH0; fi
    sel=()
    for f in "${items[@]}"; do
      grep -q '^review=pending' "$f" && continue   # tier B review still running (b-review.sh)
      # Main-green gate (main-green.sh, PO 2026-11-24): while main is red only the fix for main ships.
      [ -e "$SQ/MAIN_RED" ] && ! grep -q '^mainfix=1' "$f" && continue
      if grep -q '^single=1' "$f"; then [ ${#sel[@]} -eq 0 ] && sel=("$f"); break; fi
      sel+=("$f"); [ ${#sel[@]} -ge "$BATCH" ] && break
    done
    # Nothing eligible (main red and no mainfix item, or all under review): wait instead of exiting on an empty sel.
    [ ${#sel[@]} -eq 0 ] && { sleep 60; continue; }
    git -C "$REPO" fetch -q origin main || { log "fetch failed"; sleep 120; continue; }
    git -C "$REPO" worktree remove --force "$WT" >/dev/null 2>&1; git -C "$REPO" worktree prune
    git -C "$REPO" worktree add -q --detach "$WT" origin/main || { log "worktree add failed"; sleep 300; continue; }
    cd "$WT" || continue
    ok=(); names=(); subjects=(); body=$(mktemp); G=0
    for f in "${sel[@]}"; do
      br=$(field branch "$f"); n=$(field name "$f")
      git rev-parse -q --verify "$br" >/dev/null || { log "FAILED $n: branch $br missing"; mv "$f" "$SQ/failed/"; continue; }
      mb=$(git merge-base "$br" origin/main); files=$(git diff --name-only "$mb" "$br")
      [ -z "$files" ] && { log "nothing to ship for $n (already on main)"; mv "$f" "$SQ/done/"; rm_lane_wt "$n"; continue; }
      if ! grep -q '^allow_paths=1' "$f" && echo "$files" | grep -qE "$GUARD" && agy_only; then
        agy_only_guard_review "$n" "$f" "$br" "$mb" "$files"
      fi
      if ! grep -q '^allow_paths=1' "$f" && echo "$files" | grep -qE "$GUARD"; then
        log "HELD $n: touches guarded paths ($(echo "$files" | grep -E "$GUARD" | head -3 | tr '\n' ' ')); needs a person"; mv "$f" "$SQ/held/"; continue
      fi
      git diff --binary "$mb" "$br" > /tmp/shiprun.patch
      git apply -3 --index /tmp/shiprun.patch > /tmp/shiprun.err 2>&1; rc=$?
      uu=$(git diff --name-only --diff-filter=U)
      # Backlog closures from two lanes touch the same JSON lines; merge project/*.json by item id instead of
      # queueing a port lane (6 such conflicts 2026-11-30). A real clash (same item changed both ways) still fails.
      jm=$(echo "$uu" | grep -E "$PROJECT_JSON" || true)
      if [ -n "$jm" ] && python3 "$OPS_DIR/project_json_merge.py" "$mb" "$br" $jm > /tmp/shiprun.jm 2>&1; then
        git add $jm; G=1; uu=$(git diff --name-only --diff-filter=U); [ -z "$uu" ] && rc=0
        log "JSON-MERGED $n: $(echo $jm | tr '\n' ' ')"
      fi
      if [ -n "$uu" ] && ! echo "$uu" | grep -qvE "$GEN"; then
        for x in $uu; do git show HEAD:"$x" > "$x" 2>/dev/null; git add "$x"; done; G=1; rc=0
      fi
      if { [ "$rc" != 0 ] || [ -n "$(git diff --name-only --diff-filter=U)" ]; } && [ ${#ok[@]} -gt 0 ]; then
        # Clashes with a lane earlier in this batch, not with main: keep it queued; it leads the next batch on the new main.
        log "DEFER $n: clashes with ${names[*]} in this batch; next batch"
        grep -q '^deferred=1' "$f" || { touch -r "$f" /tmp/shiprun.mt; echo deferred=1 >> "$f"; touch -r /tmp/shiprun.mt "$f"; }
        git reset -q --hard HEAD; git clean -fdq; continue
      fi
      if [ "$rc" != 0 ] || [ -n "$(git diff --name-only --diff-filter=U)" ]; then
        log "CONFLICT $n with main: $( (git diff --name-only --diff-filter=U; head -2 /tmp/shiprun.err) | head -3 | tr '\n' ' ')"
        git reset -q --hard HEAD; git clean -fdq
        mv "$f" "$SQ/failed/"
        # Review-fix lanes (NN-fix-review-*) may be ported like any lane; pipeline fix lanes may not (265/267/268 dropped 2026-11-23).
        case "$n" in *estate*) log "no port for $n (PO 2026-11-23: Estate work stopped)";; *[0-9]-port-*[0-9]-port-*|*[0-9]-fix-[0-9]*) log "ALERT no third port for $n; left in failed/";;
          *) lane_brief "port-$n" "origin/main" "# Task: carry lane $n onto the current main
Branch $br holds finished work that no longer applies cleanly to origin/main. Re-apply its changes on this worktree
(\`git diff $mb $br\` shows them; \`git log $mb..$br\` explains them), resolving conflicts so both main's newer work and
the lane's change are kept. Run the tests the change touches, then commit with the lane's original message.";;
        esac; rm_lane_wt "$n"; continue
      fi
      git -c user.name="$(git config user.name)" -c user.email="$(git config user.email)" commit -q --no-verify -m "tmp $n"
      ok+=("$f"); names+=("$n"); subjects+=("$(git log -1 --format=%s "$br")")
      git log --reverse --format='%B' "$mb..$br" | grep -vE '^Co-Authored-By:' >> "$body"
    done
    [ ${#ok[@]} -eq 0 ] && { cd "$J"; continue; }
    git reset -q --soft origin/main
    if [ "$G" = 1 ]; then
      python3 tools/delivery/successor_index.py render >/dev/null 2>&1; git add -A docs
      # project/QUEUE.md is rendered from project/*.json (GOV.ORCH.5): re-render it from the merged JSON so a backlog lane
      # never needs a port lane only for this file (9 such conflicts 2026-11-26).
      python3 tools/delivery/project_queue.py render >/dev/null 2>&1; git add project/QUEUE.md
      (cd ui2 && UI2_DECISION_TABLE_RECORD=$PWD/service/src/test/resources/authorization/route-authorization-decision-table.golden.txt \
        ./gradlew -q :service:test --tests '*RouteAuthorizationDecisionTableTest*' --offline >/dev/null 2>&1)
      git add ui2/service/src/test/resources/authorization/route-authorization-decision-table.golden.txt 2>/dev/null
      [ -f tools/security/aiview_leak_audit/gen_routes.py ] && python3 tools/security/aiview_leak_audit/gen_routes.py >/dev/null 2>&1 && git add -A tools/security/aiview_leak_audit
    fi
    read -r ID DTOT < <(bash "$OPS_DIR/counter.sh" D "${names[*]}")
    if [ ${#ok[@]} -eq 1 ]; then TITLE=${subjects[0]}; else TITLE="Deploy $ID #$DTOT: $(IFS=';'; echo "${subjects[*]}" | sed 's/;/; /g')"; fi
    TITLE=$(echo "$TITLE" | cut -c1-120)
    { echo "$TITLE"; echo; [ ${#ok[@]} -gt 1 ] && echo "Lanes: ${names[*]}" && echo; sed '/^tmp /d' "$body" | cat -s
      echo; echo "Co-Authored-By: Claude Haiku 5.5 <$OPS_NOREPLY>"; echo "Co-Authored-By: Claude Opus 5.5 <$OPS_NOREPLY>"; } > "$J/batches/$ID.msg"
    git -c user.name="$(git config user.name)" -c user.email="$(git config user.email)" commit -q --no-verify -F "$J/batches/$ID.msg" \
      || { log "nothing left to commit for ${names[*]}"; for f in "${ok[@]}"; do mv "$f" "$SQ/done/"; done; cd "$J"; continue; }
    # The commit lives in this worktree: name it by its sha (a bare HEAD would resolve in the main checkout; 11-22 bug).
    git -C "$REPO" branch -f "batch/$ID" "$(git rev-parse HEAD)"
    [ "$(git -C "$REPO" rev-list --count origin/main..batch/$ID)" = 1 ] || { log "batch/$ID is not one commit on origin/main; items stay queued"; cd "$J"; sleep 300; continue; }
    cd "$J" || exit 1
    git -C "$REPO" worktree remove --force "$WT" >/dev/null 2>&1
    mkdir -p "$SQ/inflight/$ID"; for f in "${ok[@]}"; do mv "$f" "$SQ/inflight/$ID/"; done
    log "SHIPPING batch/$ID: ${names[*]}${AFTER:+ (pipelined behind $(basename "$AFTER" .out | sed 's/^ship-//'))}"
    OUT=$L/ship-$ID.out; rm -f "$OUT"
    # NEXUS_SHIP_ITEMS: shipq3.sh reuses a harness PASS for the exact shipped tree (PO 2026-11-25 option A).
    NEXUS_SHIP_AFTER="$AFTER" NEXUS_SHIP_ITEMS="$SQ/inflight/$ID" nohup bash "$OPS_DIR/shipq3.sh" "$OUT" "" "batch/$ID" "$TITLE" "Auto ship by ship-runner. Lanes: ${names[*]}" "ship-$ID" >/dev/null 2>&1 &
    sleep 60
  done
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then ship_main "$@"; fi
