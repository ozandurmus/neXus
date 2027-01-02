#!/bin/bash
# Ships finished lanes back to back without a Claude session awake (PO 2026-11-22: "shipler arka arkaya girecek").
# Queue: $NEXUS_OPS_STATE/ship-queue/<name>.ship, lines: branch=<ref>, name=<lane name>, optional allow_paths=1,
# single=1, retries=<n>. lane-runner.sh writes one for every lane that ends exit=0 with a commit.
# Each round: up to BATCH items (oldest first) become ONE commit on origin/main in $NEXUS_OPS_CODO/nexus-shiprun (each lane's
# own diff from its merge-base); a lane that conflicts is left out and gets a port lane; then shipq3.sh ships it
# (scoped unit tests, preview e2e, security gate, merge, deploy, prod e2e) and the runner waits for its DONE line.
# SHIPPED: lane worktrees removed (PO 2026-11-20), items to done/. FAILED: the culprit is named from failures.json (BLAME
# lines; blame_and_route below, lane G1616), else only the failing tests run on each candidate's own tree (isolating/);
# halves (group=<ID>a|b; PO decision record 2026-12-02) are the last resort; the culprit goes to
# failed/ with one fix lane; an infrastructure failure (VPN, security gate, busy deploy) keeps
# the item queued and pauses the runner after the second one in a row (ship-queue/PAUSED; delete it to resume).
# Versioned copy (tools/delivery/ops, 2026-11-24 review): the state-sync trigger is replaced by record_fold_hook (a no-op);
# a lane the runner gives up on (no second fix, no third port) is logged as ALERT and listed by status.sh and watch-check.sh.
# Queue policy (PO_DECISION_RECORD_2026_12_02_DELIVERY_SPEED.md, lane G1581): an item whose diff is frontend-only ships
# alone ahead of the batches (express, after prio=1); duplicates move to superseded/ (class 4); every conflict_scan_min
# minutes each queued item is merge-tree'd against origin/main and a real conflict queues its port lane at once and moves
# the item to reland/ (class 5); allow_paths/approved/prio are never inherited by a fix lane (class 6); every entry carries
# the stage timestamps queued_at, harness_done_at, review_done_at, batch_start_at and live_at (daily-metrics.py).
# Class 9: no batch starts while the test server cannot be reached (server_gate, ops_lib.sh), and a batch that lost it
# before its merge stays queued: no failed or held record, no fix lane, no PAUSED file.
# The file only defines functions when sourced (tests); it runs the loop when executed.
# launchd: com.securityexpert.overwatch.ship-runner (KeepAlive), log $NEXUS_OPS_STATE/logs/ship-runner.log
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
SQ=$OPS_STATE/ship-queue; LQ=$OPS_STATE/lane-queue; L=$OPS_STATE/logs; J=$OPS_STATE
WT=$OPS_CODO/nexus-shiprun; REPO=$OPS_REPO
log() { ops_log "$@"; }
# Paths a lane must not change without a person looking (allow_paths=1 in the .ship file overrides).
# Tier C (PO 2026-11-23): security-relevant runtime code and its tests are held for a person too: device transport,
# credentials, failover, authorization, redaction/sanitizer, security, job claim/lease and endpoint admission.
GUARD='^(\.github/|\.githooks/|deploy/|scripts/|tools/delivery/|security/|ui2/service/src/main/resources/db/migration/|ui2/capability-registry/src/main/resources/capabilities/|ui2/sanitizer/)|^ui2/[^/]+/src/main/java/.*/(transport|credential|failover|authz|redaction|security|lease|admission)/|Allowlist\.java$|GateRegistry'
# Rendered files: a lane's own edit to RENDERED is dropped before merge ("ours = re-render") and re-rendered on the merged
# tree; route-authorization goldens take HEAD on conflict and re-record after all lanes are applied (failure class 39).
RENDERED='^(project/QUEUE\.md|docs/design/DECISION_RECORD_SUCCESSOR_INDEX\.md|docs/history/INDEX\.md|docs/repo_inventory\.csv|tools/security/aiview_leak_audit/routes\.json)$'
RENDERED_EXCLUDE=(':(exclude)project/QUEUE.md' ':(exclude)docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md' ':(exclude)docs/history/INDEX.md' ':(exclude)docs/repo_inventory.csv' ':(exclude)tools/security/aiview_leak_audit/routes.json')
RENDERED_SOURCES='^(project/|docs/design/|[^/]+\.md$|tools/tests/test_[^/]*\.py$|ui2/service/src/test/resources/authorization/)'
GEN='^(project/QUEUE\.md|docs/design/DECISION_RECORD_SUCCESSOR_INDEX\.md|docs/history/INDEX\.md|docs/repo_inventory\.csv|tools/security/aiview_leak_audit/routes\.json|ui2/service/src/test/resources/authorization/route-authorization-[a-z0-9-]+\.golden\.txt)$'
# Class 51 (2026-12-10): the monthly archives (archive/backlog_terminal_<yyyy>_<mm><x>.json) merge by id like the main archive.
PROJECT_JSON='^project/(backlog\.json|archive/backlog_terminal[^/]*\.json|java_product_plan\.json)$'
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
    # A HOST-A test run (hosta_test_run.py) is 'ssh ... python3 -I -c <inline script>' whose text names hosta_deploy.sh: not a deploy
    # (G2117, 2026-12-08 16:10-16:20). A real deploy runs these scripts as their own processes, which still count.
    ps -o command= -p "$p" | head -1 | grep -qE '^([^ ]*/)?ssh( |$)|^([^ ]*/)?python[0-9.]*( +-[A-Za-z]+)* +-[A-Za-z]*c( |$)' && continue
    return 0
  done; return 1; }
# No batch or merge hold here: only the production rollout waits for its slot at a job window start
# (standalone_orchestrate.py _rollout_slot_wait; PO decision record 2026-12-02 decision (2), superseding the 2026-10-16 holds).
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
  # express_item's per-tip cache (.express-cache/<sha>): entries older than 2 days are of tips long shipped or replaced.
  [ -d "$J/.express-cache" ] && find "$J/.express-cache" -type f -mmin +2880 -delete 2>/dev/null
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
# ship_lost_server <ID>: 0 when batch/<ID> ended on an infrastructure failure before its merge and the test server does not
# answer now. A named test failure, a merged batch, a rollback and a host stop are never this.
SHIP_INFRA_WHY='preview e2e failed|"e2e": "INFRA"|E2E: INFRA|security gate|still running|rebase|could not resolve|Connection|timed out|ssh|previous ship rolled back|GraphQL|api.github.com|pull request not merged|still pending|cancelled|could not open the pull request|HTTP (408|429|5[0-9][0-9])|Too Many Requests|Bad Gateway|RPC failed|remote end hung up|unexpected disconnect'
ship_lost_server() {
  local out=$L/ship-$1.out slog=$L/ship-$1.log why
  grep -qE '^(ROLLED BACK|ROLLBACK FAILED|HOST_TREE_DIRTY|NOTHING_APPLIED) ' "$out" 2>/dev/null && return 1
  grep -q '"merged": "' "$slog" 2>/dev/null && return 1
  grep -q '^PREVIEW E2E FAILED TEST:' "$slog" 2>/dev/null && return 1
  why=$(grep '^FAILED' "$out" 2>/dev/null | tail -3)
  if printf '%s' "$why" | grep -q 'unit tests did not pass'; then
    grep -qE 'FAIL INFRA|smoke INFRA|carrier=infra' "$L/pretest-ship-$1.out" "$L/pretest-ship-$1.verdict" 2>/dev/null || return 1
  elif ! grep -q '^INFRA ' "$out" 2>/dev/null; then
    printf '%s' "$why" | grep -qiE "$SHIP_INFRA_WHY" || return 1
  fi
  ! server_gate ship log fresh
}
# close_batch_pr <ID>: a failed batch never merges under its own ID again (retry/split ship new IDs), so its PR is closed and
# GitHub lists only live work (4 stale PRs 2026-11-23).
close_batch_pr() {
  ( cd "$REPO" && gh pr list --head "batch/$1" --state open --json number -q ".[].number" 2>/dev/null | xargs -I{} gh pr close {} --comment "Batch failed; its changes are retried or split into later batches by the ship runner." >/dev/null 2>&1 )
}
# Finish an in-flight batch whose shipq3 wrote DONE: SHIPPED items to done/, a failure back to the queue (retry, split,
# blame or a fix lane). In-flight items live in ship-queue/inflight/<ID>/ so a pipelined batch cannot pick them again.
# refresh_shared_checkout: after a shipped batch, move the folder the sessions open (delivery setting shared_checkout; empty =
# off) to origin/main and name the rule files that changed (PO 2026-12-24: always work with current data, load the rules
# again after every deploy; the folder was nine days old). Nothing is lost: a folder on a branch, with tracked changes or
# with commits that are not on main stays as it is and is reported; git refuses to overwrite an untracked file.
RULE_FILES="AGENTS.md CLAUDE.md PO.md AI_START_HERE.md roles docs/operations/delivery"
refresh_shared_checkout() {
  local d why="" rules old
  d=$(ops_setting shared_checkout ""); [ -n "$d" ] || return 0
  old=$(git -C "$d" rev-parse --verify -q HEAD 2>/dev/null) || { log "ALERT SHARED FOLDER not moved: no git checkout"; return 0; }
  git -C "$d" fetch -q origin main 2>/dev/null || why="fetch failed"
  if [ -n "$why" ]; then :
  elif git -C "$d" symbolic-ref -q HEAD >/dev/null; then why="on a branch"
  elif [ -n "$(git -C "$d" status --porcelain -uno 2>/dev/null)" ]; then why="tracked changes"
  elif ! git -C "$d" merge-base --is-ancestor HEAD origin/main 2>/dev/null; then why="commits that are not on main"
  elif ! git -C "$d" checkout -q --detach origin/main 2>/dev/null; then why="an untracked file is in the way"; fi
  [ -z "$why" ] || { log "ALERT SHARED FOLDER not moved: $why"; return 0; }
  # shellcheck disable=SC2086  # a list of paths
  rules=$(git -C "$d" diff --name-only "$old" HEAD -- $RULE_FILES 2>/dev/null | tr '\n' ' ')
  log "SHARED FOLDER at $(git -C "$d" rev-parse --short HEAD); rules changed: ${rules:-none}"
}
finish_batch() {
  local ID=$1 D="$SQ/inflight/$1" OUT="$L/ship-$1.out" ok=() names=() f i dl why culprit names_in hits br mb b n clean_why diag sec_summary="" sec_pregate_blocked=0 secfix=""
  grep -q '^DONE' "$OUT" 2>/dev/null || return 0
  for f in "$D"/*.ship; do [ -e "$f" ] || continue; ok+=("$f"); names+=("$(field name "$f")"); done
  [ ${#ok[@]} -eq 0 ] && { rm -rf "$D"; return 0; }
  # Workloads rolled by this batch's deploy (standalone_orchestrate.py DEPLOY_TARGETS line; module map step 1,
  # 2026-12-02): "DEPLOY batch/<id>: <n>/<all> <targets> | <why>", counted by daily-metrics.py whether or not it shipped.
  dl=$(grep -E '^DEPLOY_TARGETS [0-9]+/[0-9]+ ' "$L/ship-$ID.log" 2>/dev/null | tail -1 | cut -c16-260)
  [ -n "$dl" ] && log "DEPLOY batch/$ID: $dl"
  # The deploy's hold for a running rule change job (G3062): counts and seconds only.
  while IFS= read -r i; do
    case "$i" in
      "ALERT rule-change: "*) log "ALERT rule-change batch/$ID: ${i#ALERT rule-change: }";;
      "WAIT rule-change: "*) log "WAIT rule-change batch/$ID: ${i#WAIT rule-change: }";;
      "Module waiting for rule change: "*) log "WAIT rule-change batch/$ID: ${i#Module waiting for rule change: }";;
    esac
  done < <(grep -E '^(Module waiting for rule change|WAIT rule-change|ALERT rule-change): ' "$L/ship-$ID.log" 2>/dev/null)
  if grep -q '^SHIPPED' "$OUT"; then
    infra=0; log "SHIPPED batch/$ID: ${names[*]}"
    for i in "${!ok[@]}"; do stamp_entry "${ok[$i]}" live_at; mv "${ok[$i]}" "$SQ/done/"; ok[$i]="$SQ/done/$(basename "${ok[$i]}")"; rm_lane_wt "${names[$i]}"; done
    # Over the lead-time target (PO 2026-12-24, 45 minutes): one ALERT SLOW line per item with its stages. A warning only.
    while IFS= read -r i; do [ -n "$i" ] && log "$i"; done < <(python3 "$OPS_DIR/daily-metrics.py" --slow "${ok[@]}" 2>/dev/null)
    # State sync used to queue a Sonnet lane here after every 2 shipped batches (13 lanes/day, 18 % of all lane starts on
    # 2026-11-24). The records are now folded deterministically from what merged (a later lane); until then this is a no-op.
    record_fold_hook "${names[*]}"
    refresh_shared_checkout
    # A shipped change to any pipeline file takes effect once no batch is in flight (self_update_if_idle): a change under
    # tools/delivery/ops/ also re-executes the runner (SELF_UPDATE=1); any other tools/delivery/ or requirements*.txt
    # change only moves the runner checkout (SELF_UPDATE=2). Failure class 42: a lane_harness.py change shipped at 08:49
    # on 2026-12-08 but the runner kept running the old copy for 40+ minutes.
    changed=$(git -C "$REPO" diff --name-only "batch/$ID~1" "batch/$ID" 2>/dev/null)
    if printf '%s\n' "$changed" | grep -q '^tools/delivery/ops/'; then SELF_UPDATE=1
    elif [ "$SELF_UPDATE" != 1 ] && printf '%s\n' "$changed" | grep -Eq '^(tools/delivery/|requirements[^/]*\.txt$)'; then SELF_UPDATE=2; fi
    rm -rf "$D"; return 0
  fi
  # Back into the queue (mv keeps the mtime, so the order holds); the decisions below annotate or move them there.
  for i in "${!ok[@]}"; do mv "${ok[$i]}" "$SQ/"; ok[$i]="$SQ/$(basename "${ok[$i]}")"; done
  rm -rf "$D"
  if ship_lost_server "$ID"; then
    close_batch_pr "$ID"
    log "batch/$ID not merged: the test server was lost; items stay queued, nobody at fault: ${names[*]}"
    return 0
  fi
  if grep -q '^INFRA ' "$OUT" 2>/dev/null; then
    infra_line=$(grep '^INFRA ' "$OUT" | tail -1)
    pause_pipeline "$SQ/PAUSED" "$infra_line"
    mkdir -p "$SQ/failed"
    for i in "${!ok[@]}"; do
      stamp_entry "${ok[$i]}" infra_failed_at
      mv "${ok[$i]}" "$SQ/failed/"
      log "INFRA $ID: ${names[$i]} held in failed/; no blame lane, no revert, no requeue"
    done
    log "$infra_line"
    infra=0
    return 0
  fi
  # A dirty host checkout or a deploy that changed nothing (shipq3.sh): a person looks at the host; no lane is at fault.
  if grep -qE '^(HOST_TREE_DIRTY|NOTHING_APPLIED) ' "$OUT" 2>/dev/null; then host_stop "$ID"; return 0; fi
  why=$(grep -E '^FAILED|not merged|did not pass|could not open the pull request|git push .* failed|HTTP (408|429|5[0-9][0-9])|Too Many Requests|RPC failed|remote end hung up|unexpected disconnect|Could not resolve host' "$OUT" | tail -3 | tr '\n' ' ' | cut -c1-400); log "FAILED batch/$ID: $why"
  # A download broke off during the deploy's image build (shipq3.sh, the fixed word): nothing was rolled out.
  if grep -q '^ENV_FAILURE .*IMAGE_TRANSFER_FAULT' "$OUT" 2>/dev/null; then image_transfer_failure; return 0; fi
  # An environment failure AFTER the merge (PO 2026-12-05; shipq3.sh wrote ENV_FAILURE: the rollback restored the old images
  # and they fail the same e2e tests): nobody is blamed, no fix lane; the entries are queued once more (the change is on
  # main, so the next deploy carries it). A second environment failure for the same entry takes the normal path below.
  if grep -q '^ENV_FAILURE ' "$OUT" 2>/dev/null && ! grep -qs '^env_requeued=1' "${ok[@]}"; then env_failure_requeue; return 0; fi
  # A deploy-gate (security gate) failure AFTER the merge is a code failure, never infrastructure (review 2026-12-02): the
  # change is on main, so a re-queued item would only reach done/ through the "already on main" path, as if it had shipped.
  if deploy_gate_failed_after_merge "$ID" "$why"; then deploy_gate_failure "$ID" "$why"; return 0; fi
  # The batch ahead failed after its merge (shipq3.sh would not merge on top of it): these items are not at fault and
  # stay queued; MAIN_RED (set for the batch ahead) keeps them until the fix for main has shipped.
  if echo "$why" | grep -q 'previous ship failed after its merge'; then
    log "batch/$ID not merged: the batch ahead failed after its merge; items stay queued"; return 0
  fi
  close_batch_pr "$ID"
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
     && echo "$why" | grep -qiE "$SHIP_INFRA_WHY"; then
    infra=$((infra + 1))
    if [ "$infra" -ge 2 ]; then pause_pipeline "$SQ/PAUSED" "two infrastructure failures in a row"; log "PAUSED: two infrastructure failures in a row; items stay queued (remove only a pipeline PAUSED or wait for expiry)"; fi
    return 0
  fi
  infra=0
  blame_and_route "$ID"
}
# env_failure_requeue: finish_batch's ok[]/names[] (back in the queue) are queued again once, with no culprit and no fix lane.
# Counts as an infrastructure failure: two in a row pause the runner.
env_failure_requeue() {
  local i
  log "BLAME none: environment (old image fails the same tests)"
  for i in "${!ok[@]}"; do
    requeue_once "${ok[$i]}"
    log "REQUEUE ${names[$i]}: environment failure after its merge, not at fault; queued again once"
  done
  count_environment_failure
}
# image_transfer_failure: the same, per entry, for an image download that broke off (IMAGE_TRANSFER_FAULT). An entry that
# was queued again once already is held in failed/ for a person, still with no blame, no fix lane and no revert.
image_transfer_failure() {
  local i
  log "BLAME none: IMAGE_TRANSFER_FAULT (an image download broke off; nothing was rolled out)"
  for i in "${!ok[@]}"; do
    if grep -qs '^env_requeued=1' "${ok[$i]}"; then
      mkdir -p "$SQ/failed"; stamp_entry "${ok[$i]}" infra_failed_at; mv "${ok[$i]}" "$SQ/failed/"
      log "HELD ${names[$i]}: IMAGE_TRANSFER_FAULT again after one re-queue; held in failed/; no blame lane, no revert"
    else
      requeue_once "${ok[$i]}"
      log "REQUEUE ${names[$i]}: IMAGE_TRANSFER_FAULT after its merge, not at fault; queued again once"
    fi
  done
  count_environment_failure
}
# host_stop <ID>: finish_batch's ok[]/names[] (back in the queue) after HOST_TREE_DIRTY or NOTHING_APPLIED. The runner
# pauses with the reason; no blame, no fix lane, no revert, and the host checkout is never touched. HOST_TREE_DIRTY merged
# nothing: the items stay queued. NOTHING_APPLIED merged but did not deploy: the items go to held/ (queued, they would
# reach done/ as "already on main" without a deploy).
host_stop() {
  local ID=$1 reason i
  infra=0
  reason=$(grep -E '^(HOST_TREE_DIRTY|NOTHING_APPLIED) ' "$L/ship-$ID.out" | tail -1 | cut -c1-300)
  if [[ "$reason" == NOTHING_APPLIED* ]]; then
    reason="$reason (see logs/ship-$ID.log); fix the cause on the host, the next deploy carries the change"
    mkdir -p "$SQ/held"
    for i in "${!ok[@]}"; do
      stamp_entry "${ok[$i]}" not_deployed_at; mv "${ok[$i]}" "$SQ/held/"
      log "HELD ${names[$i]}: merged, not deployed; not at fault; no fix lane, no revert"
    done
  else
    log "batch/$ID not merged; items stay queued; no lane at fault: ${names[*]}"
  fi
  pause_pipeline "$SQ/PAUSED" "$reason"
  log "PAUSED: $reason"
}
# requeue_once <entry>: mark a queued entry as re-queued once, keeping its place in the queue (mtime).
requeue_once() {
  local keep
  entry_drop_key "$1" group
  keep=$(mktemp) && touch -r "$1" "$keep" && echo "env_requeued=1" >> "$1" && touch -r "$keep" "$1"; rm -f "$keep"
}
count_environment_failure() {
  infra=$((infra + 1))
  if [ "$infra" -ge 2 ]; then pause_pipeline "$SQ/PAUSED" "two infrastructure failures in a row"; log "PAUSED: two infrastructure failures in a row; items stay queued (remove only a pipeline PAUSED or wait for expiry)"; fi
}
# ---- culprit from the logs, never by re-shipping halves (PO 2026-12-02 10:05, lane G1616) ----------------------------
# A failed batch is no longer blamed by grepping file names out of the reason and then split into halves that ship again
# (each try a 40-50 minute ship). Every pretest/preview failure is in logs/ship-<ID>.failures.json (failure_record.py:
# jt.sh writes the Java/vitest records while the pretest tree exists, collect adds the preview e2e titles, compile and
# tools failures and the test file / e2e screen and route from the shipped tree). failure_blame.py decide maps each
# failing test to the code it covers and intersects it with each item's own changed paths: exactly one item = BLAME
# <item> <test> <reason> in this log, that item fails (fix lane), the others are re-queued at once without re-testing.
# Ambiguous or no match: ONLY the failing tests run on each candidate item's own tree side by side (HOST-A, one pod per
# item; failure_blame.py isolate) -- minutes, not a ship -- while the rest of the queue keeps shipping; the item whose
# tree fails is the culprit, none -> FLAKY_OR_INTERACTION (all re-queued, recorded in failure-class-register.log; a
# second one for the same items splits them). Split-to-halves stays only as the last resort: a failure that cannot run
# alone (an e2e spec while no single-spec runner is configured) or an isolation that could not run.
TESTREPORT=${NEXUS_TESTREPORT_DIR:-$OPS_DIR/../../testreport}
# failure_record_collect <ID> <why>: complete logs/ship-<ID>.failures.json from the logs and the shipped tree.
failure_record_collect() {
  local rev; rev=$(git -C "$REPO" rev-parse -q --verify "batch/$1^{commit}" 2>/dev/null || true)
  python3 "$TESTREPORT/failure_record.py" collect --record "$L/ship-$1.failures.json" --pretest-out "$L/pretest-ship-$1.out" \
    --ship-log "$L/ship-$1.log" --why "$2" --repo "$REPO" ${rev:+--rev "$rev"} >/dev/null 2>&1 || true
}
# failure_summary <ID>: one line per recorded failure (for fix-lane briefs), at most 10.
failure_summary() { python3 "$TESTREPORT/failure_record.py" show "$L/ship-$1.failures.json" 2>/dev/null | head -10 | strip_worktree_paths; }
# index_of <name>: the index of <name> in names[], else nothing.
index_of() { local i; for i in "${!names[@]}"; do [ "${names[$i]}" = "$1" ] && { echo "$i"; return 0; }; done; return 1; }
# blame_and_route <ID>: called by finish_batch with ok[]/names[] (entries back in the queue), why, sec_* set.
blame_and_route() {
  local ID=$1 plan="$L/ship-$1.blame.json" rev args=() out line kw nm rest i culprit_i=() iso_i=() last_i=() f text
  failure_record_collect "$ID" "$why"
  rev=$(git -C "$REPO" rev-parse -q --verify "batch/$ID^{commit}" 2>/dev/null || true)
  for i in "${!ok[@]}"; do args+=(--item "${names[$i]}=$(field branch "${ok[$i]}")"); done
  text=$( { echo "$why"; cat "$L/pretest-ship-$ID.verdict" 2>/dev/null; } | tr '\n' ' ')
  out=$(python3 "$TESTREPORT/failure_blame.py" decide --record "$L/ship-$ID.failures.json" --repo "$REPO" ${rev:+--rev "$rev"} \
        --why "$text" --plan-out "$plan" "${args[@]}" 2>/dev/null) || out=""
  # No decision at all (the tool failed): a lone item is its own culprit; otherwise every item is a last-resort
  # candidate, exactly as before this change.
  if [ -z "$out" ] && [ ${#ok[@]} -eq 1 ]; then out="BLAME ${names[0]} - the only item of the batch (no failure record)"; fi
  [ -n "$out" ] || out=$(for i in "${!names[@]}"; do echo "LAST_RESORT ${names[$i]}"; done)
  while IFS= read -r line; do
    read -r kw nm rest <<< "$line"
    i=$(index_of "$nm") || i=""
    case "$kw" in
      BLAME) log "$line"; [ -n "$i" ] && case " ${culprit_i[*]-} " in *" $i "*) ;; *) culprit_i+=("$i");; esac;;
      ISOLATE) [ -n "$i" ] && iso_i+=("$i");;
      LAST_RESORT) [ -n "$i" ] && last_i+=("$i");;
      REQUEUE) [ -n "$i" ] && { entry_drop_key "${ok[$i]}" group; [ ${#ok[@]} -gt 1 ] && log "REQUEUE $nm: not at fault for batch/$ID, queued again without a re-test"; };;
      NOTE) log "blame note batch/$ID: $nm $rest";;
    esac
  done <<< "$out"
  for i in ${culprit_i[@]+"${culprit_i[@]}"}; do
    [ ${#ok[@]} -gt 1 ] && log "blame: ${names[$i]} (failures.json names code only it changed); the other lanes stay queued"
    fail_item "${ok[$i]}" "${names[$i]}" "$ID"
  done
  if [ ${#iso_i[@]} -gt 0 ]; then
    if [ -n "$rev" ] && start_isolation "$ID" "$plan" "${iso_i[@]}"; then :; else last_i+=("${iso_i[@]}"); fi
  fi
  [ ${#last_i[@]} -gt 0 ] && last_resort "$ID" "${last_i[@]}"
  return 0
}
# start_isolation <ID> <plan> <indices...>: move the candidates to ship-queue/isolating/<ID>/ and run failure_blame.py
# isolate in the background; finish_isolation reads its verdict. 1 = could not start (the caller falls back).
start_isolation() {
  local ID=$1 plan=$2 D="$SQ/isolating/$1" i n="" tests; shift 2
  mkdir -p "$D" || return 1
  printf '%s\n' "$why" > "$D/why"
  for i in "$@"; do entry_drop_key "${ok[$i]}" group; mv "${ok[$i]}" "$D/"; n="$n ${names[$i]}"; done
  rm -f "$L/isolate-$ID.out"
  nohup python3 "$TESTREPORT/failure_blame.py" isolate --plan "$plan" --repo "$REPO" --base "batch/$ID~1" \
    --workdir "$OPS_CODO" > "$L/isolate-$ID.out" 2>&1 &
  echo $! > "$D/pid"
  tests=$(python3 -c 'import json,sys
try: print(" ".join(sorted({f.get("test_id","?").split(" > ")[0] for f in json.load(open(sys.argv[1]))["isolate_tests"]}))[:200])
except Exception: print("?")' "$plan" 2>/dev/null)
  log "ISOLATE batch/$ID:$n -- only the failing tests ($tests) run on each item's own tree, side by side"
  return 0
}
# last_resort <ID> <indices...>: the old path for candidates nobody can name: one retry of the whole set (never after a
# production rollback), then halves (bisect_batch). One candidate left alone simply stays queued.
last_resort() {
  local ID=$1 i sel=(); shift
  for i in "$@"; do sel+=("${ok[$i]}"); done
  if [ ${#sel[@]} -eq 1 ]; then log "no culprit named for $(field name "${sel[0]}") in batch/$ID; it stays queued"; return 0; fi
  if ! grep -qs '^retried=1' "${sel[@]}" && ! grep -q '^ROLLED BACK' "$L/ship-$ID.out" 2>/dev/null; then
    for f in "${sel[@]}"; do echo "retried=1" >> "$f"; done; log "no lane touched the failing files; retrying the batch once"; return 0
  fi
  log "LAST RESORT batch/$ID: no culprit could be named from the logs or by isolation; split into halves"
  bisect_batch "$ID" "${sel[@]}"
}
# finish_isolation <ID>: once failure_blame.py isolate wrote DONE (or died, or ran past isolate_deadline_min, default
# 90), act on its verdict. CULPRIT items fail (fix lane), the rest are re-queued; FLAKY_OR_INTERACTION re-queues all.
finish_isolation() {
  local ID=$1 D="$SQ/isolating/$1" O="$L/isolate-$1.out" pid f line kw nm rest i all_i=() ok=() names=() culprits=" " verdict=""
  local why sec_pregate_blocked=0 sec_summary="" tests
  [ -d "$D" ] || return 0
  if ! grep -q '^DONE' "$O" 2>/dev/null; then
    pid=$(cat "$D/pid" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && [ -z "$(find "$D/pid" -mmin +"$(ops_setting isolate_deadline_min 90)" 2>/dev/null)" ]; then return 0; fi
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
    printf 'UNSUPPORTED isolation ended without a verdict\nDONE\n' >> "$O"
  fi
  why=$(cat "$D/why" 2>/dev/null || true)
  for f in "$D"/*.ship; do [ -e "$f" ] || continue; mv "$f" "$SQ/"; ok+=("$SQ/$(basename "$f")"); names+=("$(field name "$SQ/$(basename "$f")")"); done
  rm -rf "$D"
  while IFS= read -r line; do
    read -r kw nm rest <<< "$line"
    case "$kw" in
      ITEM) log "isolate batch/$ID: $nm $rest";;
      CULPRIT) log "BLAME $nm $rest (isolation: fails alone on its own tree)"; culprits="$culprits$nm ";;
      FLAKY_OR_INTERACTION|UNSUPPORTED) verdict=$kw; tests=${line#"$kw"}; tests=${tests# };;
    esac
  done < "$O"
  [ ${#ok[@]} -gt 0 ] || return 0
  if [ "$culprits" != " " ]; then
    for i in "${!ok[@]}"; do
      case "$culprits" in *" ${names[$i]} "*) fail_item "${ok[$i]}" "${names[$i]}" "$ID";;
        *) log "REQUEUE ${names[$i]}: passes alone; not at fault for batch/$ID";; esac
    done
    return 0
  fi
  if [ "$verdict" = FLAKY_OR_INTERACTION ]; then
    echo "$(date '+%F %T') FLAKY_OR_INTERACTION batch/$ID tests: $tests items: ${names[*]}" >> "$OPS_STATE/failure-class-register.log" 2>/dev/null
    if grep -qs '^interaction_suspect=' "${ok[@]}" && [ ${#ok[@]} -gt 1 ]; then
      log "FLAKY_OR_INTERACTION batch/$ID again for ${names[*]}: split into halves (last resort)"; bisect_batch "$ID" "${ok[@]}"; return 0
    fi
    for f in "${ok[@]}"; do stamp_entry "$f" interaction_suspect "$ID"; done
    log "FLAKY_OR_INTERACTION batch/$ID: every candidate passes $tests alone; ${names[*]} re-queued, recorded for the failure-class register"
    return 0
  fi
  log "isolation of batch/$ID gave no verdict ($tests)"
  all_i=(); for i in "${!ok[@]}"; do all_i+=("$i"); done
  last_resort "$ID" "${all_i[@]}"
}
# renumber_requeue <entry> <name>: ship failure class 43 (2026-12-08). A lane whose migrations fell below main's top
# ("not above main") is renumbered by renumber-migrations.sh in its own worktree (a temporary one when the lane worktree is
# gone), committed on its branch ("Renumber migrations above main (failure class 43)"), and its ship record stays queued, so
# the pretest runs again; no repair lane. 0 = renumbered and re-queued; 1 = nothing done (already tried once, refused, no
# migration to move, no worktree), the caller falls back to the repair lane. The dry-run duty stays: allow_paths/approved
# are dropped from the entry, so a changed db/migration path is held for the orchestrator again (GUARD).
renumber_requeue() {
  local f=$1 n=$2 br wt tmp=0 out rc an ae
  grep -q '^renumbered_at=' "$f" && return 1
  br=$(field branch "$f"); [ -n "$br" ] || return 1
  wt=$OPS_CODO/nexus-q-$n
  if [ ! -d "$wt" ] || [ "$(git -C "$wt" rev-parse --abbrev-ref HEAD 2>/dev/null)" != "$br" ]; then
    wt=$OPS_CODO/nexus-renumber-$n; tmp=1
    git -C "$REPO" worktree remove --force "$wt" >/dev/null 2>&1
    git -C "$REPO" worktree add -q "$wt" "$br" >/dev/null 2>&1 || { log "RENUMBER $n: no worktree for $br; repair lane instead"; return 1; }
  fi
  GIT_TERMINAL_PROMPT=0 git -C "$REPO" fetch -q origin main >/dev/null 2>&1 || true
  out=$(bash "$OPS_DIR/renumber-migrations.sh" "$wt" "$n" 2>&1 </dev/null); rc=$?
  if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -q '^RENUMBER '; then
    an=$(git -C "$wt" config user.name 2>/dev/null || echo "nexus-ops"); ae=$(git -C "$wt" config user.email 2>/dev/null || echo "$OPS_NOREPLY")
    if ( cd "$wt" && GIT_AUTHOR_NAME="$an" GIT_AUTHOR_EMAIL="$ae" GIT_COMMITTER_NAME="$an" GIT_COMMITTER_EMAIL="$ae" \
         git commit -q --no-verify -m "Renumber migrations above main (failure class 43)" -m "$(printf '%s\n' "$out" | grep '^RENUMBER ')" \
         -m "Co-Authored-By: Claude Sonnet 5.5 <$OPS_NOREPLY>" ); then
      entry_drop_key "$f" group; entry_drop_key "$f" allow_paths; entry_drop_key "$f" approved
      stamp_entry "$f" renumbered_at
      log "RENUMBER $n: $(printf '%s\n' "$out" | grep '^RENUMBER ' | sed 's/^RENUMBER //' | tr '\n' ';') re-queued, pretest runs again (failure class 43)"
      [ "$tmp" -eq 1 ] && git -C "$REPO" worktree remove --force "$wt" >/dev/null 2>&1
      return 0
    fi
    git -C "$wt" reset -q --hard HEAD >/dev/null 2>&1
    out="commit failed"
  fi
  log "RENUMBER $n: not done (exit $rc: $(printf '%s' "$out" | tail -1 | cut -c1-200)); repair lane instead"
  [ "$tmp" -eq 1 ] && git -C "$REPO" worktree remove --force "$wt" >/dev/null 2>&1
  return 1
}
# fail_item <entry> <name> <ID>: the culprit goes to failed/ with one fix lane (pipeline fix lanes get no second fix).
# Reads why, ok[], sec_pregate_blocked and sec_summary from the caller.
fail_item() {
  local f=$1 n=$2 ID=$3 br migfix secfix extra clean_why diag recorded
  # Failure class 43: a single-lane batch that failed only because its migrations fell below main is renumbered, not repaired.
  if [ "${#ok[@]}" -eq 1 ] && [[ "$why" == *"not above main"* ]] && renumber_requeue "$f" "$n"; then return 0; fi
  br=$(field branch "$f"); entry_drop_key "$f" group; mv "$f" "$SQ/failed/"
  # Pipeline fix lanes (NN-fix-<lane>) get no second fix; review-fix lanes (NN-fix-review-*) are new work and may.
  case "$n" in *[0-9]-port-[0-9]*|*[0-9]-fix-[0-9]*) log "ALERT no second fix for $n; left in failed/";;
    *) migfix=""; [[ "$why" == *"not above main"* ]] && migfix=$'\n'"This failure is a migration number clash: rebase onto origin/main, get a new number with bash $OPS_DIR/reserve-migration.sh fix-$n, git mv the migration to that V number, replace every reference to the old number in this branch's files, run the migration/schema tests, commit."
       secfix=""; [ "${sec_pregate_blocked:-0}" -eq 1 ] && secfix=$'\n'"$(printf '%s' "$sec_summary" | strip_worktree_paths)"
       # Class 6 (PO decision record 2026-12-02): a fix lane never inherits allow_paths/approved/prio; only the
       # orchestrator writes them on a ship record (G1529 auto-released through an inherited allow_paths).
       extra=""
       clean_why=$(printf '%s' "$why" | strip_worktree_paths)
       recorded=$(failure_summary "$ID"); [ -n "$recorded" ] && recorded=$'\n'"Recorded failures (logs/ship-$ID.failures.json):"$'\n'"$recorded"
       diag=$(inline_log_tail "pretest-ship-$ID.out" "$L/pretest-ship-$ID.out"; inline_log_tail "ship-$ID.log" "$L/ship-$ID.log"; ci_failed_excerpt "$why" || true)
       lane_brief "fix-$n" "$br" "# Task: make lane $n pass the ship pipeline
Always read/edit files using repo-relative paths inside your current worktree; never call read_file on paths outside it.
This worktree is branch $br (finished lane $n). Shipping it failed: $clean_why${secfix}${recorded}
Find the failing test or check from the failure summary (and any inline diagnostic excerpts below), fix it in this branch's
changes (not by weakening the test), run that test and the module's tests, commit.${migfix}${diag}" ${extra:+"$extra"};;
  esac; rm_lane_wt "$n"
}
# deploy_gate_failed_after_merge <ID> <why>: 0 when batch/<ID> merged ("merged" line in its ship log) and the deploy-time
# security gate then failed: the failure names the security gate, or the ship log holds the deploy gate's summary with
# "passed": false (the pre-merge pregate's summary carries its own "SECURITY PREGATE SUMMARY:" prefix and is not this).
deploy_gate_failed_after_merge() {
  local log="$L/ship-$1.log"
  grep -q '"merged": "' "$log" 2>/dev/null || return 1
  echo "$2" | grep -qiE 'security gate' && ! echo "$2" | grep -qiE 'pre-merge security gate' && return 0
  grep -qE '^\{"passed":[[:space:]]*false' "$log" 2>/dev/null
}
# deploy_gate_failure <ID> <why>: every item of the batch to failed/ (stamped deploy_gate_failed_at, so no path ever moves
# it to done/), MAIN_RED set (main-green.sh's gate: only mainfix=1 items ship until main is green again; main-green keeps
# this kind of MAIN_RED while main is still at the merged commit), one fix lane on origin/main marked mainfix=1, and an
# automatic revert queued by shipq3.sh marked mainfix=1 too, so it may ship while main is red.
deploy_gate_failure() {
  local ID=$1 why=$2 sha f n names_l="" summary clean_why
  sha=$(grep -oE '"merged": "[0-9a-f]+"' "$L/ship-$ID.log" 2>/dev/null | tail -1 | grep -oE '[0-9a-f]{7,}')
  summary=$(grep -E '^\{"passed":' "$L/ship-$ID.log" 2>/dev/null | tail -1 | cut -c1-600)
  infra=0
  for f in "${ok[@]}"; do
    n=$(field name "$f"); names_l="$names_l $n"
    stamp_entry "$f" deploy_gate_failed_at; mv "$f" "$SQ/failed/"; rm_lane_wt "$n"
  done
  echo "${sha:0:8}: deploy-security-gate batch/$ID" > "$SQ/MAIN_RED"
  log "ALERT DEPLOY GATE FAILED after merge of batch/$ID (${sha:0:8}):$names_l -> failed/, MAIN_RED set, fix lane queued"
  f="$SQ/000-fix-revert-ship-$ID.ship"
  [ -e "$f" ] && ! grep -q '^mainfix=1' "$f" && stamp_entry "$f" mainfix 1
  clean_why=$(printf '%s' "$why" | strip_worktree_paths)
  lane_brief "fix-secgate-$ID" "origin/main" "# Task: fix the security finding that blocked the deploy of batch/$ID
Always read/edit files using repo-relative paths inside your current worktree; never call read_file on paths outside it.
Batch $ID (lanes:$names_l) was merged into main as ${sha:0:12}, then the deploy-time security gate blocked its production
image: $clean_why
Gate summary (counts only): ${summary:-not in the ship log}
This worktree is on origin/main. If main already holds a revert of that commit (\`git log origin/main\`), re-apply the
batch's change (\`git show ${sha:0:12}\`) together with the fix. Find the finding from the summary and the change, fix it in
the code (never by weakening a scanner rule, an allowlist or a test), run the tests the change touches, commit." "mainfix=1"
}
# record_fold_hook <names>: called once per SHIPPED batch. A no-op for now: the state-sync lanes it replaces are gone, and
# the deterministic record fold (build_history, backlog, CURRENT_STATE from the merged commits) comes in a later lane.
record_fold_hook() { :; }

# ---- queue policy (PO_DECISION_RECORD_2026_12_02_DELIVERY_SPEED.md, section 2) ----------------------------------------
# queue_port <name> <branch> <merge-base> <where>: queue the port lane of an item that no longer applies to main. The
# entry (already in ship-queue/<where>/) gets relanded_as=<port lane>, so a brief waiting with after=<name> follows the
# port lane (after_resolve in ops_lib.sh) instead of waiting forever.
# Review-fix lanes (NN-fix-review-*) may be ported like any lane; pipeline fix lanes may not (265/267/268 dropped 2026-11-23).
queue_port() {
  local n=$1 br=$2 mb=$3 where=$4
  case "$n" in *estate*) log "no port for $n (PO 2026-11-23: Estate work stopped)";; *[0-9]-port-*[0-9]-port-*|*[0-9]-fix-[0-9]*) log "ALERT no third port for $n; left in $where/";;
    *) lane_brief "port-$n" "origin/main" "# Task: carry lane $n onto the current main
Branch $br holds finished work that no longer applies cleanly to origin/main. Re-apply its changes on this worktree
(\`git diff $mb $br\` shows them; \`git log $mb..$br\` explains them), resolving conflicts so both main's newer work and
the lane's change are kept. Run the tests the change touches, then commit with the lane's original message." \
         && [ -e "$SQ/$where/$n.ship" ] && stamp_entry "$SQ/$where/$n.ship" relanded_as "$LAST_LANE_BRIEF";;
  esac; rm_lane_wt "$n"
}
# entry_drop_key <entry> <key>: remove every key= line, keeping the entry's mtime (the queue is oldest first).
entry_drop_key() {
  local f=$1 k=$2 keep
  grep -q "^$k=" "$f" 2>/dev/null || return 0
  keep=$(mktemp) || return 1; touch -r "$f" "$keep"; sed_inplace "/^$k=/d" "$f"; touch -r "$keep" "$f"; rm -f "$keep"
}
# bisect_batch <ID> <entries...>: a failed batch nobody could be blamed for ships again as two halves (group=<ID>a and
# group=<ID>b), never as single ships; a half of one item is a single ship. Policy 1 of the 2026-12-02 record.
bisect_batch() {
  local id=$1 half i=0 f tag; shift
  half=$(( ($# + 1) / 2 ))
  for f in "$@"; do
    i=$((i + 1)); if [ "$i" -le "$half" ]; then tag=${id}a; else tag=${id}b; fi
    entry_drop_key "$f" group; stamp_entry "$f" group "$tag"
  done
  log "batch bisected: $half + $(( $# - half )) lane(s) ship as groups ${id}a / ${id}b"
}
# express_item <entry>: 0 when the item's diff against origin/main qualifies for the frontend-only fast path
# (ui2/frontend source/tests/e2e plus documentation and rendered project files), decided by the orchestrator's own
# classify_change. Cached per branch tip; any error means "not express" (the item simply batches as before).
express_item() {
  local br tip cache kind mb
  br=$(field branch "$1"); tip=$(git -C "$REPO" rev-parse -q --verify "$br^{commit}" 2>/dev/null) || return 1
  cache="$J/.express-cache/$tip"
  if [ ! -f "$cache" ]; then
    mb=$(git -C "$REPO" merge-base "$br" origin/main 2>/dev/null) || return 1
    kind=$(git -C "$REPO" diff --raw -z --no-renames "$mb" "$br" 2>/dev/null | python3 -c 'import sys
sys.path.insert(0, sys.argv[1])
import standalone_orchestrate as so
print(so.classify_change(sys.stdin.read())["kind"])' "$(dirname "$OPS_DIR")" 2>/dev/null) || return 1
    mkdir -p "$J/.express-cache"; echo "$kind" > "$cache"
  fi
  [ "$(cat "$cache" 2>/dev/null)" = frontend ]
}
# affinity_of <entry>: the batching class of the item's diff against origin/main -- shared | module | neutral
# (module_affinity.py; module independence phase 2 step 2, PO D6 2026-12-07). Cached per branch tip. Fail closed: any error
# is "shared", so an item whose diff cannot be read is isolated from module items instead of guessed into one. The setting
# module_affinity_batching=0 (delivery-settings.conf) switches the rule off: every item is neutral.
affinity_of() {
  local br tip cache cls
  [ "$(ops_setting module_affinity_batching 1)" = 1 ] || { echo neutral; return 0; }
  br=$(field branch "$1"); tip=$(git -C "$REPO" rev-parse -q --verify "$br^{commit}" 2>/dev/null) || { echo shared; return 0; }
  cache="$J/.affinity-cache/$tip"
  if [ ! -f "$cache" ]; then
    cls=$(python3 "$(dirname "$OPS_DIR")/module_affinity.py" lane-class --repo "$REPO" --base origin/main --branch "$br" 2>/dev/null)
    case "$cls" in
      shared|module|neutral) mkdir -p "$J/.affinity-cache"; echo "$cls" > "$cache";;
      *) echo shared; return 0;;
    esac
  fi
  cat "$cache" 2>/dev/null || echo shared
}
# lane_seq <name>: the all-time lane number G<n> of a standard lane name, else 0.
lane_seq() { local g; g=$(printf '%s' "$1" | sed -nE 's/^[0-9]{8}-[0-9]{4}-G([0-9]+)-D[0-9]+-.*/\1/p'); echo "${g:-0}"; }
# entry_backlog_id <entry>: backlog_id= of the ship entry, else of the lane's meta (lane-queue/done/<name>.meta).
entry_backlog_id() {
  local v; v=$(field backlog_id "$1"); [ -n "$v" ] || v=$(field backlog_id "$LQ/done/$(field name "$1").meta")
  printf '%s' "$v" | tr -d ' \r'
}
# is_later <entry-a> <entry-b>: 0 when b was queued after a (lane number, else mtime).
is_later() {
  local sa sb; sa=$(lane_seq "$(field name "$1")"); sb=$(lane_seq "$(field name "$2")")
  if [ "$sa" -gt 0 ] && [ "$sb" -gt 0 ] && [ "$sa" != "$sb" ]; then [ "$sb" -gt "$sa" ]; return; fi
  [ "$(file_mtime "$2")" -gt "$(file_mtime "$1")" ]
}
# ---- loop speed (lane G1646): book finished batches inside long passes, cached ancestry, timing, start re-checks --------
# timed <phase> <cmd...>: run it and log "TIMING loop_<phase> <seconds>" so a slow phase is visible in the runner log.
timed() { local ph=$1 t0=$SECONDS; shift; "$@"; local rc=$?; log "TIMING loop_$ph $((SECONDS - t0))"; return $rc; }
# book_finished: finish every in-flight batch whose shipq3 wrote DONE (cheap: one grep per batch). Called at the loop top
# and from inside the long passes so a finished batch is booked within a few items, not after the whole pass.
book_finished() {
  local d
  for d in "$SQ"/inflight/*/; do [ -d "$d" ] && finish_batch "$(basename "$d")"; done
  return 0
}
# book_every <counter-var> <n>: call book_finished every n-th call.
BOOK_TICK=0
book_every() { BOOK_TICK=$((BOOK_TICK + 1)); [ $((BOOK_TICK % ${1:-3})) -eq 0 ] && book_finished; return 0; }
# is_ancestor_cached <a-sha> <b-sha>: git merge-base --is-ancestor, answered from $J/.mb-cache/<a>_<b> when known (the
# answer never changes for fixed shas, so each pair is asked of git once).
is_ancestor_cached() {
  local c="$J/.mb-cache/$1_$2" rc
  if [ -f "$c" ]; then [ "$(cat "$c")" = 0 ]; return; fi
  git -C "$REPO" merge-base --is-ancestor "$1" "$2" 2>/dev/null; rc=$?
  [ "$rc" -le 1 ] && { mkdir -p "$J/.mb-cache"; echo "$rc" > "$c"; }
  return "$rc"
}
# tip_of <branch>: the commit of a branch, cached for the current pass in $TIPC (set by supersede_duplicates).
tip_of() {
  local k c; k=$(printf '%s' "$1" | cksum | cut -d' ' -f1); c="${TIPC:-/nonexistent}/$k"
  if [ -f "$c" ]; then cat "$c"; [ -s "$c" ]; return; fi
  local t; t=$(git -C "$REPO" rev-parse -q --verify "$1^{commit}" 2>/dev/null) || t=""
  [ -d "${TIPC:-}" ] && printf '%s' "$t" > "$c"
  printf '%s' "$t"; [ -n "$t" ]
}
# start_blocked <label>: 0 (and logs) when PAUSED exists, or main is red and nothing in SEL is the fix for main.
start_blocked() {
  local f
  if [ -e "$SQ/PAUSED" ]; then log "PAUSED honoured before start of $1"; return 0; fi
  if [ -e "$SQ/MAIN_RED" ]; then
    for f in ${SEL[@]+"${SEL[@]}"}; do grep -q '^mainfix=1' "$f" && return 1; done
    log "MAIN_RED honoured before start of $1"; return 0
  fi
  return 1
}
# supersede <entry> <by-name> <why> <kind>: move a duplicate to ship-queue/superseded/ (class 4), recording
# superseded_by=<by-name> and superseded_kind=<containment|backlog>. A containment entry's dependents (after=) follow the
# item that contains it (after_resolve in ops_lib.sh) and raise no AFTER-BLOCKED.
supersede() {
  local n; n=$(field name "$1"); mkdir -p "$SQ/superseded"
  stamp_entry "$1" superseded_by "$2"; stamp_entry "$1" superseded_kind "${4:-containment}"
  mv "$1" "$SQ/superseded/"
  log "SUPERSEDED $n by $2 ($3)"; rm_lane_wt "$n"
}
# supersede_duplicates: class 4 (D-13/14: an old and a new version of one lane in the same batch). A queued item is
# superseded when every commit of it is contained in another queued or in-flight item (its branch is an ancestor of the
# other's; of two identical branches the earlier entry goes), or when a later queued item carries the same backlog_id --
# unless that later item names it in after= (a follow-up, not a replacement).
supersede_duplicates() {
  local f g n gn br gb bt gt bid mainsha
  mainsha=$(git -C "$REPO" rev-parse -q --verify origin/main 2>/dev/null) || mainsha=""
  TIPC=$(mktemp -d "${TMPDIR:-/tmp}/ship-tips.XXXXXX")
  for f in "$SQ"/*.ship; do
    [ -e "$f" ] || continue
    book_every 3
    n=$(field name "$f"); br=$(field branch "$f")
    bt=$(tip_of "$br") || continue
    [ -n "$mainsha" ] && is_ancestor_cached "$bt" "$mainsha" && continue   # already on main: the batch loop drops it
    bid=$(entry_backlog_id "$f")
    for g in "$SQ"/*.ship "$SQ"/inflight/*/*.ship; do
      [ -e "$g" ] && [ "$g" != "$f" ] || continue
      gn=$(field name "$g"); gb=$(field branch "$g")
      gt=$(tip_of "$gb") || continue
      if [ "$gt" = "$bt" ]; then
        case "$g" in "$SQ"/inflight/*) supersede "$f" "$gn" "same commits, already in flight"; break;; esac
        is_later "$f" "$g" && { supersede "$f" "$gn" "same commits, queued later"; break; }
        continue
      fi
      if is_ancestor_cached "$bt" "$gt"; then
        supersede "$f" "$gn" "all its commits are contained in it"; break
      fi
      if [ -n "$bid" ] && [ "$(entry_backlog_id "$g")" = "$bid" ] && is_later "$f" "$g" \
         && ! after_deps "$LQ/done/$gn.meta" | grep -qxF "$n"; then
        supersede "$f" "$gn" "same backlog id $bid, queued later" backlog; break
      fi
    done
  done
  rm -rf "$TIPC"; TIPC=""
}
# supersede_due: the duplicate pass runs at most every conflict_scan_min minutes (stamp $J/.supersede-scan).
supersede_due() {
  local stamp="$J/.supersede-scan" every; every=$(ops_setting conflict_scan_min 10)
  [ -n "$(find "$stamp" -mmin -"$every" 2>/dev/null)" ] && return 1
  touch "$stamp"; return 0
}
# scan_conflicts: class 5 (conflicts found only at ship time). At most every conflict_scan_min minutes, merge every
# queued item against origin/main with git merge-tree; a conflict outside the runner-merged files (GEN, PROJECT_JSON)
# queues the port lane at once and moves the item to ship-queue/reland/. Items under review are left for the next scan.
scan_conflicts() {
  local stamp="$J/.conflict-scan" every f n br out rc bad
  every=$(ops_setting conflict_scan_min 10)
  [ -n "$(find "$stamp" -mmin -"$every" 2>/dev/null)" ] && return 0
  touch "$stamp"
  git -C "$REPO" fetch -q origin main 2>/dev/null || { log "conflict scan: fetch failed; next scan later"; return 0; }
  for f in "$SQ"/*.ship; do
    [ -e "$f" ] || continue
    grep -q '^review=pending' "$f" && continue
    book_every 3
    n=$(field name "$f"); br=$(field branch "$f")
    git -C "$REPO" rev-parse -q --verify "$br^{commit}" >/dev/null 2>&1 || continue
    out=$(git -C "$REPO" merge-tree --write-tree --name-only --no-messages origin/main "$br" 2>/dev/null); rc=$?
    [ "$rc" = 1 ] || continue   # 0 clean; >1 an error, never a verdict
    bad=$(printf '%s\n' "$out" | tail -n +2 | grep -v '^$' | grep -vE "$GEN" | grep -vE "$PROJECT_JSON" || true)
    [ -n "$bad" ] || continue
    log "EARLY CONFLICT $n with main: $(printf '%s\n' "$bad" | head -3 | tr '\n' ' ')-> reland/ and port lane"
    mkdir -p "$SQ/reland"; mv "$f" "$SQ/reland/"
    queue_port "$n" "$br" "$(git -C "$REPO" merge-base "$br" origin/main 2>/dev/null)" reland
  done
}
# stamp_stages: queued_at (when missing: the entry's mtime) and review_done_at (once a tier B review has passed) on every
# queued entry, without moving its mtime. harness-gate.sh writes queued_at and harness_done_at when it creates the entry.
stamp_stages() {
  local f
  for f in "$SQ"/*.ship; do
    [ -e "$f" ] || continue
    grep -q '^queued_at=' "$f" || stamp_entry "$f" queued_at "$(date -r "$(file_mtime "$f")" '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null || ops_now)"
    grep -q '^reviewed=' "$f" && ! grep -q '^review=pending' "$f" && ! grep -q '^review_done_at=' "$f" && stamp_entry "$f" review_done_at
  done
  return 0
}
# eligible <entry>: 0 when the item may be batched now (no tier B review running; main green or this is its fix).
eligible() {
  grep -q '^review=pending' "$1" && return 1   # tier B review still running (b-review.sh)
  # Main-green gate (main-green.sh, PO 2026-11-24): while main is red only the fix for main ships.
  [ -e "$SQ/MAIN_RED" ] && ! grep -q '^mainfix=1' "$1" && return 1
  return 0
}
# select_batch <items...>: sets SEL (the entries), SEL_MODE (express | group | single | batch) and SEL_AFFINITY (shared |
# module | neutral: the class of a plain batch). prio=1 items lead; otherwise the first frontend-only item ships alone
# (express); a bisected group ships whole; a grouped item never joins another batch. Module affinity (PO D6 2026-12-07): a
# plain batch never holds a shared/migration/tooling item together with a module item; the oldest eligible item fixes the
# class (a neutral item -- documentation, bookkeeping -- rides with either), the items of the other class stay queued for
# the next batch, in their order. The batch size and the order are otherwise unchanged.
select_batch() {
  local f first="" grp cls bclass=neutral
  SEL=(); SEL_MODE=batch; SEL_AFFINITY=neutral
  for f in "$@"; do eligible "$f" && { first=$f; break; }; done
  [ -n "$first" ] || return 0
  if ! grep -q '^prio=1' "$first"; then
    for f in "$@"; do eligible "$f" && [ -z "$(field group "$f")" ] && ! grep -q '^single=1' "$f" && express_item "$f" \
      && { SEL=("$f"); SEL_MODE=express; return 0; }; done
  fi
  grp=$(field group "$first")
  if [ -n "$grp" ]; then
    for f in "$@"; do eligible "$f" && [ "$(field group "$f")" = "$grp" ] && SEL+=("$f"); done
    SEL_MODE=group; return 0
  fi
  for f in "$@"; do
    eligible "$f" || continue
    [ -n "$(field group "$f")" ] && continue
    if grep -q '^single=1' "$f"; then [ ${#SEL[@]} -eq 0 ] && { SEL=("$f"); SEL_MODE=single; }; break; fi
    cls=$(affinity_of "$f")
    if [ "$cls" != neutral ]; then
      [ "$bclass" != neutral ] && [ "$cls" != "$bclass" ] && continue
      bclass=$cls
    fi
    SEL+=("$f"); [ ${#SEL[@]} -ge "$BATCH" ] && break
  done
  SEL_AFFINITY=$bclass
}
# harness_tree <entry>: the tree id of the item's harness report ("" when unreadable).
harness_tree() {
  local r; r=$(field harness_report "$1"); [ -f "$r" ] || return 0
  python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("tree_id") or "")
except Exception: print("")' "$r" 2>/dev/null
}

infra=0; SELF_UPDATE=0
# The checkout the runner scripts run from.
runner_checkout() { git -C "$OPS_DIR" rev-parse --show-toplevel 2>/dev/null; }
# runner_reexec: replace this process with the new script (a function so tests can stub it).
runner_reexec() { exec /bin/bash "$SHIP_SELF" "$BATCH0"; }
# self_update_if_idle: after a SHIPPED batch touched tools/delivery/, update the runner checkout to origin/main, but only
# when no batch is in flight (a re-exec never orphans a ship in progress). SELF_UPDATE=1 (the ops scripts changed) then
# re-executes; SELF_UPDATE=2 (other pipeline files only) keeps the running scripts. Same with or without AGY_ONLY.
self_update_if_idle() {
  [ "$SELF_UPDATE" = 1 ] || [ "$SELF_UPDATE" = 2 ] || return 0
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
    if [ "$SELF_UPDATE" = 1 ]; then SELF_UPDATE=0; log "runner checkout updated to origin/main -> re-executing"; runner_reexec
    else SELF_UPDATE=0; log "runner checkout updated to origin/main (ops scripts unchanged, no re-exec)"; fi
  else
    line=$(printf '%s' "$err" | head -n 1 | sed -E -e "s#$co/##g" -e "s#(^|[ (\"'])/[^ )\"']+#\\1<path>#g" | cut -c1-300)
    log "ALERT runner checkout update failed ($line); keeping the running scripts"; SELF_UPDATE=0
  fi
}
ship_main() {
  set -u
  BATCH=${1:-3}; BATCH0=$BATCH
  SHIP_SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
  mkdir -p "$SQ/done" "$SQ/failed" "$SQ/held" "$SQ/inflight" "$SQ/isolating" "$J/batches"
  log "ship-runner started (batch $BATCH)"
  while true; do
    ship_iteration
    ship_housekeeping
  done
}
# release_refusal <entry>: prints why the item may not ship and returns 0; returns 1 when nothing speaks against it. An
# approval (allow_paths=1) covers guarded paths only, never a failed check (2026-12-26). A `fail` check in the item's harness
# report refuses any item; the other bad statuses (guarded_auto_release.BAD_STATUS) refuse a released one -- an unreleased
# CONFLICT or ERROR item keeps its port path and pretest gate. Without a readable report, harness=FAIL still refuses, and so
# does a released item whose named report cannot be read.
release_refusal() {
  local released=0 why
  grep -q '^allow_paths=1' "$1" && released=1
  why=$(python3 -B -c 'import json,sys
ops,report,tag,released=sys.argv[1:]
try:
    sys.path.insert(0,ops+"/..")
    from guarded_auto_release import BAD_STATUS
    bad=BAD_STATUS if released=="1" else {"fail"}
    checks=json.load(open(report))["checks"] if report else []
    hits=["%s=%s"%(c.get("id"),c.get("status")) for c in checks if c.get("status") in bad]
    if hits:
        print("harness report has "+", ".join(hits[:8]))
    elif not report and tag=="FAIL":
        print("harness=FAIL and no report")
except Exception as e:
    if tag=="FAIL" or (released=="1" and report):
        print("harness report cannot be judged (%s)"%type(e).__name__)' "$OPS_DIR" "$(field harness_report "$1")" "$(field harness "$1")" "$released" 2>/dev/null) \
    || why="harness report check did not run"
  [ -n "$why" ] && echo "$why"
}
# merge_selected_lanes <ship-entry...>: run inside $WT (detached at origin/main). Drops each lane's own edits to RENDERED
# before git apply ("ours = re-render"), structural-merges PROJECT_JSON by id, and re-renders RENDERED on the merged tree.
# Populates ok[], names[], subjects[] and body (caller owns body's mktemp).
merge_selected_lanes() {
    local f br n mb files ren rc uu jm x lane_g lane_golden single_br rr why
    ok=(); names=(); subjects=(); G=0; G_GOLDEN=0
    for f in "$@"; do
      br=$(field branch "$f"); n=$(field name "$f")
      git rev-parse -q --verify "$br" >/dev/null || { log "FAILED $n: branch $br missing"; mv "$f" "$SQ/failed/"; continue; }
      mb=$(git merge-base "$br" origin/main); files=$(git diff --name-only "$mb" "$br")
      # An item whose merge failed the deploy gate is on main but never shipped: it never reaches done/ this way.
      if [ -z "$files" ] && grep -q '^deploy_gate_failed_at=' "$f"; then
        log "ALERT $n is on main but failed the deploy gate; to failed/, not done/"; mv "$f" "$SQ/failed/"; continue
      fi
      [ -z "$files" ] && { log "nothing to ship for $n (already on main)"; mv "$f" "$SQ/done/"; rm_lane_wt "$n"; continue; }
      if why=$(release_refusal "$f"); then
        log "HELD $n: not released, $why; an approval does not cover a failed check: repair the branch and run the lane harness again"
        mv "$f" "$SQ/held/"; continue
      fi
      if ! grep -q '^allow_paths=1' "$f" && echo "$files" | grep -qE "$GUARD" && agy_only; then
        agy_only_guard_review "$n" "$f" "$br" "$mb" "$files"
      fi
      if ! grep -q '^allow_paths=1' "$f" && echo "$files" | grep -qE "$GUARD"; then
        log "HELD $n: touches guarded paths ($(echo "$files" | grep -E "$GUARD" | head -3 | tr '\n' ' ')); needs a person"; mv "$f" "$SQ/held/"; continue
      fi
      lane_g=0; lane_golden=0
      ren=$(printf '%s\n' "$files" | grep -E "$RENDERED" || true)
      if [ -n "$ren" ]; then
        lane_g=1
        log "RENDER-OURS $n (ours = re-render; dropped lane edit before merge): $(printf '%s\n' "$ren" | tr '\n' ' ')"
      fi
      printf '%s\n' "$files" | grep -qE "$RENDERED_SOURCES" && lane_g=1
      git diff --binary "$mb" "$br" -- . "${RENDERED_EXCLUDE[@]}" > /tmp/shiprun.patch
      if [ -s /tmp/shiprun.patch ]; then
        git apply -3 --index /tmp/shiprun.patch > /tmp/shiprun.err 2>&1; rc=$?
      else
        : > /tmp/shiprun.err; rc=0
      fi
      uu=$(git diff --name-only --diff-filter=U)
      # Backlog closures from two lanes touch the same JSON lines; merge project/*.json by item id instead of
      # queueing a port lane (6 such conflicts 2026-11-30). A real clash (same item changed both ways) still fails.
      jm=$(echo "$uu" | grep -E "$PROJECT_JSON" || true)
      if [ -n "$jm" ] && python3 "$OPS_DIR/project_json_merge.py" "$mb" "$br" $jm > /tmp/shiprun.jm 2>&1; then
        git add $jm; lane_g=1; uu=$(git diff --name-only --diff-filter=U); [ -z "$uu" ] && rc=0
        log "JSON-MERGED $n: $(echo $jm | tr '\n' ' ')"
      fi
      if [ -n "$uu" ] && ! echo "$uu" | grep -qvE "$GEN"; then
        for x in $uu; do git show HEAD:"$x" > "$x" 2>/dev/null; git add "$x"; done; lane_g=1; lane_golden=1; rc=0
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
        queue_port "$n" "$br" "$mb" failed; continue
      fi
      [ "$lane_g" = 1 ] && G=1; [ "$lane_golden" = 1 ] && G_GOLDEN=1
      git -c user.name="$(git config user.name)" -c user.email="$(git config user.email)" commit -q --allow-empty --no-verify -m "tmp $n"
      ok+=("$f"); names+=("$n"); subjects+=("$(git log -1 --format=%s "$br")")
      git log --reverse --format='%B' "$mb..$br" | grep -vE '^Co-Authored-By:' >> "$body"
    done
    [ ${#ok[@]} -eq 0 ] && return 0
    git reset -q --soft origin/main
    if [ "$G" = 1 ]; then
      # Rendered files (project_queue.py render, successor_index.py render, build_history_index.py, repo_inventory,
      # gen_routes.py) are re-rendered on the merged tree (ours = re-render) so bookkeeping files never conflict.
      single_br=""; [ ${#ok[@]} -eq 1 ] && single_br=$(field branch "${ok[0]}")
      rr=$(python3 "$OPS_DIR/../rendered_files.py" render --root "$PWD" ${single_br:+--preserve-generated-from "$single_br"} 2>/dev/null) || rr=""
      if [ -n "$rr" ]; then
        git add -- $rr
        log "RE-RENDERED merged tree (ours = re-render): $(printf '%s\n' "$rr" | tr '\n' ' ')"
      fi
      if [ "$G_GOLDEN" = 1 ]; then
        (cd ui2 && UI2_DECISION_TABLE_RECORD=$PWD/service/src/test/resources/authorization/route-authorization-decision-table.golden.txt \
          ./gradlew -q :service:test --tests '*RouteAuthorizationDecisionTableTest*' --offline >/dev/null 2>&1)
        # Failure class 39: the record run also rewrites one route-authorization-<module>.golden.txt per module (and may
        # create a new one); add every golden in the directory so none is left conflicted or untracked.
        git add ui2/service/src/test/resources/authorization/route-authorization-*.golden.txt 2>/dev/null
        [ -f tools/security/aiview_leak_audit/gen_routes.py ] && python3 tools/security/aiview_leak_audit/gen_routes.py >/dev/null 2>&1 && git add -A tools/security/aiview_leak_audit
      fi
    fi
}
ship_iteration() {
    timed book book_finished
    for d in "$SQ"/isolating/*/; do [ -d "$d" ] && finish_isolation "$(basename "$d")"; done
    self_update_if_idle
    pipeline_state_tick
    sweep_lane_wts
    stamp_stages
    [ -e "$SQ/PAUSED" ] && { sleep 60; return 0; }
    # Pipelined ships (PO 2026-11-22): at most two batches in flight; a new one starts only once the one in flight has
    # merged, so its preview and unit tests run during that batch's deploy and prod e2e, and it merges after it ends.
    inflight=$(ls -d "$SQ"/inflight/*/ 2>/dev/null | wc -l | tr -d ' ')
    [ "$inflight" -ge 2 ] && { sleep 30; return 0; }
    AFTER=""
    if [ "$inflight" -eq 1 ]; then
      prev=$(basename "$(ls -d "$SQ"/inflight/*/)")
      # The orchestrator's "merged" line is block-buffered (seen 2026-11-22 23:01): ask GitHub for the PR state instead.
      pr=$(grep -oE 'https://github.com/[^"]+/pull/[0-9]+' "$L/ship-$prev.log" 2>/dev/null | tail -1)
      { grep -q '"merged": "' "$L/ship-$prev.log" 2>/dev/null || { [ -n "$pr" ] && [ "$(cd "$REPO" && gh pr view "$pr" --json state -q .state 2>/dev/null)" = MERGED ]; }; } || { sleep 30; return 0; }
      AFTER=$L/ship-$prev.out
    fi
    # Port and fix lanes first (oldest first), then the rest oldest first: a port waits behind newer lanes, main moves on
    # and it clashes again (2026-11-22: ports 77/78 re-conflicted after queueing 90 minutes).
    # Deferred lanes lead: otherwise a stream of new fix lanes clashing with them starves them (2026-11-22: 131 deferred 4x).
    items=(); while IFS= read -r f; do items+=("$f"); done < <( { P=$(grep -l '^prio=1' "$SQ"/*.ship 2>/dev/null); [ -n "$P" ] && ls -tr $P 2>/dev/null; ls "$SQ"/*-state-sync*.ship 2>/dev/null; D=$(grep -l '^deferred=1' "$SQ"/*.ship 2>/dev/null); [ -n "$D" ] && ls -tr $D 2>/dev/null; ls -tr "$SQ"/*.ship 2>/dev/null | grep -vxF "$D" | grep -E '/([0-9]+-|[0-9]{8}-[0-9]{4}-G[0-9]+-D[0-9]+-)(port|fix)-'; ls -tr "$SQ"/*.ship 2>/dev/null | grep -vxF "$D" | grep -vE '/([0-9]+-|[0-9]{8}-[0-9]{4}-G[0-9]+-D[0-9]+-)(port|fix)-'; } | awk 'NF && !seen[$0]++' )
    [ ${#items[@]} -eq 0 ] && { sleep 60; return 0; }
    [ -z "$AFTER" ] && busy && { sleep 60; return 0; }
    # PO 2026-11-24 "tek tek": while ship-queue/ONE_BY_ONE exists every ship carries one item. The batch size is the
    # launchd argument unless the setting batch_size names one (2026-12-02: 3).
    if [ -e "$SQ/ONE_BY_ONE" ]; then BATCH=1; else BATCH=$(ops_setting batch_size "$BATCH0"); fi
    timed select select_batch "${items[@]}"
    [ -e "$SQ/PAUSED" ] && { log "PAUSED honoured before selection"; sleep 60; return 0; }
    # Nothing eligible (main red and no mainfix item, or all under review): wait instead of exiting on an empty selection.
    [ ${#SEL[@]} -eq 0 ] && { sleep 60; return 0; }
    # Gather: with lanes still running, give a short batch up to 3 minutes to fill (was 10; PO 2026-11-22 fast fixes) before
    # shipping it. An express, group or single ship never waits for company.
    age=$(( $(date +%s) - $(file_mtime "${SEL[0]}") ))
    if [ "$SEL_MODE" = batch ] && [ ${#SEL[@]} -lt "$BATCH" ] && [ "$age" -lt 180 ] && pgrep -f "claude_task[.]sh|codex_task[.]sh|argon_task_neon[.]py" >/dev/null; then sleep 60; return 0; fi
    [ "$SEL_MODE" = express ] && log "EXPRESS $(field name "${SEL[0]}"): frontend-only, ships alone ahead of the batches"
    sel=("${SEL[@]}")
    book_finished
    start_blocked "${sel[*]##*/}" && { sleep 60; return 0; }
    # Class 9: one short look at the test server before anything is moved; the items stay where they are.
    server_gate ship log || { sleep 60; return 0; }
    git -C "$REPO" fetch -q origin main || { log "fetch failed"; sleep 120; return 0; }
    git -C "$REPO" worktree remove --force "$WT" >/dev/null 2>&1; git -C "$REPO" worktree prune
    git -C "$REPO" worktree add -q --detach "$WT" origin/main || { log "worktree add failed"; sleep 300; return 0; }
    cd "$WT" || return 0
    body=$(mktemp)
    merge_selected_lanes "${sel[@]}"
    [ ${#ok[@]} -eq 0 ] && { rm -f "$body"; cd "$J"; return 0; }
    read -r ID DTOT < <(bash "$OPS_DIR/counter.sh" D "${names[*]}")
    if [ ${#ok[@]} -eq 1 ]; then TITLE=${subjects[0]}; else TITLE="Deploy $ID #$DTOT: $(IFS=';'; echo "${subjects[*]}" | sed 's/;/; /g')"; fi
    TITLE=$(echo "$TITLE" | cut -c1-120)
    { echo "$TITLE"; echo; [ ${#ok[@]} -gt 1 ] && echo "Lanes: ${names[*]}" && echo; sed '/^tmp /d' "$body" | cat -s
      echo; echo "Co-Authored-By: Claude Haiku 5.5 <$OPS_NOREPLY>"; echo "Co-Authored-By: Claude Opus 5.5 <$OPS_NOREPLY>"; } > "$J/batches/$ID.msg"
    git -c user.name="$(git config user.name)" -c user.email="$(git config user.email)" commit -q --no-verify -F "$J/batches/$ID.msg" \
      || { log "nothing left to commit for ${names[*]}"; for f in "${ok[@]}"; do mv "$f" "$SQ/done/"; done; cd "$J"; return 0; }
    # The commit lives in this worktree: name it by its sha (a bare HEAD would resolve in the main checkout; 11-22 bug).
    git -C "$REPO" branch -f "batch/$ID" "$(git rev-parse HEAD)"
    [ "$(git -C "$REPO" rev-list --count origin/main..batch/$ID)" = 1 ] || { log "batch/$ID is not one commit on origin/main; items stay queued"; cd "$J"; sleep 300; return 0; }
    cd "$J" || exit 1
    git -C "$REPO" worktree remove --force "$WT" >/dev/null 2>&1
    # Last look before the batch leaves the queue: a PAUSED written while it was being built holds it (items stay queued).
    if start_blocked "batch/$ID"; then log "batch/$ID not started; items stay queued"; return 0; fi
    # Single-tree reuse (2026-12-02 policy 7): a lone item whose shipped tree is the tree its harness PASS report names
    # reuses that report in shipq3.sh (pretest_reuse.py) and its pretest is only the smoke.
    if [ ${#ok[@]} -eq 1 ]; then
      ht=$(harness_tree "${ok[0]}"); st=$(git -C "$REPO" rev-parse "batch/$ID^{tree}" 2>/dev/null)
      if [ -n "$ht" ] && [ "$ht" = "$st" ]; then log "EXACT TREE batch/$ID: the harness-tested tree ships; report reused, pretest is a smoke"
      else log "tree of batch/$ID differs from the harness report (main moved since the lane's base); the pretest runs"; fi
    fi
    mkdir -p "$SQ/inflight/$ID"; for f in "${ok[@]}"; do stamp_entry "$f" batch_start_at; mv "$f" "$SQ/inflight/$ID/"; done
    [ "${SEL_MODE:-batch}" = batch ] && [ "${SEL_AFFINITY:-neutral}" != neutral ] && log "AFFINITY batch/$ID: ${SEL_AFFINITY} lanes only (module affinity batching)"
    log "SHIPPING batch/$ID: ${names[*]}${AFTER:+ (pipelined behind $(basename "$AFTER" .out | sed 's/^ship-//'))}"
    OUT=$L/ship-$ID.out; rm -f "$OUT"
    # NEXUS_SHIP_ITEMS: shipq3.sh reuses a harness PASS for the exact shipped tree (PO 2026-11-25 option A).
    NEXUS_SHIP_AFTER="$AFTER" NEXUS_SHIP_ITEMS="$SQ/inflight/$ID" nohup bash "$OPS_DIR/shipq3.sh" "$OUT" "" "batch/$ID" "$TITLE" "Auto ship by ship-runner. Lanes: ${names[*]}" "ship-$ID" >/dev/null 2>&1 &
    sleep 60
}

# ship_housekeeping: the expensive passes, after the start attempt and rate-limited (loop speed, lane G1646).
# nightly_ci_check: once a day, one ALERT line when the latest scheduled GitHub run (the nightly full regression) did not
# succeed (nightly_ci_alert.py; setting nightly_ci_check_at, "off" disables). A warning only, never a gate.
nightly_ci_check() {
  local line
  line=$(python3 "$OPS_DIR/nightly_ci_alert.py" "$OPS_STATE" "$REPO" "$(ops_setting nightly_ci_check_at 12:00)" 2>/dev/null)
  [ -n "$line" ] && log "$line"
  return 0
}
ship_housekeeping() {
  nightly_ci_check
  [ -e "$SQ/PAUSED" ] && return 0
  supersede_due && timed supersede supersede_duplicates
  timed scan scan_conflicts
  return 0
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then ship_main "$@"; fi
