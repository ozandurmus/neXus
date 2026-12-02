#!/bin/bash
# Tier B pre-merge review (PO 2026-11-23): a lane that changes production code outside the Estate UI is reviewed by
# Sonnet before the ship runner may batch it. Usage: b-review.sh <lane-name>
# COPILOT_ONLY: leave review=pending for the Copilot PO session without invoking Claude or Antigravity.
# The lane's ship-queue entry carries review=pending until this script writes a verdict:
#   PASS  -> the review=pending line is removed and reviewed=sonnet added; the ship runner then batches it.
#   BLOCK -> FIRST block (2026-11-24 review): the review goes back to the author once. The entry moves to
#            ship-queue/returned/ and a fix lane is queued on the SAME branch (base = the lane's branch) with the review
#            in its brief; the fix lane's ship entry carries review_returned=1, so its review runs again.
#            SECOND block (review_returned=1), or a diff too large to review: the entry moves to ship-queue/held/ with the
#            review in logs/review-<name>.md (a person decides).
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
J=$OPS_STATE; SQ=$J/ship-queue; L=$J/logs; R=$OPS_REPO
# AGY_ONLY (PO decision record 2026-11-26): Claude is out of quota; the tier-B review runs on Antigravity Neon xhigh only.
agy_only() { [ -e "$J/lane-queue/AGY_ONLY" ]; }

# strip_worktree_paths: rewrite file:// or absolute/relative worktree prefixes down to repo-relative paths.
strip_worktree_paths() {
  sed -E 's#file://[^[:space:])>"'\''`]*((nexus-q-|pretest-wt-ship-)[^/]+|nexus-shiprun)/##g; s#[^[:space:]("'\''`<>]*((nexus-q-|pretest-wt-ship-)[^/]+|nexus-shiprun)/##g'
}

# review_decide <name> <ship-entry> <branch> <review-file>: act on the verdict in the review file.
review_decide() {
  local n=$1 f=$2 br=$3 out=$4 desc review_body
  # No verdict at all is "review unavailable", never a BLOCK: hold it for a person with an ALERT.
  if ! grep -qE '^VERDICT: (PASS|BLOCK)' "$out"; then
    mkdir -p "$SQ/held"; mv "$f" "$SQ/held/"
    echo "$(date '+%F %T') ALERT B-REVIEW UNAVAILABLE $n: no verdict after retries; held, see $out" >> "$L/ship-runner.log"
    return 0
  fi
  if grep -qE '^VERDICT: PASS$' "$out" || { grep -qE '^VERDICT: PASS' "$out" && ! grep -q 'BLOCK (Neon)' "$out"; }; then
    sed_inplace '/^review=pending$/d' "$f"; echo "reviewed=$(agy_only && echo neon-agy-only || echo sonnet)" >> "$f"
    echo "$(date '+%F %T') B-REVIEW PASS $n" >> "$L/ship-runner.log"
    return 0
  fi
  mkdir -p "$SQ/held" "$SQ/returned"
  if grep -q '^review_returned=1' "$f" || grep -q 'too large for a pre-merge review' "$out"; then
    mv "$f" "$SQ/held/"
    echo "$(date '+%F %T') B-REVIEW BLOCK $n: held, see $out" >> "$L/ship-runner.log"
    return 0
  fi
  desc=$(echo "$n" | sed -E 's/^([0-9]{8}-[0-9]{4}-G[0-9]+-D[0-9]+-|[0-9]{1,5}-)//')
  sed_inplace '/^review=pending$/d' "$f"; echo "review_returned=1" >> "$f"
  local extra=(review_returned=1 pin_claude=1)
  agy_only && extra=(review_returned=1)   # no Claude lane exists while AGY_ONLY is on
  grep -q '^allow_paths=1' "$f" && extra+=(allow_paths=1)
  review_body=$(head -c 6000 "$out" | strip_worktree_paths)
  lane_brief "fix-blocked-$desc" "$br" "# Task: fix the pre-merge review BLOCK of lane $n
Always read/edit files using repo-relative paths inside your current worktree; never call read_file on paths outside it.
This worktree is branch $br (finished lane $n, a clone of its commits). A pre-merge review blocked it. Fix each concrete
defect it names in this branch's changes, run the tests of the touched module and commit on this branch. Never weaken or
delete a test to make the review pass; if a finding is not a real defect, say why in the commit message. The result is
reviewed once more: a second BLOCK goes to a person.
Review (the inline review below, first 6000 characters):
$review_body" "${extra[@]}" >> "$L/ship-runner.log"
  mv "$f" "$SQ/returned/"
  git -C "$R" worktree remove --force "$OPS_CODO/nexus-q-$n" 2>/dev/null
  echo "$(date '+%F %T') B-REVIEW RETURNED $n: first block, fix lane ${LAST_LANE_BRIEF:-?} queued on the same branch; see $out" >> "$L/ship-runner.log"
}

review_main() {
  set -uo pipefail
  local n=$1 f br mb diff lines out src wt wt2
  f=$SQ/$n.ship
  [ -e "$f" ] || exit 0
  # COPILOT_ONLY (PO 2026-11-27): no Claude/agy review; the entry keeps review=pending for the Copilot PO session.
  if [ -e "$J/lane-queue/COPILOT_ONLY" ]; then
    echo "$(date '+%F %T') B-REVIEW DEFERRED $n: COPILOT_ONLY, review by the Copilot PO session" >> "$L/ship-runner.log"; exit 0
  fi
  br=$(grep '^branch=' "$f" | cut -d= -f2); mb=$(git -C "$R" merge-base "$br" origin/main)
  diff=$(git -C "$R" diff "$mb" "$br" -- . ':(exclude)*.lock' ':(exclude)*lockfile*')
  lines=$(printf '%s\n' "$diff" | wc -l | tr -d ' ')
  out=$L/review-$n.md
  # A large change whose production part fits is reviewed on that part (tests listed by name only), 2026-11-23 lane 390.
  if [ "$lines" -gt 4000 ]; then
    src=$(git -C "$R" diff "$mb" "$br" -- . ':(exclude)*.lock' ':(exclude)*lockfile*' ':(exclude)*/tests/*' ':(exclude)*/test/*' ':(exclude)*.test.*')
    if [ "$(printf '%s\n' "$src" | wc -l | tr -d ' ')" -le 4000 ]; then
      diff="$src
(Test files changed but not shown: $(git -C "$R" diff --name-only "$mb" "$br" | grep -E '/tests?/|\.test\.' | tr '\n' ' '))"
      lines=$(printf '%s\n' "$diff" | wc -l | tr -d ' ')
    fi
  fi
  if [ "$lines" -gt 4000 ]; then
    echo "VERDICT: BLOCK (diff of $lines lines is too large for a pre-merge review)" > "$out"
  else
    wt=$OPS_CODO/nexus-q-$n; [ -d "$wt" ] || wt=$R
    # Two eyes from two model families (PO 2026-11-23 "çift göz analiz değerli"): a lane written by Claude also gets a
    # Gemini Neon review; one written on Antigravity already has a different family (Sonnet) as its reviewer.
    # Both reviews run at the same time (Fable delivery review 2026-12-02 A.7): the wall time is the slower one, not the sum.
    local second=0 pid2=""
    if ! agy_only && ! grep -q "Gemini 4" <(git -C "$R" log -1 --format=%B "$br"); then second=1; fi
    if [ "$second" = 1 ]; then
      rm -f "$out.neon"
      printf '%s\n' "$diff" > "$wt/.review-$n.diff"   # inside the worktree: headless agy cannot read outside it
      (cd "$wt" && agy -p "You review one change before it is merged (bank firewall-operations product, Java/React), written by a small model without human review. Report only concrete defects that matter: wrong behaviour, broken invariant, UNKNOWN shown as OK/zero, security or privacy regression, weakened/deleted test, concurrency mistakes, swallowed errors, real-looking hostnames/IPs/secrets. Ignore style. End with exactly one line 'VERDICT: PASS' or 'VERDICT: BLOCK'. The diff is in the file .review-$n.diff in this directory." \
         --model gemini-4-neon-high --mode plan --print-timeout 1500s > "$out.neon" 2>&1) &
      pid2=$!
    fi
    # One attempt only. A reply without a VERDICT line (2026-11-26: "You've hit your 5-hour limit" was read as BLOCK and
    # sent two good lanes back) is not a review, but sleeping 20 minutes up to three times (2026-12-02) held the whole
    # queue for an hour: review_decide holds the entry for a person with an ALERT at once.
    if agy_only; then
      printf '%s\n' "$diff" > "$wt/.review-$n.diff"   # inside the worktree: headless agy cannot read outside it
      (cd "$wt" && agy -p "You review one change before it is merged to main of a bank firewall-operations product (Java/React), written by a small model without human review. Report only concrete defects that matter: wrong behaviour, a broken invariant, UNKNOWN or missing data shown as OK/zero/green, a security or privacy regression (credentials, device commands, authorization, masking), a weakened or deleted test, concurrency/transaction mistakes, swallowed errors, real-looking hostnames/IPs/serials or secret-shaped literals. Ignore style. End with exactly one line: 'VERDICT: PASS' or 'VERDICT: BLOCK' and, for BLOCK, the defects with file:line above it. The diff is in the file .review-$n.diff in this directory." \
       --model gemini-4-neon-xhigh --mode plan --print-timeout 1500s) > "$out" 2>&1 || true
      rm -f "$wt/.review-$n.diff"
    else
        (cd "$wt" && claude -p "You review one change before it is merged to main of a bank firewall-operations product (Java/React).
    It was written by a small model without human review. Look only for concrete defects that matter: wrong behaviour, a
    broken invariant, UNKNOWN or missing data shown as OK/zero/green, a security or privacy regression (credentials,
    device commands, authorization, masking), a weakened or deleted test, concurrency/transaction mistakes, error paths that
    swallow failures, real-looking hostnames/IPs/serials or secret-shaped literals. Read surrounding code in this worktree
    when needed. Ignore style. End with exactly one line: 'VERDICT: PASS' or 'VERDICT: BLOCK' and, for BLOCK, the defects
    with file:line above it.
    
    The change (git diff against main):
    $diff" --model sonnet --effort medium --permission-mode plan --output-format text) > "$out" 2>&1 || true
    fi
    if [ -n "$pid2" ]; then wait "$pid2" || true; rm -f "$wt/.review-$n.diff"; fi
    if ! grep -qE '^VERDICT: (PASS|BLOCK)' "$out"; then
      echo "$(date '+%F %T') B-REVIEW UNAVAILABLE $n: $(head -c 160 "$out" | tr '\n' ' ')" >> "$L/ship-runner.log"
    fi
    # The second reviewer can only add a BLOCK to a Sonnet PASS; its missing verdict never decides anything.
    if [ "$second" = 1 ] && grep -qE '^VERDICT: PASS' "$out" && grep -qE '^VERDICT: BLOCK' "$out.neon" 2>/dev/null; then
      cat "$out.neon" >> "$out"; sed_inplace 's/^VERDICT: PASS/VERDICT: PASS (Sonnet); BLOCK (Neon)/' "$out"
    fi
  fi
  [ -e "$f" ] || exit 0
  review_decide "$n" "$f" "$br" "$out"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then review_main "$@"; fi
