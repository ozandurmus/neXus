#!/bin/bash
# Compact pipeline status (PO 2026-11-23: keep the session context small). Read this, not the raw logs.
# 2026-11-24 review: failed/ and held/ (ship queue) and hold/ and FAILED_WORKTREE (lane queue) are listed with their
# ages, so work that left the pipeline is visible instead of silently sitting in a directory.
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
SQ=$OPS_STATE/ship-queue; LQ=$OPS_STATE/lane-queue; L=$OPS_STATE/logs/ship-runner.log; d=$(date +%F)
cnt() { ls "$@" 2>/dev/null | wc -l | tr -d ' '; }
# aged_list <label> <glob...>: "label N: name (age), ..." for the files that exist.
aged_list() {
  local label=$1 f n items="" now; shift; now=$(date +%s); n=0
  for f in "$@"; do [ -e "$f" ] || continue; n=$((n + 1))
    items="$items$(basename "$f" | sed -E 's/\.(ship|brief|meta)$//') ($(age_label $(( now - $(file_mtime "$f") )))), "
  done
  echo "$label $n${items:+: ${items%, }}"
}
if command -v launchctl >/dev/null 2>&1; then runners=$(launchctl list 2>/dev/null | grep -cE 'overwatch\.(lane|ship)-runner'); else runners=0; fi
[ -e "$LQ/AGY_ONLY" ] && echo "AGY_ONLY on"
echo "runners: $runners/2  paused: $(ls "$SQ/PAUSED" "$LQ/PAUSED" 2>/dev/null | xargs -n1 basename 2>/dev/null | tr '\n' ' ')"
echo "lanes running $(cnt "$LQ"/started/*.brief)  lane briefs $(cnt "$LQ"/*.brief)  ship queue $(cnt "$SQ"/*.ship)  held $(cnt "$SQ"/held/*.ship)  failed $(cnt "$SQ"/failed/*.ship)  inflight $(cnt -d "$SQ"/inflight/*/)  isolating $(cnt "$SQ"/isolating/*/*.ship)"
# Codex engine (PO 2027-01-01): lanes that really run on Codex, and whether the engine is off or resting.
cx=$(grep -l '^runner=codex' "$LQ"/started/*.meta 2>/dev/null | wc -l | tr -d ' ')
cx_state=on
cx_until=$(head -1 "$LQ/CODEX_RESTS_UNTIL" 2>/dev/null | awk '{print $1}'); case "$cx_until" in ''|*[!0-9]*) cx_until=0;; esac
[ "$cx_until" -gt "$(date +%s)" ] && cx_state="resting $(age_label $(( cx_until - $(date +%s) ))) more"
[ -e "$LQ/CODEX_OFF" ] && cx_state=off
echo "codex lanes running $cx, engine $cx_state"
# WIP limit (PO decision record 2026-12-02 (4)): refill and the planner stop while the ship queue is over it.
read -r wl ws < <(wip_limit); sqn=$(cnt "$SQ"/*.ship)
echo "WIP limit $wl ($ws): ship queue $sqn -> refill $([ "$sqn" -gt "$wl" ] && echo stopped || echo allowed)"
aged_list "ship superseded" "$SQ"/superseded/*.ship
aged_list "ship reland (early conflict, port lane queued)" "$SQ"/reland/*.ship
# Briefs that wait for an after=<lane> lane to ship are queued work, not idle capacity (lane-runner.sh header).
waiting=0; for b in "$LQ"/*.brief; do [ -e "$b" ] && after_waiting "${b%.brief}.meta" && waiting=$((waiting + 1)); done
echo "briefs waiting after=: $waiting"
aged_list "ship failed" "$SQ"/failed/*.ship
aged_list "ship held" "$SQ"/held/*.ship
aged_list "lane hold" "$LQ"/hold/*.brief
aged_list "lane worktree failed" "$LQ"/done/*.FAILED_WORKTREE
gc() { grep -c "$1" "$L" 2>/dev/null || true; }
shipped=$(gc "^$d.*SHIPPED batch"); failed=$(gc "^$d.*FAILED batch")
echo "today: shipped ${shipped:-0} deploys, failed ${failed:-0}"
echo "priority queue: $(grep -l '^prio=1' "$SQ"/*.ship 2>/dev/null | xargs -n1 basename 2>/dev/null | sed 's/\.ship//' | tr '\n' ' ')"
echo "last results:"; grep -E 'SHIPPED batch|FAILED batch|SHIPPING' "$L" 2>/dev/null | tail -5 | cut -c1-150
# Culprits named from the failure record or by isolation (lane G1616): the last BLAME / isolation verdict lines.
blame=$(grep -E '^[0-9-]+ [0-9:]+ (BLAME |ISOLATE batch/|FLAKY_OR_INTERACTION |LAST RESORT )' "$L" 2>/dev/null | tail -5 | cut -c1-200)
[ -n "$blame" ] && { echo "last blame:"; echo "$blame"; }
exit 0
