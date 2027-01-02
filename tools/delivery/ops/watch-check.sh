#!/bin/bash
# 30-minute pipeline check (PO 2026-11-23 "askıda kalma; 30 dakikada bir kontrol et ve hataları düzelt").
# Prints a short status and FIXES the stuck states it can fix safely; prints ACTION lines for what needs me.
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
LAUNCHCTL=${NEXUS_LAUNCHCTL:-launchctl}
J=$OPS_STATE; SQ=$J/ship-queue; LQ=$J/lane-queue; L=$J/logs
now=$(date +%s)
echo "time $(date '+%F %T')"
echo "lanes running: $(ps -axo command | grep -E '^/bin/bash .*claude_task\.sh' | grep -v grep | wc -l | tr -d ' ') claude, $(ps -axo command | grep -E '^/bin/bash .*codex_task\.sh' | grep -v grep | wc -l | tr -d ' ') codex, $(ps -axo command | grep -E '^/.*Python .*argon_task_neon\.py' | grep -v grep | wc -l | tr -d ' ') agy; briefs waiting: $(ls $LQ/*.brief 2>/dev/null | wc -l | tr -d ' ')"
echo "ship queue: $(ls $SQ/*.ship 2>/dev/null | wc -l | tr -d ' '); inflight: $(ls $SQ/inflight 2>/dev/null | tr '\n' ' '); held: $(ls $SQ/held 2>/dev/null | tr '\n' ' ')"
# Self-healing (PO 2026-11-23 "kontrol askıda kalırsan diye; hat kendi kendine devam etmeli"): this script runs from
# launchd every 30 minutes, independent of any Claude session, and resumes what it safely can.
for P in "$SQ/PAUSED" "$LQ/PAUSED"; do
  [ -e "$P" ] || continue; age=$(( now - $(file_mtime "$P") ))
  # A pause the PO asked for (PO_HOLD beside it, e.g. 2026-11-24 "tek tek") is never lifted here.
  if [ -e "$(dirname "$P")/PO_HOLD" ]; then echo "HOLD $P kept: PO_HOLD ($(head -1 "$(dirname "$P")/PO_HOLD"))"
  elif [ "$age" -gt 3600 ]; then echo "FIX $P older than 60 min -> removed (a repeated failure pauses again)"; rm -f "$P"
  else echo "ACTION $P since $(file_date "$P")"; fi
done
[ -e "$LQ/ENGINE_CLAUDE" ] && echo "NOTE ENGINE_CLAUDE set (agy quota hit at $(file_date "$LQ/ENGINE_CLAUDE"))"
pgrep -f 'ship-runner\.sh' >/dev/null || { echo "FIX ship-runner not running -> kickstart"; $LAUNCHCTL kickstart gui/$(id -u)/com.securityexpert.overwatch.ship-runner; }
pgrep -f 'lane-runner\.sh' >/dev/null || { echo "FIX lane-runner not running -> kickstart"; $LAUNCHCTL kickstart gui/$(id -u)/com.securityexpert.overwatch.lane-runner; }
# Tier B review stuck (pending > 45 min and no reviewer running): run it again.
for f in $SQ/*.ship; do
  [ -e "$f" ] || continue; grep -q '^review=pending' "$f" || continue
  n=$(basename "$f" .ship); age=$(( now - $(file_mtime "$f") ))
  if [ "$age" -gt 2700 ] && ! pgrep -f "b-review\.sh $n" >/dev/null; then
    echo "FIX review stuck for $n ($((age/60)) min) -> rerun b-review"; touch "$f"
    ( nohup /bin/bash "$OPS_DIR/b-review.sh" "$n" > "$L/b-review-$n.nohup" 2>&1 & )
  fi
done
# In-flight batch whose shipq3 died without DONE.
for d in $SQ/inflight/*/; do
  [ -d "$d" ] || continue; id=$(basename "$d")
  if ! grep -q '^DONE' "$L/ship-$id.out" 2>/dev/null && ! pgrep -f "shipq3\.sh .*ship-$id" >/dev/null; then
    # Give it 10 minutes (a runner restart races with a fresh start), then end it so the runner re-queues its lanes.
    if [ $(( now - $(file_mtime "$d") )) -gt 600 ]; then
      echo "FIX inflight $id: no shipq3 and no DONE -> marked FAILED so its lanes are re-queued"
      { echo "FAILED batch/$id: ship process died (watch-check)"; echo DONE; } >> "$L/ship-$id.out"
    else echo "ACTION inflight $id has no shipq3 yet"; fi
  fi
done
# Failure class 42 (2026-12-08): the runner checkout must follow every shipped tools/delivery change. When origin/main
# differs from the runner checkout on tools/delivery/ and nothing has been in flight for 15+ minutes, say so. Non-blocking:
# an ALERT line only, never a gate; a missing checkout, remote or ref prints nothing. NEXUS_RUNNER_CHECKOUT and
# NEXUS_WATCH_FETCH=0 (no fetch) are for tests.
rco=$(git -C "${NEXUS_RUNNER_CHECKOUT:-$OPS_DIR}" rev-parse --show-toplevel 2>/dev/null)
if [ -n "$rco" ] && [ -z "$(ls "$SQ/inflight" 2>/dev/null)" ] && [ $(( now - $(file_mtime "$SQ/inflight") )) -ge 900 ]; then
  [ "${NEXUS_WATCH_FETCH:-1}" = 0 ] || GIT_TERMINAL_PROMPT=0 git -C "$rco" fetch -q origin main >/dev/null 2>&1
  stale=$(git -C "$rco" diff --name-only HEAD origin/main -- tools/delivery 2>/dev/null | grep -c .)
  [ "${stale:-0}" -gt 0 ] && echo "ALERT RUNNER-STALE $stale files"
fi
# Failure class 43 (2026-12-08): a reserved migration number that main has since passed, whose lane has not shipped, is
# overtaken: Flyway runs without out-of-order, so that lane's lineage cannot ship under its number (ship-runner.sh renumbers
# it when it fails "not above main"). ALERT MIGRATION-OVERTAKEN <lane> V<n> for each reservation in
# migration-reservations.txt that is below origin/main's highest V, has no V<n>__ file on origin/main and is older than 2 h
# (NEXUS_WATCH_MIG_MIN_AGE_S) and younger than 14 days (NEXUS_WATCH_MIG_MAX_DAYS: an abandoned reservation must not alert
# for ever); at most 10 lines, then "+N more". Non-blocking; a missing file, checkout or ref prints nothing. NEXUS_WATCH_FETCH=0
# (no fetch) is for tests.
MIGDIR=${NEXUS_MIGRATION_DIR:-ui2/service/src/main/resources/db/migration/}
if [ -s "$J/migration-reservations.txt" ] && git -C "$OPS_REPO" rev-parse -q --verify origin/main >/dev/null 2>&1; then
  [ "${NEXUS_WATCH_FETCH:-1}" = 0 ] || GIT_TERMINAL_PROMPT=0 git -C "$OPS_REPO" fetch -q origin main >/dev/null 2>&1
  mig_files=$(git -C "$OPS_REPO" ls-tree --name-only origin/main "$MIGDIR" 2>/dev/null | grep -oE '/V[0-9]+__')
  mig_top=$(printf '%s\n' "$mig_files" | tr -dc '0-9\n' | sort -n | tail -1)
  mig_min=${NEXUS_WATCH_MIG_MIN_AGE_S:-7200}; mig_max=$(( ${NEXUS_WATCH_MIG_MAX_DAYS:-14} * 86400 )); mig_n=0
  if [ -n "$mig_top" ]; then
    while read -r mv ml md mt; do
      case "$mv" in ''|*[!0-9]*) continue;; esac
      [ "$mv" -lt "$mig_top" ] || continue
      printf '%s\n' "$mig_files" | grep -qxF "/V${mv}__" && continue
      ts=$(date -j -f '%Y-%m-%d %H:%M:%S' "$md $mt" +%s 2>/dev/null || date -d "$md $mt" +%s 2>/dev/null) || continue
      [ -n "$ts" ] || continue
      mig_age=$(( now - ts )); [ "$mig_age" -ge "$mig_min" ] && [ "$mig_age" -le "$mig_max" ] || continue
      mig_n=$((mig_n + 1)); [ "$mig_n" -le 10 ] && echo "ALERT MIGRATION-OVERTAKEN $ml V$mv"
    done < "$J/migration-reservations.txt"
    [ "$mig_n" -gt 10 ] && echo "ALERT MIGRATION-OVERTAKEN +$((mig_n - 10)) more"
  fi
fi
# Lanes running longer than 90 minutes.
for m in $LQ/started/*.brief; do
  [ -e "$m" ] || continue; age=$(( now - $(file_mtime "$m") ))
  [ "$age" -gt 5400 ] && echo "ACTION lane $(basename $m .brief) running $((age/60)) min"
done
# Work that left the pipeline (review 2026-11-24: it vanished quietly in six places): every item in failed/, held/, a lane
# hold/ or FAILED_WORKTREE is an ACTION line with its age, until someone moves or removes it.
for f in "$SQ"/failed/*.ship "$SQ"/held/*.ship "$LQ"/hold/*.brief "$LQ"/done/*.FAILED_WORKTREE; do
  [ -e "$f" ] || continue
  echo "ACTION $(basename "$(dirname "$f")")/$(basename "$f") waiting $(age_label $(( now - $(file_mtime "$f") )))"
done
echo "last ship events:"; grep -E 'SHIPPED|FAILED|ROLLED|HELD|B-REVIEW|PAUSED|CONFLICT|REVERT' $L/ship-runner.log | tail -5 | cut -c1-160
echo "last lane events:"; grep -E 'FAST FAIL|quota|worktree failed|ALERT|HELD|INFRA|NO_CHANGE' $L/lane-runner.log | tail -3 | cut -c1-160
