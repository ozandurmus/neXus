#!/bin/bash
# Ship failure class 43 (2026-12-08): a lane that reserved a Flyway number, stayed unshipped, and then fell below main's top
# (a later lane shipped a higher V) is renumbered, not failed. Flyway runs without out-of-order, so such a lineage cannot ship.
# Usage: renumber-migrations.sh <worktree> <lane-name>
# In <worktree> (a lane checkout), for every migration the lane ADDED (diff against origin/main) whose version is not above
# origin/main's highest, in ascending order: take a number from reserve-migration.sh "<lane-name>-rN" (the same N gives the same
# number again), git mv the file, replace every whole-word V<old>__ / V<old> in the files the lane changed, and print one
# "RENUMBER V<old> -> V<new> <path>" line each. Changes are left staged, uncommitted: the caller commits.
# Exit 0 = renumbered or nothing to do; 2 = refused, nothing changed (a migration was edited/deleted instead of added, two
# lane files share a version, a new number is already taken or not above main, the tree is dirty); 1 = could not run.
# NEXUS_RENUMBER_BASE (default origin/main) and NEXUS_MIGRATION_DIR are for tests.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
wt=${1:?worktree}; lane=${2:?lane name}
BASE=${NEXUS_RENUMBER_BASE:-origin/main}
MIG=${NEXUS_MIGRATION_DIR:-ui2/service/src/main/resources/db/migration}; MIG=${MIG%/}
g() { git -C "$wt" "$@"; }
refuse() { echo "REFUSED $lane: $*"; exit 2; }
g rev-parse --git-dir >/dev/null 2>&1 || { echo "ERROR $wt is not a git worktree"; exit 1; }
g rev-parse -q --verify "$BASE^{commit}" >/dev/null || { echo "ERROR $BASE not found in $wt"; exit 1; }

top=$(g ls-tree -r --name-only "$BASE" -- "$MIG" | grep -oE '/V[0-9]+__' | tr -dc '0-9\n' | sort -n | tail -1)
top=${top:-0}
# --no-renames: a moved migration shows as a delete plus an add, and the delete is a refusal.
status=$(g diff --name-status --no-renames "$BASE...HEAD" -- "$MIG")
edited=$(printf '%s\n' "$status" | awk -F'\t' '$1 != "A" && NF >= 2 {print $2}' | grep -E '/V[0-9]+__' || true)
[ -z "$edited" ] || refuse "a migration was edited or deleted, not added: $(printf '%s' "$edited" | tr '\n' ' ')"
added=$(printf '%s\n' "$status" | awk -F'\t' '$1 == "A" {print $2}' | grep -E '/V[0-9]+__[^/]*$' || true)
[ -n "$added" ] || { echo "NOOP $lane: no migration added"; exit 0; }
low=$(for p in $added; do v=$(printf '%s' "$p" | grep -oE '/V[0-9]+__' | tr -dc '0-9'); [ "$v" -le "$top" ] && echo "$v $p"; done | sort -n -k1,1 -k2)
[ -n "$low" ] || { echo "NOOP $lane: every added migration is above V$top"; exit 0; }
# Two lane files with the same version cannot be told apart by a version-keyed rewrite.
dup=$(printf '%s\n' "$added" | grep -oE '/V[0-9]+__' | tr -dc '0-9\n' | sort | uniq -d | tr '\n' ' ')
[ -z "$dup" ] || refuse "two migrations of this lane share version(s) $dup"
[ -z "$(g status --porcelain --untracked-files=no)" ] || refuse "the worktree has uncommitted changes"

# Reserve first (a refusal below then costs only unused numbers), validate, then change.
olds=(); news=(); paths=(); i=0
while read -r v p; do
  [ -n "$v" ] || continue
  i=$((i + 1))
  n=$(bash "$OPS_DIR/reserve-migration.sh" "$lane-r$i" </dev/null) || { echo "ERROR reserve-migration.sh failed for $lane-r$i"; exit 1; }
  case "$n" in ''|*[!0-9]*) echo "ERROR reserve-migration.sh gave '$n'"; exit 1;; esac
  olds+=("$v"); news+=("$n"); paths+=("$p")
done <<< "$low"
prev=$top
for k in "${!news[@]}"; do
  [ "${news[$k]}" -gt "$prev" ] || refuse "reserved V${news[$k]} for V${olds[$k]} is not above V$prev (main's top or the number before it)"
  prev=${news[$k]}
  taken=$( { g ls-tree -r --name-only "$BASE"; g ls-files; } | grep -E "(^|/)V${news[$k]}__[^/]*\$" | head -1 || true)
  [ -z "$taken" ] || refuse "V${news[$k]} is already taken by $taken"
done

for k in "${!news[@]}"; do
  p=${paths[$k]}; dir=$(dirname "$p"); name=$(basename "$p")
  np="$dir/V${news[$k]}__${name#V${olds[$k]}__}"
  g mv "$p" "$np" || { echo "ERROR git mv $p failed"; exit 1; }
  paths[$k]=$np
  echo "RENUMBER V${olds[$k]} -> V${news[$k]} $np"
done
changed=$(g diff --name-only --no-renames "$BASE...HEAD"; g diff --cached --name-only --no-renames)
printf '%s\n' "$changed" | sort -u | OLDS="${olds[*]}" NEWS="${news[*]}" WT="$wt" python3 -I -c '
import os, re, subprocess, sys
olds, news, wt = os.environ["OLDS"].split(), os.environ["NEWS"].split(), os.environ["WT"]
n = 0
for rel in (l.strip() for l in sys.stdin):
    fp = os.path.join(wt, rel)
    if not rel or not os.path.isfile(fp):
        continue
    try:
        raw = open(fp, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        continue
    out = raw
    for o, w in zip(olds, news):
        out = re.sub(r"(?<![A-Za-z0-9_])V%s(?:(?=__)|(?![A-Za-z0-9_]))" % o, "V" + w, out)
    if out != raw:
        open(fp, "w", encoding="utf-8").write(out)
        subprocess.check_call(["git", "-C", wt, "add", "--", rel])
        n += 1
        print("REFERENCES updated in " + rel)
' || { echo "ERROR reference rewrite failed"; exit 1; }
echo "DONE $lane: ${#news[@]} migration(s) renumbered above V$top"
