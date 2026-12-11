#!/bin/bash
# Names lanes and deployments by date + daily sequence, plus an all-time counter (PO 2026-11-23).
# Usage: counter.sh L|D <item-name>   -> prints e.g. "L20261123-07 470"  (label, all-time number)
# The numbers come from the Git reservation branch (reservation.py, atomic push, fail closed).
# Log only: $NEXUS_OPS_STATE/counters/registry.tsv  (time, label, all-time number, item name)
set -e
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
k=${1:?L or D}; item=${2:-}; C=$OPS_STATE/counters; mkdir -p "$C"
out=$(NEXUS_OPS_REPO=$OPS_REPO NEXUS_OPS_STATE=$OPS_STATE python3 "$OPS_DIR/reservation.py" counter "$k" "$item")
read -r lbl t <<<"$out"
printf '%s\t%s\t%s\t%s\n' "$(date '+%F %T')" "$lbl" "$t" "$item" >> "$C/registry.tsv"
echo "$lbl $t"
