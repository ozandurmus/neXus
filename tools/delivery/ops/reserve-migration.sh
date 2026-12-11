#!/bin/bash
# Hands out the next Flyway migration number (PO 2026-11-23: lanes must not pick their own; V264/V265 clashed).
# Usage: reserve-migration.sh <lane-name>   -> prints e.g. 267
# The number is above main's highest V, above every open lane branch's V and above every earlier reservation.
# Reservations live in the Git branch $NEXUS_RESERVATION_REMOTE/$NEXUS_RESERVATION_BRANCH (see reservation.py), so every
# machine with push rights hands out distinct numbers. Fails closed: no push, no number (never a local fallback).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
lane=${1:?lane name}
n=$(NEXUS_OPS_REPO=$OPS_REPO NEXUS_OPS_STATE=$OPS_STATE python3 "$OPS_DIR/reservation.py" migration "$lane")
# Local log only (watch-check reads it for stale reservations); the branch is the source of truth.
mkdir -p "$OPS_STATE"; F=$OPS_STATE/migration-reservations.txt; touch "$F"
awk -v l="$lane" '$2==l{f=1} END{exit !f}' "$F" || echo "$n $lane $(date '+%F %T')" >> "$F"
echo "$n"
