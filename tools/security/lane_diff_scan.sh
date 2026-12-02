#!/usr/bin/env bash
# Per-lane security scan (PO 2026-12-02 01:10, Fable delivery review B.3: semgrep and gitleaks leave the pre-merge pregate
# and run per lane on the diff in the harness; trivy stays at the deploy gate on the production image).
#
#   lane_diff_scan.sh --repo PATH --base SHA --commit SHA
#
# Streams the files the lane added or modified (as committed in <commit>, plus the tree's .gitleaks.toml and
# security/baseline.yaml) to HOST-A and runs the host's installed lane_scan_host.py there: the deploy gate's semgrep rule
# packs and gitleaks configuration, in the gate's scanner images. Called by tools/delivery/lane_harness.py
# (security_diff_scan). Prints exactly one JSON verdict line and exits
#   0 PASS   1 FAIL (findings as file:line + rule id; the matched value never crosses)   2 ERROR   3 NOT_CONFIGURED/UNAVAILABLE
# Test seams: NEXUS_LANE_SCAN_SSH (the ssh program), NEXUS_HOST (the host; default: first line of ~/.config/nexus/hosta).
set -uo pipefail
if [ "$#" != 6 ] || [ "$1" != --repo ] || [ "$3" != --base ] || [ "$5" != --commit ] \
   || [[ ! "$4" =~ ^[0-9a-f]{40}$ ]] || [[ ! "$6" =~ ^[0-9a-f]{40}$ ]]; then
  echo 'Usage: lane_diff_scan.sh --repo PATH --base SHA --commit SHA' >&2; exit 2
fi
repo=$2; base=$4; commit=$6
verdict() { printf '%s\n' "$1"; exit "$2"; }
export GIT_LITERAL_PATHSPECS=1
files=()
while IFS= read -r -d '' path; do files+=("$path"); done \
  < <(git -C "$repo" diff --name-only --diff-filter=ACMR --no-renames -z "$base" "$commit" 2>/dev/null)
[ "${#files[@]}" -gt 0 ] || verdict '{"status":"PASS","files":0,"reason":"no added or modified file"}' 0
for extra in .gitleaks.toml security/baseline.yaml; do
  if git -C "$repo" cat-file -e "$commit:$extra" 2>/dev/null && ! printf '%s\n' "${files[@]}" | grep -qxF "$extra"; then
    files+=("$extra")
  fi
done
host="${NEXUS_HOST:-$(head -1 "$HOME/.config/nexus/hosta" 2>/dev/null)}"
[ -n "$host" ] || verdict '{"status":"UNAVAILABLE","reason":"no HOST-A address configured"}' 3
# The host side, sent as the ssh command text (never installed from, or run out of, the lane's tree): the driver is the
# host's installed main copy, exactly as for the deploy gate.
remote='driver=${NEXUS_LANE_SCAN_DRIVER:-/opt/nexus/tools/security/lane_scan_host.py}
if [ ! -f "$driver" ]; then cat >/dev/null; echo "{\"status\":\"NOT_CONFIGURED\",\"reason\":\"no lane scan driver on the host\"}"; exit 3; fi
exec python3 -B "$driver" --config "$HOME/.config/nexus/security.json" --rules "$HOME/.config/nexus/security-rules" --stdin-tar'
out=$(mktemp) || verdict '{"status":"ERROR","reason":"no temporary file"}' 2
trap 'rm -f "$out"' EXIT
git -C "$repo" archive --format=tar "$commit" -- "${files[@]}" 2>/dev/null \
  | "${NEXUS_LANE_SCAN_SSH:-ssh}" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=8 \
      "$host" "bash -c $(printf '%q' "$remote")" > "$out" 2>/dev/null
codes=("${PIPESTATUS[@]}")
[ "${codes[0]}" = 0 ] || verdict '{"status":"ERROR","reason":"git archive of the changed files failed"}' 2
rc=${codes[1]}
[ "$rc" = 255 ] && verdict '{"status":"UNAVAILABLE","reason":"HOST-A not reachable over ssh"}' 3
# Only the validated verdict line crosses the boundary.
line=$(grep -E '^\{"status": ?"(PASS|FAIL|ERROR|NOT_CONFIGURED|UNAVAILABLE)"' "$out" | tail -1)
[ -n "$line" ] || verdict "{\"status\":\"ERROR\",\"reason\":\"no verdict from the host (exit $rc)\"}" 2
case "$rc" in
  0|1|2|3) verdict "$line" "$rc" ;;
  *) verdict "{\"status\":\"ERROR\",\"reason\":\"host side exit $rc\"}" 2 ;;
esac
