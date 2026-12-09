#!/bin/bash
# Fetch NEW pipeline-watchdog alerts from HOST-A (~/pipeline-state/alerts.jsonl) and print them as WATCHDOG lines, so the
# supervising waiter (ayyas-waiter.sh) treats them as an EVENT. Quiet and exit 0 when no host is configured, the host is
# unreachable (bounded 15 s) or nothing is new. Cursor: $OPS_STATE/.watchdog-cursor (the `at` of the newest alert seen).
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/hosta_ssh.sh"
HOST="${NEXUS_HOST:-$(head -1 "$HOME/.config/nexus/hosta" 2>/dev/null)}"
[ -n "$HOST" ] || exit 0
CUR=$OPS_STATE/.watchdog-cursor
raw=$(ssh "${HOSTA_SSH_OPTS[@]}" -o BatchMode=yes "$HOST" 'tail -n 100 ~/pipeline-state/alerts.jsonl 2>/dev/null' 2>/dev/null & p=$!; \
      ( sleep 15; kill $p 2>/dev/null ) >/dev/null 2>&1 & wait $p 2>/dev/null) || exit 0
[ -n "$raw" ] || exit 0
printf '%s\n' "$raw" | python3 -c '
import json, sys
cur_file = sys.argv[1]
try: cur = int(open(cur_file).read().strip() or 0)
except (OSError, ValueError): cur = 0
top = cur
for ln in sys.stdin:
    try: a = json.loads(ln)
    except ValueError: continue
    if a.get("at", 0) > cur:
        top = max(top, a["at"])
        print("WATCHDOG: %s %s -- %s" % (a.get("code"), a.get("subject"), a.get("detail")))
if top != cur:
    open(cur_file, "w").write(str(top))
' "$CUR" 2>/dev/null
exit 0
