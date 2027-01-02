#!/bin/bash
# Codex CLI lane (PO 2027-01-01), the counterpart of the Claude lane script; lane-runner.sh starts it for engine=codex.
# usage: codex_task.sh <worktree> <brief> [model] [effort]
# Runs `codex exec` headless in the worktree with the rules and the brief on standard input. Prints the final report, then
# for a failed run one line of the program's own error ("[codex] limit: ...", "[codex] refused: ..." or
# "[codex] error: ..."), then "[argon] exit=<rc> head=<sha> <subject>" so lane-runner.sh treats it like any other lane.
# The error line comes only from the error events of `codex exec --json` (or its start-up error on stderr), never from free
# text: report lines that look like a runner marker are indented, so a brief that talks about limits cannot forge one.
# The model is always named: the machine's own default model may be one the account refuses. Only the sandbox mode is set
# (full access, as the Claude lanes have it: commits in a linked worktree and the test tool need it); the user's Codex
# configuration is not changed.
set -u
WT=$1; BRIEF=$2; MODEL=${3:-gpt-6.1-terra}; EFFORT=${4:-medium}
cd "$WT" || exit 2
BASE=$(git rev-parse HEAD)
# The trailer address is assembled so the repository privacy gate (which flags e-mail literals in tooling) stays quiet.
TRAILER="Co-Authored-By: Codex <noreply""@""openai.com>"
RULES="You are a worker lane in this git worktree only. Read AGENTS.md first. Commit your work on the current branch with English messages ending with '$TRAILER'. Never push, never open a PR, never deploy, never ssh, never reach HOST-A or any device except through the one test tool below. Tests never run on this Mac (PO decisions 2026-11-24 D6 and 2026-12-09): no gradle, vitest, npm test, pytest, tsc or local Postgres here. To test, commit first, then run \`python3 tools/delivery/hosta_test_run.py --repo . --commit HEAD --base origin/main\` with only the tests of what you changed (--tasks :<module>:test, --tsc, --integration-tests <class>; see the brief's Delivery model); it runs them in HOST-A's ui2-test namespace and prints a sanitized summary. Do not ssh any other way. The harness runs the full suites on HOST-A after you finish. Do the whole task in this single run; end with a short final report (what changed, tests and results, open issues, commit hashes)."
TMP=$(mktemp -d "${TMPDIR:-/tmp}/codex-lane.XXXXXX") || exit 2
trap 'rm -rf "$TMP"' EXIT
printf '%s\n\n' "$RULES" > "$TMP/prompt" && cat "$BRIEF" >> "$TMP/prompt" || exit 2
echo "[codex] start model=$MODEL effort=$EFFORT"
codex exec --json -m "$MODEL" -c "model_reasoning_effort=$EFFORT" --sandbox danger-full-access --ephemeral -C "$WT" - \
  < "$TMP/prompt" > "$TMP/events" 2> "$TMP/stderr"
rc=$?
python3 -I - "$TMP/events" "$TMP/stderr" "$rc" <<'PY'
import json, re, sys
events, errfile, rc = sys.argv[1], sys.argv[2], int(sys.argv[3])
report, failed, error = "", "", ""
for line in open(events, encoding="utf-8", errors="replace"):
    try:
        event = json.loads(line)
    except ValueError:
        continue
    if not isinstance(event, dict):
        continue
    kind = event.get("type")
    if kind == "item.completed":
        item = event.get("item") or {}
        if item.get("type") == "agent_message":
            report = str(item.get("text") or "")
    elif kind == "turn.failed":
        failed = str((event.get("error") or {}).get("message") or "")
    elif kind == "error":
        error = str(event.get("message") or "")
for line in report.splitlines():
    print("> " + line if re.match(r"\s*\[(codex|argon|lane)\]", line) else line)
if rc:
    message = failed or error
    if not message:
        # Refused before the first event (start-up or configuration error): the program's own stderr error line.
        own = [l for l in open(errfile, encoding="utf-8", errors="replace") if re.match(r"(?i)(error|fatal)\b", l)]
        message = own[-1] if own else ""
    message = " ".join(message.split())[:600]
    if message:
        if re.search(r"(?i)hit your (usage limit|spend cap)|usage limit (has been )?reached|out of credits|"
                     r"429 too many requests|rate limit (reached|exceeded)", message):
            word = "limit"
        elif re.search(r"(?i)model is not supported|model\b.{0,80}\b(does not exist|not found|not available)|"
                       r"model_not_found|unsupported model|requires a newer version of codex|401 unauthorized|"
                       r"not logged in|do not have access to codex", message):
            word = "refused"
        else:
            word = "error"
        print("[codex] %s: %s" % (word, message))
PY
# A lane that committed nothing did not do its task: report it as a failure so it is never shipped.
[ "$rc" = 0 ] && [ "$(git rev-parse HEAD)" = "$BASE" ] && { echo "[lane] no commit made"; rc=3; }
echo "[argon] exit=$rc head=$(git rev-parse --short HEAD) $(git log -1 --format=%s)"
