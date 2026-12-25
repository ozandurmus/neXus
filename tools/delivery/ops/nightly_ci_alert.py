#!/usr/bin/env python3
"""Once a day: did the latest scheduled `validation` run (the nightly full regression) succeed?

Prints at most ONE line, "ALERT NIGHTLY-CI ...", which ship-runner.sh writes to its log. A warning only, never a gate.
An unreadable or missing run is an ALERT too, never silence. A run that is still going is asked for again later.

Usage: nightly_ci_alert.py <ops-state-dir> <repo-dir> <HH:MM local, or "off">
State: <ops-state-dir>/counters/nightly-ci.last (the day already judged), nightly-ci.tried (last question, hourly).
"""
import datetime as dt
import json
import re
import subprocess
import sys
import time
from pathlib import Path

RETRY_S = 3600
STALE_H = 48  # one missed night plus GitHub's late start of scheduled runs
COMMAND = ["gh", "run", "list", "--workflow", "validation.yml", "--event", "schedule", "--limit", "1",
           "--json", "databaseId,status,conclusion,createdAt,headSha"]


def judge(runs, now_utc: dt.datetime):
    """("" = green, None = still running, else the ALERT text) for gh's list of the latest scheduled run."""
    if not runs:
        return "ALERT NIGHTLY-CI no scheduled validation run found"
    run = runs[0]
    started = dt.datetime.fromisoformat(run["createdAt"].replace("Z", "+00:00"))
    what = "run %s of %s, %s" % (run["databaseId"], str(run["headSha"])[:8], started.date().isoformat())
    age_h = (now_utc - started).total_seconds() / 3600
    if age_h > STALE_H:
        return "ALERT NIGHTLY-CI no scheduled validation run for %d h (latest: %s)" % (age_h, what)
    if run["status"] != "completed":
        return None
    if run["conclusion"] == "success":
        return ""
    return "ALERT NIGHTLY-CI not green: the nightly full regression ended %s (%s)" % (run["conclusion"] or "unknown", what)


def check(state: Path, repo: Path, at: str, now: dt.datetime | None = None) -> str:
    """The line to log, or "". `now` is an aware local time."""
    now = now or dt.datetime.now().astimezone()
    if at == "off":
        return ""
    if not re.fullmatch(r"[0-2]\d:[0-5]\d", at):
        at = "12:00"
    if now.strftime("%H:%M") < at:
        return ""
    counters = state / "counters"
    last, tried = counters / "nightly-ci.last", counters / "nightly-ci.tried"
    today = now.date().isoformat()
    try:
        if last.read_text().strip() == today:
            return ""
    except OSError:
        pass
    if tried.exists() and time.time() - tried.stat().st_mtime < RETRY_S:
        return ""
    counters.mkdir(parents=True, exist_ok=True)
    tried.touch()
    try:
        done = subprocess.run(COMMAND, cwd=str(repo), capture_output=True, text=True, timeout=30, check=True)
        line = judge(json.loads(done.stdout), now.astimezone(dt.timezone.utc))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        line = "ALERT NIGHTLY-CI unreadable: the latest scheduled validation run could not be read (%s)" % type(error).__name__
    if line is None:
        return ""
    last.write_text(today + "\n")
    return line


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    line = check(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
    if line:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
