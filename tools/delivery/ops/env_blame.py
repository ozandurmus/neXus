#!/usr/bin/env python3
"""Environment or lane? After a post-merge e2e failure the ship is rolled back; if the OLD images fail the same tests,
the lane is not at fault (PO 2026-12-05: D20261205-01 blamed a lane for a failure the previous image had too).

  env_blame.py classify --ship-log <ship log> --after <rollback or re-run e2e output>

Failed tests are compared by spec file:line only (no titles, no page text):
  * the ship log's `E2E FAILED TEST: <spec>:<line>` lines (standalone_orchestrate.py) are the failures after the deploy;
  * the --after output is either the rollback's own module e2e (`PREVIEW E2E FAILED TEST: e2e/<spec>:<line> <title>`
    lines, tools/e2e/e2e_failure_titles.py) or a re-run of the production e2e (`✘ ... › e2e/<spec>:<line>:<col> ›` headers).

Prints `ENV_FAILURE <n> shared test(s)` and exits 0 only when the deploy failure names at least one test and EVERY one of
them also failed on the old images. Anything else (the old images pass, fewer tests fail, no test named on either side)
prints `LANE <why>` and exits 1: today's blame and fix-lane behaviour stays.
"""
import argparse
import re
import sys

_LOCATION = re.compile(r"(?:^|[\s/])([A-Za-z0-9_.-]+\.spec\.ts):(\d+)")
_MARKS = ("✘", "✗", "×")
_PREFIXES = ("PREVIEW E2E FAILED TEST:", "E2E FAILED TEST:")


def failed_specs(text, prefixes=_PREFIXES, headers=True):
    """{'<spec>:<line>'} of the failed tests named in `text`: lines starting with one of `prefixes`, and (with `headers`)
    Playwright list-reporter failure headers."""
    found = set()
    for line in text.splitlines():
        stripped = line.strip()
        named = stripped.startswith(prefixes) or (headers and stripped[:1] in _MARKS)
        match = _LOCATION.search(stripped) if named else None
        if match:
            found.add("%s:%s" % match.groups())
    return found


def classify(ship_log, after):
    """(is_environment, message)."""
    before = failed_specs(ship_log, prefixes=("E2E FAILED TEST:",), headers=False)
    if not before:
        return False, "LANE the deploy e2e failure names no test"
    old = failed_specs(after)
    if not old:
        return False, "LANE the old images show no failed test"
    missing = before - old
    if missing:
        return False, "LANE %d of %d failed test(s) pass on the old images" % (len(missing), len(before))
    return True, "ENV_FAILURE %d shared test(s)" % len(before)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    one = sub.add_parser("classify")
    one.add_argument("--ship-log", required=True)
    one.add_argument("--after", required=True)
    args = parser.parse_args(argv)
    try:
        with open(args.ship_log, encoding="utf-8", errors="replace") as handle:
            ship_log = handle.read()
        with open(args.after, encoding="utf-8", errors="replace") as handle:
            after = handle.read()
    except OSError:
        print("LANE a log is unreadable")
        return 1
    environment, message = classify(ship_log, after)
    print(message)
    return 0 if environment else 1


if __name__ == "__main__":
    sys.exit(main())
