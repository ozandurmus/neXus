#!/usr/bin/env python3
"""First N lines of the failure message and stack of every failing test (ship failure class 13, 2026-12-02).

The ship pretest log used to keep one 200-character message per failing Java test and, for vitest, only the names of
the failing files; a batch that failed on a test that passes alone left nothing to diagnose. This helper prints, per
failing test, a header line and the first `--lines` (default 20) lines of its message/stack, so the pretest output
carries the evidence.

  failure_excerpt.py java <ui2-dir>   [--lines 20] [--max-tests 30]   reads <module>/build/test-results/test/*.xml
  failure_excerpt.py vitest <log>     [--lines 20] [--max-tests 30]   reads a default-reporter vitest log

Output (stdout, nothing when no test failed):
  FAILDETAIL <Class>.<test>
      <line 1> ... <line N>
      ... (K more lines)

Only text the test runner itself wrote is echoed; the pretest log is sanitized by its caller exactly like the rest of
the pretest output. Never raises on a malformed result file: an unreadable file is reported as one FAILDETAIL line.
"""
import argparse
import glob
import os
import re
import sys
import xml.etree.ElementTree as ET

DEFAULT_LINES = 20
DEFAULT_MAX_TESTS = 30
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
RULE_RE = re.compile(r"^\s*⎯{3,}.*$")           # vitest section / per-failure rule lines
FAIL_HEADER_RE = re.compile(r"^\s*FAIL\s{1,3}(\S.*?)\s*$")


def _clip(lines, limit):
    lines = [ln.rstrip() for ln in lines]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    shown = lines[:limit]
    out = ["    " + ln for ln in shown]
    if len(lines) > limit:
        out.append(f"    ... ({len(lines) - limit} more lines)")
    return out


def java_excerpts(ui2_dir, limit=DEFAULT_LINES, max_tests=DEFAULT_MAX_TESTS):
    """Excerpts of failing Java tests under <ui2_dir>/*/build/test-results/test/*.xml, as a list of output lines."""
    out, count, more = [], 0, 0
    for path in sorted(glob.glob(os.path.join(ui2_dir, "*", "build", "test-results", "test", "*.xml"))):
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError):
            out.append(f"FAILDETAIL {os.path.basename(path)} (result file unreadable)")
            continue
        for case in root.iter("testcase"):
            for node in list(case.findall("failure")) + list(case.findall("error")):
                count += 1
                if count > max_tests:
                    more += 1
                    continue
                cls = (case.get("classname") or "?").rsplit(".", 1)[-1]
                text = (node.text or "").strip("\n")
                lines = text.splitlines() or [node.get("message") or "(no message)"]
                message = node.get("message")
                if message and message.splitlines()[:1] != lines[:1]:
                    lines = message.splitlines() + lines
                out.append(f"FAILDETAIL {cls}.{case.get('name')}")
                out.extend(_clip(lines, limit))
    if more:
        out.append(f"FAILDETAIL ... +{more} more failing tests not shown (max {max_tests})")
    return out


def vitest_excerpts(text, limit=DEFAULT_LINES, max_tests=DEFAULT_MAX_TESTS):
    """Excerpts of the failed tests/suites in a default-reporter vitest log (ANSI codes ignored)."""
    lines = [ANSI_RE.sub("", ln) for ln in text.splitlines()]
    start = next((i for i, ln in enumerate(lines) if re.search(r"Failed (Tests|Suites)\b", ln) and "⎯" in ln), None)
    if start is None:
        return []
    out, count, more, i = [], 0, 0, start + 1
    while i < len(lines):
        header = FAIL_HEADER_RE.match(lines[i])
        if not header:
            i += 1
            continue
        j = i + 1
        while j < len(lines) and not RULE_RE.match(lines[j]) and not FAIL_HEADER_RE.match(lines[j]):
            j += 1
        count += 1
        if count > max_tests:
            more += 1
        else:
            out.append(f"FAILDETAIL {header.group(1)}")
            out.extend(_clip(lines[i + 1:j], limit))
        i = j
    if more:
        out.append(f"FAILDETAIL ... +{more} more failing tests not shown (max {max_tests})")
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("kind", choices=("java", "vitest"))
    parser.add_argument("target", help="ui2 directory (java) or vitest log file (vitest)")
    parser.add_argument("--lines", type=int, default=DEFAULT_LINES)
    parser.add_argument("--max-tests", type=int, default=DEFAULT_MAX_TESTS)
    args = parser.parse_args(argv)
    if args.kind == "java":
        lines = java_excerpts(args.target, args.lines, args.max_tests)
    else:
        try:
            with open(args.target, encoding="utf-8", errors="replace") as handle:
                lines = vitest_excerpts(handle.read(), args.lines, args.max_tests)
        except OSError:
            lines = [f"FAILDETAIL {os.path.basename(args.target)} (vitest log unreadable)"]
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
