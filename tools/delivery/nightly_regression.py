#!/usr/bin/env python3
"""Nightly full regression (.github/workflows/validation.yml): which tests each parallel job runs, and the verdict.

  nightly_regression.py java <service|engines|rest>   Gradle tasks of one Java unit and architecture shard
  nightly_regression.py integration <i>/<n>           --tests arguments of integration shard i of n
  nightly_regression.py result                        per-part verdict from $NEEDS (toJSON(needs)); exit 0 only when
                                                      every part passed

tools/tests/test_nightly_regression.py proves that the shards together hold every test and that no test is in two.
"""
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]

# Heavy modules have a named shard; "rest" is every other module of ui2/settings.gradle.kts, so a new module is run
# without anyone remembering to list it.
JAVA_NAMED_SHARDS = {
    "service": ("service",),
    "engines": ("packet-analysis", "sanitizer", "architecture-tests"),
}
JAVA_SHARDS = (*JAVA_NAMED_SHARDS, "rest")
# integration-tests has its own jobs; "worker" is a compatibility aggregate that only re-runs the worker-* and app tests.
NOT_UNIT_MODULES = ("integration-tests", "worker")
INTEGRATION_SOURCES = "ui2/integration-tests/src/test/java"

# Job id in the workflow -> the part it is in the verdict.
PARTS = {
    "nightly-scripts": "script tests and governance",
    "nightly-java-unit": "Java unit and architecture tests",
    "nightly-integration": "integration tests (PostgreSQL 16)",
    "nightly-frontend-check": "frontend type check and build",
    "nightly-vitest": "frontend unit tests (vitest)",
}


def modules(root: Path = ROOT) -> list[str]:
    text = re.sub(r"//.*", "", (root / "ui2/settings.gradle.kts").read_text(encoding="utf-8"))
    block = re.search(r"^include\((.*?)^\)", text, re.S | re.M)
    if block is None:
        raise SystemExit("ui2/settings.gradle.kts has no include(...) block")
    return re.findall(r'"([a-z0-9-]+)"', block.group(1))


def java_tasks(shard: str, root: Path = ROOT) -> list[str]:
    if shard not in JAVA_SHARDS:
        raise SystemExit("unknown Java shard: %s" % shard)
    named = {m for group in JAVA_NAMED_SHARDS.values() for m in group}
    wanted = JAVA_NAMED_SHARDS.get(shard) or [
        m for m in modules(root) if m not in named and m not in NOT_UNIT_MODULES]
    return [":%s:%s" % (m, "architectureTest" if m == "architecture-tests" else "unitTest") for m in wanted]


def integration_classes(root: Path = ROOT) -> list[str]:
    """Every Java type under the integration test sources; a helper without tests selects nothing and is harmless."""
    base = root / INTEGRATION_SOURCES
    return sorted(".".join(p.relative_to(base).with_suffix("").parts)
                  for p in base.rglob("*.java") if p.stem not in ("package-info", "module-info"))


def integration_shard(index: int, count: int, root: Path = ROOT) -> list[str]:
    if not 1 <= index <= count:
        raise SystemExit("shard %d/%d does not exist" % (index, count))
    return integration_classes(root)[index - 1::count]


def integration_args(index: int, count: int, root: Path = ROOT) -> list[str]:
    args = []
    for name in integration_shard(index, count, root):
        args += ["--tests", name]
        source = root / INTEGRATION_SOURCES / (name.replace(".", "/") + ".java")
        if "@Nested" in source.read_text(encoding="utf-8"):
            args += ["--tests", name + "$*"]
    return args


def verdict(needs_json: str) -> tuple[list[str], bool]:
    """(one line per part, all passed). A part that is missing, cancelled (time limit) or skipped is "not finished"."""
    try:
        needs = json.loads(needs_json)
    except ValueError:
        needs = {}
    if not isinstance(needs, dict):
        needs = {}
    lines, ok = [], True
    for job, label in PARTS.items():
        entry = needs.get(job)
        result = entry.get("result") if isinstance(entry, dict) else None
        state = {"success": "passed", "failure": "failed"}.get(result, "not finished")
        ok = ok and state == "passed"
        lines.append("%s: %s" % (label, state))
    return lines, ok


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "java":
        print(" ".join(java_tasks(argv[1])))
        return 0
    if len(argv) == 2 and argv[0] == "integration" and re.fullmatch(r"[1-9]\d?/[1-9]\d?", argv[1]):
        index, count = (int(x) for x in argv[1].split("/"))
        args = integration_args(index, count)
        if not args:
            raise SystemExit("no integration test classes found")
        print(" ".join(args))
        return 0
    if argv == ["result"]:
        lines, ok = verdict(os.environ.get("NEEDS", ""))
        text = "\n".join("- " + line for line in lines)
        print(text)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as out:
                out.write("### Nightly full regression\n\n%s\n" % text)
        return 0 if ok else 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
