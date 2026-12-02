"""No two migrations may share a version number.

Flyway refuses to start when it finds two files with the same version, and the
service crash-loops on every pod. It happened on 2026-09-14: two movements
running in parallel each took V17, the merges did not conflict because the
file names differ, and the defect only appeared at rollout. This test makes a
parallel-movement collision fail in the build instead.
"""
from __future__ import annotations

import os
import re
import subprocess
from collections import Counter
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parents[2] / "ui2/service/src/main/resources/db/migration"

_VERSION = re.compile(r"^V(\d+)__")
# A lane's placeholder, numbered by the ship's merge step (docs/design/MIGRATION_NUMBER_AT_MERGE_2026_12_02.md).
_PLACEHOLDER = re.compile(r"^V_NEXT__[a-z][a-z0-9]*_[a-z0-9][a-z0-9_]*\.sql$")


def _branch() -> str:
    for variable in ("NEXUS_BRANCH", "GITHUB_REF_NAME"):
        if os.environ.get(variable, "").strip():
            return os.environ[variable].strip()
    done = subprocess.run(["git", "-C", str(MIGRATIONS), "rev-parse", "--abbrev-ref", "HEAD"],
                          capture_output=True, text=True)
    return done.stdout.strip() if done.returncode == 0 else ""


def may_carry_placeholder(branch: str) -> bool:
    return branch.startswith(("lane/", "fix/"))


def test_no_two_migrations_share_a_version():
    versions = Counter()
    by_version: dict[str, list[str]] = {}
    for path in sorted(MIGRATIONS.glob("V*.sql")):
        if path.name.startswith("V_NEXT"):
            assert _PLACEHOLDER.match(path.name), f"{path.name} is not V_NEXT__<module>_<name>.sql"
            assert may_carry_placeholder(_branch()), (
                f"{path.name}: V_NEXT is allowed only on a lane/ or fix/ branch; the ship merge step numbers it")
            continue
        match = _VERSION.match(path.name)
        assert match, f"{path.name} does not follow the V<version>__<description>.sql shape"
        version = match.group(1)
        versions[version] += 1
        by_version.setdefault(version, []).append(path.name)
    duplicates = {v: names for v, names in by_version.items() if len(names) > 1}
    assert not duplicates, f"two migrations share a version: {duplicates}"


def test_placeholder_rule_is_lane_only():
    assert may_carry_placeholder("lane/q-1-x") and may_carry_placeholder("fix/q-1-x")
    for branch in ("main", "batch/D20261202-01", "HEAD", ""):
        assert not may_carry_placeholder(branch)
