#!/usr/bin/env python3
"""Module affinity: which lanes may share a ship batch, and which e2e tests a ship runs (module independence phase 2,
step 2; PO decision D6, 2026-12-07; docs/design/MODULE_INDEPENDENCE_PHASE2_2026_12_07.md section 4, row 2).

Both questions read the same classification of a changed path, taken from ui2/MODULE_MAP.yaml through pretest_scope.py:

  neutral   documentation, project bookkeeping (project/**, docs/repo_inventory.csv): rides with anything
  shared    anything that can touch every module: a shared or unmapped path (ui2/platform-core, the shared part of
            ui2/persistence, db/migration, deploy/, scripts/, .github/), tooling under tools/, the architecture and
            integration test trees, an unusual path, an unreadable map or diff
  module    a path that belongs to one module of the map (policy, backup, devices, configuration, compliance,
            operations, tools, platform-shared with a non-shared rule), plus the modules a contract path names

Batching (ship-runner.sh select_batch): a lane is `shared` when any of its paths is shared, else `module` when it has a
module path, else `neutral`. A batch never holds a `shared` and a `module` lane together; neutral lanes ride with either.
Batch size and queue order are untouched: the oldest eligible lane leads and fixes the class of its batch.

e2e selection (a ship's preview and production e2e): tests carry the tags `@smoke` and `@module-<module>`
(ui2/frontend/e2e/moduleTags.ts). A ship whose every path is neutral or belongs to a module other than platform-shared
runs the smoke tests, the tests tagged with a touched module and every test with no known tag. Anything else (a shared
or unmapped path, platform-shared, no paths, an unreadable map) selects nothing: the e2e runs as it did before. The
nightly run is the full suite and never reads the selection. The selection only narrows the set a ship already ran.

  module_affinity.py lane-class [--repo DIR] [--base origin/main] --branch REF   # prints shared | module | neutral
  module_affinity.py e2e-select [--repo DIR] [--base origin/main] [--branch HEAD] [--paths-from-stdin]
                                 # prints {"mode": "selected"|"all", "modules": [...], "grep": "...", "why": "..."}
  module_affinity.py tags [--e2e-dir DIR]                                          # tags found in each spec file
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pretest_scope  # noqa: E402

NEUTRAL, SHARED, MODULE = "neutral", "shared", "module"
SMOKE_TAG = "@smoke"
MODULE_TAG_PREFIX = "@module-"
FULL_ONLY_MODULE = "platform-shared"        # the shell and the service: any screen can change, so no narrowing
TAG_LITERAL = re.compile(r'"(@(?:smoke|module-[a-z0-9]+(?:-[a-z0-9]+)*))"')
E2E_DIR = pretest_scope.REPO / "ui2" / "frontend" / "e2e"


def _unusual(path: str) -> bool:
    return (not path or path.startswith("/") or "\\" in path
            or any(part in ("", ".", "..") for part in path.split("/")))


def classify_path(path: str, module_map) -> tuple[str, frozenset]:
    """(kind, modules) of one changed path. Fail closed: only a path the map positively maps to a non-shared module is a
    `module` path; only documentation and bookkeeping are `neutral`."""
    if _unusual(path):
        return SHARED, frozenset()
    if pretest_scope.is_docs(path):
        return NEUTRAL, frozenset()
    if re.search(r"(^|/)db/migration/", path):
        return SHARED, frozenset()
    scope = module_map.test_scope_of(path)
    if scope == "bookkeeping":
        return NEUTRAL, frozenset()
    if scope is not None:                    # tools, architecture-tests, integration-tests: tooling and cross-module trees
        return SHARED, frozenset()
    rule = module_map.rule_for(path)
    if rule is None or rule.shared:
        return SHARED, frozenset()
    return MODULE, frozenset({rule.module, *rule.contract})


def classify_paths(paths, module_map) -> tuple[str, frozenset]:
    """Fold the paths of one lane or one ship: shared wins over module, module over neutral."""
    kind, modules = NEUTRAL, set()
    for path in paths:
        path_kind, path_modules = classify_path(path, module_map)
        if path_kind == SHARED:
            return SHARED, frozenset()
        if path_kind == MODULE:
            kind = MODULE
            modules |= path_modules
    return kind, frozenset(modules)


def lane_class(paths, module_map=None) -> str:
    """The batching class of a lane: `shared`, `module` or `neutral`. None (an unreadable diff) and an unreadable map are
    `shared`: the lane is isolated from module lanes rather than guessed into one."""
    if paths is None:
        return SHARED
    if module_map is None:
        try:
            module_map = pretest_scope.load_module_map()
        except (OSError, ValueError):
            return SHARED
    return classify_paths(paths, module_map)[0]


def may_share_batch(classes) -> bool:
    """True when lanes of these classes may ship in one batch: never a shared lane with a module lane."""
    classes = set(classes)
    return not (SHARED in classes and MODULE in classes)


def _tag(tag: str) -> str:
    """The regex of one tag: the tag as a whole word (tags are [@a-z0-9-] only, checked by the caller)."""
    return tag + r"(?![\w-])"


def e2e_select(paths, module_map=None) -> dict:
    """The e2e selection of a ship that changed `paths`: {"mode": "all"} (no narrowing) or {"mode": "selected", "modules",
    "grep", "smoke", "why"}. `grep` is a JavaScript regular expression for Playwright: it matches an untagged test (a
    test with no known tag always runs: fail closed), a smoke test and a test of a touched module."""
    def everything(why):
        return {"mode": "all", "modules": [], "grep": None, "why": why}
    paths = [p for p in (paths or []) if p]
    if not paths:
        return everything("no changed paths")
    try:
        module_map = module_map or pretest_scope.load_module_map()
    except (OSError, ValueError) as error:
        return everything("module map unreadable: " + str(error)[:120])
    kind, modules = classify_paths(paths, module_map)
    if kind == SHARED:
        return everything("a shared, unmapped or tooling path is part of the change")
    if FULL_ONLY_MODULE in modules:
        return everything("the shell or service (%s) is part of the change" % FULL_ONLY_MODULE)
    known = [SMOKE_TAG] + [MODULE_TAG_PREFIX + name for name in sorted(module_map.modules)]
    if not all(re.fullmatch(r"@[a-z0-9]+(?:-[a-z0-9]+)*", tag) for tag in known):
        return everything("a module name cannot be a tag")
    wanted = [SMOKE_TAG] + [MODULE_TAG_PREFIX + name for name in sorted(modules)]
    grep = "^(?!.*(?:" + "|".join(_tag(t) for t in known) + "))|" + "|".join(_tag(t) for t in wanted)
    return {"mode": "selected", "modules": sorted(modules), "grep": grep,
            "why": "smoke tests, untagged tests and the tests of: " + (", ".join(sorted(modules)) or "(no module)")}


def spec_tags(e2e_dir: Path = E2E_DIR) -> dict:
    """file name -> sorted tag literals found in each .ts file under the e2e directory (static, one file at a time)."""
    result = {}
    for path in sorted(e2e_dir.glob("*.ts")):
        found = sorted(set(TAG_LITERAL.findall(path.read_text(encoding="utf-8"))))
        if found:
            result[path.name] = found
    return result


def _diff(repo: Path, base: str, branch: str) -> list[str] | None:
    result = subprocess.run(["git", "diff", "--name-only", "--no-renames", "-z", base + "..." + branch],
                            cwd=str(repo), capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        return None
    return [p for p in result.stdout.split("\0") if p]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("lane-class", "e2e-select"):
        one = sub.add_parser(name)
        one.add_argument("--repo", type=Path, default=pretest_scope.REPO)
        one.add_argument("--base", default="origin/main")
        one.add_argument("--branch", default="HEAD")
        if name == "e2e-select":
            one.add_argument("--paths-from-stdin", action="store_true")
    sub.add_parser("tags").add_argument("--e2e-dir", type=Path, default=E2E_DIR)
    args = parser.parse_args(argv)
    if args.command == "tags":
        print(json.dumps(spec_tags(args.e2e_dir)))
        return 0
    paths = sys.stdin.read().splitlines() if getattr(args, "paths_from_stdin", False) else _diff(args.repo, args.base, args.branch)
    if args.command == "lane-class":
        print(lane_class(paths))
    else:
        print(json.dumps(e2e_select(paths) if paths is not None else
                         {"mode": "all", "modules": [], "grep": None, "why": "git diff failed"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
