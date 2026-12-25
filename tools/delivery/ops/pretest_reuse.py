#!/usr/bin/env python3
"""Ship pretest reuse (PO decision record 2026-11-24 D3, PO 2026-11-25 option A): may shipq3.sh skip jt.sh?

  pretest_reuse.py --worktree <pretest worktree> --items <dir of the batch's *.ship entries>

  pretest_reuse.py ... [--main-ref <ref>] [--scope <pretest_scope.py JSON>]

Exit 0 and one line "<reason>" when EVERY item of the batch carries `harness=PASS` and a `harness_report=` whose report is
a reusable PASS for the exact tree being shipped (the pretest worktree's HEAD tree, after rebase and index re-render).
Exit 1 and the reason otherwise; the caller then runs the pretest as before. Fail closed: a missing item, entry field,
report, unreadable file or any error means "run".

Third answer, "partial" (PO 2026-12-25; only with --scope): exit 3, one line "<reason>, <n> test classes, <m> frontend
files" and one line of JSON, the narrow selection to run on the merged tree (pretest_partial.py says what is in it). It is
given when the only reasons against reuse are moved shared paths or files changed by both sides. A moved build file, lock
file, Flyway migration, package.json, checks.yaml or unmapped ui2/ path, an unreadable or truncated list and every other
reason keep exit 1, the full run.

Whether a report covers the tree is decided by the harness's own `--reuse-report` logic (`lane_harness.load_reuse`:
report schema, exit code PASS, same tree id, same check manifest). On top of it the report must be `complete` (nothing
skipped by a flag such as `--integration skip`) and come from a profile that covers the pretest (`lane`, `pretest`, `quick`).
A multi-item batch is a tree no single lane report was made for, so in practice it runs the pretest; only an item set
whose reports all name the shipped tree is reused.

Fast path (PO 2026-12-05, "a small fix reaches live in ~30 min"): a PASS report is also reused, with no new test pass,
when the tree it tested is not the shipped tree only because main moved and the move cannot touch the lane's result:
the report's `tested_commit` tree (or `hosta_run.tested_tree`) equals the shipped tree, OR (given --main-ref, the ref the
lane was rebased onto) the files changed on main since the report's `base_sha` -- and, in a multi-item batch, the files of
the other items -- do not overlap the lane's `changed_files` and none of them is a shared/build path (ui2/MODULE_MAP.yaml
shared rules, an unmapped ui2/ path, generic frontend sources, build.gradle*, settings.gradle*, gradle.properties,
gradle.lockfile, package*.json, requirements*.txt, Flyway migrations). A truncated `changed_files` list, an unreadable
base or any error runs the pretest. The ship's pretest then is the smoke only, as for an exact tree; no step is added.
The same rule covers a report that was HELD only for its guarded paths once the entry carries `allow_paths=1`: a person or
the release rules judged the paths, and every test in it passed.

Single-tree reuse (PO decision record 2026-12-02 policy 7): a lone item ships its exact harness-tested tree whenever
origin/main has not moved since the lane's base (ship-runner.sh logs "EXACT TREE"); its report is then reused here and
shipq3.sh runs only the smoke (project-state governance checks) instead of nothing or the full pretest.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pretest_partial

EXIT_REUSE, EXIT_RUN, EXIT_PARTIAL = 0, 1, 3
HARNESS = Path(__file__).resolve().parents[1] / "lane_harness.py"
# `quick` covers the pretest too: it selects its tests with pretest_scope.gate_list, the pretest's own function, and leaves out
# only the bundle build and the whole integration suite, which the pretest does not run either (checks.yaml, G1599). Every
# lane has run `quick` since 2026-11-25, so without it no report was ever reused (measured 2026-12-24).
COVERING_PROFILES = ("lane", "pretest", "quick")


def load_harness(path: Path = HARNESS):
    spec = importlib.util.spec_from_file_location("lane_harness_for_pretest_reuse", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module   # dataclasses look their module up while the class is built
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def load_scope(path: Path = HARNESS.parent / "pretest_scope.py"):
    spec = importlib.util.spec_from_file_location("pretest_scope_for_pretest_reuse", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def entry_fields(path: Path) -> dict:
    fields = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()   # the last occurrence wins, as ops_lib.sh `field` does
    return fields


def _held_only_for_paths(report: dict, harness, manifest_sha: str) -> bool:
    """A HELD report whose only open point is the guarded paths: every test and every other check passed."""
    if report.get("schema") != harness.REPORT_SCHEMA or report.get("exit_code") != harness.EXIT_HELD:
        return False
    if report.get("manifest_sha256") != manifest_sha or report.get("profile") not in COVERING_PROFILES:
        return False
    checks = report.get("checks") or []
    if not any(c.get("id") == "guarded_paths" and c.get("status") == "held" for c in checks):
        return False
    if any((c.get("extra") or {}).get("skipped_by_flag") for c in checks):
        return False
    return all(c.get("status") in ("pass", "warn", "skipped", "reused")
               or (c.get("id") == "guarded_paths" and c.get("status") == "held") for c in checks)


BUILD_FILE_RE = re.compile(r"(^|/)(build\.gradle[^/]*|settings\.gradle[^/]*|gradle\.properties|gradle\.lockfile|"
                           r"package[^/]*\.json|requirements[^/]*\.txt|pyproject\.toml)$")
MIGRATION_RE = re.compile(r"(^|/)db/migration/")


def _git_lines(worktree: Path, *args: str) -> list | None:
    result = subprocess.run(["git", "-C", str(worktree), *args], capture_output=True, text=True)
    if result.returncode != 0:
        return None
    return [line for line in result.stdout.splitlines() if line]


def _git_paths(worktree: Path, old: str, new: str) -> list | None:
    """The paths that differ between two commits, unquoted (`-z`); None when git cannot say."""
    result = subprocess.run(["git", "-C", str(worktree), "diff", "--name-only", "--no-renames", "-z", old, new],
                            capture_output=True, text=True)
    if result.returncode != 0:
        return None
    return [path for path in result.stdout.split("\0") if path]


def blocking_path(path: str, module_map) -> bool:
    """A path whose change on main (or in another item) can alter another lane's test result without touching its files:
    build files, Flyway migrations, a shared rule of ui2/MODULE_MAP.yaml, an unmapped ui2/ path, the generic frontend."""
    if BUILD_FILE_RE.search(path) or MIGRATION_RE.search(path):
        return True
    if not path.startswith("ui2/"):
        return False
    rule = module_map.rule_for(path)
    if rule is None or rule.shared:
        return True
    return path.startswith("ui2/frontend/src/") and rule.module == "platform-shared"


def _valid_pass(report: dict, harness, manifest_sha: str) -> bool:
    return (report.get("schema") == harness.REPORT_SCHEMA and report.get("exit_code") == harness.EXIT_PASS
            and report.get("manifest_sha256") == manifest_sha and report.get("complete") is True
            and report.get("profile") in COVERING_PROFILES)


def _tested_tree(worktree: Path, report: dict) -> str:
    """The tree the harness's test run covered (its tested_commit, the lane merged onto main when HOST-A carried it)."""
    commit = report.get("tested_commit") or ""
    if re.fullmatch(r"[0-9a-f]{40}", commit):
        lines = _git_lines(worktree, "rev-parse", "--verify", "-q", commit + "^{tree}")
        if lines:
            return lines[0]
    tree = (report.get("hosta_run") or {}).get("tested_tree") or ""
    return tree if re.fullmatch(r"[0-9a-f]{40}", tree) else ""


def reuse_without_exact_tree(worktree: Path, report: dict, tree: str, harness, manifest_sha: str, main_ref: str | None,
                             main_changed: list | None, other_paths: list, module_map, held: bool = False,
                             movement: list | None = None) -> str:
    """"" when a PASS report (or, `held`, one held only for its approved guarded paths) whose lane tree differs from the
    shipped tree still covers it (see the module docstring), else the reason it does not. `movement` (a list) receives
    {"both", "shared"} when moved shared paths or files changed by both sides are the only reason and a narrow selection
    can cover them."""
    if held and not _held_only_for_paths(report, harness, manifest_sha):
        return "HELD report has more open than its guarded paths, or another profile or manifest"
    if not held and not _valid_pass(report, harness, manifest_sha):
        return "report is not a complete PASS of a covering profile for this manifest"
    if _tested_tree(worktree, report) == tree:
        return ""
    if not main_ref:
        return "no main ref to compare main's movement"
    files = report.get("changed_files")
    if not isinstance(files, list) or not files or len(files) != report.get("changed_paths") or \
            not all(isinstance(f, str) for f in files):
        return "the report's changed_files list is empty or truncated"
    if main_changed is None:
        return "main's changes since the report's base are unreadable"
    moved = set(main_changed) | set(other_paths)
    overlap = sorted(set(files) & moved)
    shared = [path for path in sorted(moved) if blocking_path(path, module_map)]
    if not overlap and not shared:
        return ""
    if movement is not None:
        hard = [path for path in sorted(moved) if pretest_partial.hard_path(path, module_map, BUILD_FILE_RE, MIGRATION_RE)]
        if hard:
            return "a build, lock, migration, manifest or unmapped path moved (%s)" % hard[0][:120]
        movement.append({"both": overlap, "shared": shared})
    if overlap:
        return "main or another item also changed %d of the lane's files" % len(overlap)
    return "a shared or build path moved (%s)" % shared[0][:80]


def _fast_reuse(worktree: Path, report_path: str, pending: list, name: str, tree: str, context, harness,
                main_ref: str | None, held: bool = False, movement: list | None = None) -> tuple:
    """(report, "") when the item's PASS report (or approved HELD report, `held`) covers the shipped tree although its tree differs; else (None, why)."""
    try:
        report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, "report unreadable"
    if not isinstance(report, dict):
        return None, "report unreadable"
    main_changed, module_map = None, None
    base = report.get("base_sha") or ""
    if main_ref and re.fullmatch(r"[0-9a-f]{40}", base):
        main_changed = _git_paths(worktree, base, main_ref)
    other = []
    for other_name, _, other_path in pending:
        if other_name == name:
            continue
        try:
            other_report = json.loads(Path(other_path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None, "another item's report is unreadable"
        files = other_report.get("changed_files") if isinstance(other_report, dict) else None
        if not isinstance(files, list) or len(files) != other_report.get("changed_paths"):
            return None, "another item's changed files are unknown"
        other += [f for f in files if isinstance(f, str)]
    try:
        module_map = load_scope().load_module_map(worktree)
    except Exception as error:  # an unreadable map blocks the fast path only
        return None, "module map unreadable: %s" % str(error)[:80]
    why = reuse_without_exact_tree(worktree, report, tree, harness, context.manifest_sha, main_ref, main_changed, other,
                                   module_map, held, movement)
    return (None, why) if why else (report, "")


def partial_selection(worktree: Path, pending: list, main_ref: str, moved: list, scope: dict) -> dict:
    """The narrow selection for a batch whose only open points are `moved` ([(item, {"both", "shared"})]); raises when a
    list is unreadable or truncated, or the movement is not narrow."""
    batch, main = set(), set()
    for name, _, report_path in pending:
        report = json.loads(Path(report_path).read_text(encoding="utf-8"))
        files, base = report.get("changed_files"), report.get("base_sha") or ""
        if not isinstance(files, list) or not files or len(files) != report.get("changed_paths"):
            raise pretest_partial.NotPartial("%s: changed_files list is empty or truncated" % name)
        changed = _git_paths(worktree, base, main_ref) if re.fullmatch(r"[0-9a-f]{40}", base) else None
        if changed is None:
            raise pretest_partial.NotPartial("%s: main's changes since the report's base are unreadable" % name)
        batch.update(files)
        main.update(changed)
    shipped = _git_paths(worktree, main_ref, "HEAD")   # a renumbered or re-rendered file of the shipped tree
    if shipped is None:
        raise pretest_partial.NotPartial("the shipped tree's diff is unreadable")
    batch.update(shipped)
    both = {path for _, entry in moved for path in entry["both"]}
    return pretest_partial.build(worktree, scope, batch, main, both, load_scope())


def _moved_text(moved: list) -> str:
    parts = []
    for name, entry in moved:
        what = []
        if entry["both"]:
            what.append("%d file(s) changed by both sides" % len(entry["both"]))
        if entry["shared"]:
            more = " +%d more" % (len(entry["shared"]) - 1) if len(entry["shared"]) > 1 else ""
            what.append("shared path(s) moved (%s%s)" % (entry["shared"][0][:120], more))
        parts.append("%s: %s" % (name, " and ".join(what)))
    return "; ".join(parts)


def decide(worktree: Path, items_dir: Path, harness=None, main_ref: str | None = None,
           scope: dict | None = None) -> tuple:
    """(True, reason, None) when the pretest may be skipped, ("partial", reason, selection) when a narrow selection covers
    what moved (only with `scope`, the batch's pretest_scope.py verdict), else (False, reason, None)."""
    harness = harness or load_harness()
    entries = sorted(items_dir.glob("*.ship")) if items_dir.is_dir() else []
    if not entries:
        return False, "no ship entries found in %s" % items_dir, None
    tree = subprocess.run(["git", "-C", str(worktree), "rev-parse", "HEAD^{tree}"], capture_output=True, text=True,
                          check=True).stdout.strip()
    manifest = worktree / "tools" / "delivery" / "checks.yaml"
    if not manifest.is_file():
        return False, "the shipped tree has no tools/delivery/checks.yaml", None
    context = SimpleNamespace(tree=tree, manifest_sha=harness.sha256_file(manifest))
    pending = []
    for entry in entries:
        fields = entry_fields(entry)
        name = fields.get("name") or entry.stem
        hstate = fields.get("harness")
        if hstate not in ("PASS", "HELD"):
            return False, "%s has harness=%s" % (name, hstate or "(none)"), None
        if hstate == "HELD" and fields.get("allow_paths") != "1":
            return False, "%s has harness=HELD without allow_paths=1" % name, None
        report_path = fields.get("harness_report", "")
        if not report_path or not Path(report_path).is_file():
            return False, "%s has no readable harness report" % name, None
        pending.append((name, hstate, report_path))
    names, by_path, reused_paths, moved = [], [], [], []
    movement = None if scope is None else []
    for name, hstate, report_path in pending:
        seen = len(movement or [])
        if hstate == "PASS":
            report = harness.load_reuse(report_path, context)
            if report is None:
                report, why = _fast_reuse(worktree, report_path, pending, name, tree, context, harness, main_ref,
                                          movement=movement)
                if report is None:
                    if len(movement or []) > seen:
                        moved.append((name, movement[-1]))
                        continue
                    return False, "%s: report is not a PASS for the shipped tree %s (tree, manifest or verdict differ%s)" % (
                        name, tree[:12], "; " + why if why else ""), None
                by_path.append(name)
            elif report.get("complete") is not True:
                return False, "%s: report is not complete (a check was skipped by a flag)" % name, None
        else:
            try:
                report = json.loads(Path(report_path).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return False, "%s: report unreadable" % name, None
            if not isinstance(report, dict) or report.get("tree_id") != tree \
                    or not _held_only_for_paths(report, harness, context.manifest_sha):
                report, why = _fast_reuse(worktree, report_path, pending, name, tree, context, harness, main_ref, held=True,
                                          movement=movement)
                if report is None:
                    if len(movement or []) > seen:
                        moved.append((name, movement[-1]))
                        continue
                    return False, "%s: HELD report does not cover tree %s; %s" % (name, tree[:12], why), None
                by_path.append(name)
        if report.get("profile") not in COVERING_PROFILES:
            return False, "%s: report profile %s does not cover the pretest" % (name, report.get("profile")), None
        names.append(name)
        reused_paths.append(report_path)
    if moved:
        why = _moved_text(moved)
        try:
            selection = partial_selection(worktree, pending, main_ref, moved, scope)
        except Exception as error:  # fail closed: the full run
            return False, "%s; no narrow selection: %s" % (why, str(error)[:200]), None
        return "partial", "%s, %d test classes, %d frontend files" % (
            why, selection["test_classes"], selection["frontend_files"]), selection
    if by_path:
        return True, ("harness report(s) %s of %s reused: the tested tree is the shipped tree, or main moved without "
                      "touching the lane (tree %s); pretest is a smoke" % (" ".join(reused_paths), " ".join(names), tree[:12])), None
    if len(names) == 1:
        return True, "lone item %s ships its exact harness-tested tree %s; pretest is a smoke" % (names[0], tree[:12]), None
    return True, "tree %s covered by the PASS report(s) of %s; pretest is a smoke" % (tree[:12], " ".join(names)), None


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--worktree", type=Path, required=True)
    parser.add_argument("--items", type=Path, required=True)
    parser.add_argument("--main-ref", help="the ref the lane was rebased onto (enables the main-moved fast path)")
    parser.add_argument("--scope", help="the batch's pretest_scope.py JSON: enables the \"partial\" answer")
    args = parser.parse_args(argv)
    try:
        scope = None
        if args.scope is not None:
            scope = json.loads(args.scope) if args.scope.strip() else {}
        ok, reason, selection = decide(args.worktree, args.items, main_ref=args.main_ref, scope=scope)
    except Exception as error:  # fail closed: any doubt runs the pretest
        ok, reason, selection = False, "reuse check error: %s" % str(error)[:200], None
    print(reason)
    if ok == "partial":
        print(json.dumps(selection))
        return EXIT_PARTIAL
    return EXIT_REUSE if ok else EXIT_RUN


if __name__ == "__main__":
    sys.exit(main())
