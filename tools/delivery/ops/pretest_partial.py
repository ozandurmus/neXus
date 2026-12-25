#!/usr/bin/env python3
"""The narrow selection of a "partial" ship pretest (PO 2026-12-25; pretest_reuse.py decides, jt_hosta.py runs it).

"Partial" is the answer when every item of the batch passed its check and the only reasons against reusing the report are
that shared paths moved or that both sides changed the same files. Then the merged tree runs, instead of the whole
selection again:

  compile    `testClasses` of every module the selection compiles today (a semantic conflict shows there);
  classes    the Java test classes the batch or main changed since the reported base, the test classes named after a
             class both sides changed, and ProjectPlanReaderTest when the batch changed project/;
  always     the whole architecture suite;
  frontend   the type check when frontend files are on either side; the vitest files the batch or main changed, and those
             named after a source file both sides changed.

A build file, a lock file, a Flyway migration, package.json, checks.yaml or a ui2/ path the module map does not know is
never partial (`hard_path`): the full run stays. Integration test classes are compiled, not run: the pretest never ran
them (the ship's integration step does).
"""
from __future__ import annotations

import re
from pathlib import Path

# Above these the selection is no longer narrow: the full run (fail closed; also bounds the one command line to HOST-A).
MAX_TEST_CLASSES = 150
MAX_VITEST_FILES = 150

ARCHITECTURE = "architecture-tests"
INTEGRATION = "integration-tests"
CHECK_MANIFEST = "tools/delivery/checks.yaml"
LOCK_RE = re.compile(r"(\.lockfile|(^|/)(libs\.versions\.toml|verification-metadata\.xml|gradle-wrapper\.properties))$")
JAVA_TEST_RE = re.compile(r"ui2/([a-z0-9-]+)/src/test/java/(com/securityexpert/[A-Za-z0-9_/]+)\.java")
JAVA_SOURCE_RE = re.compile(r"ui2/[a-z0-9-]+/src/(?:main|test|testFixtures)/java/(?:[A-Za-z0-9_]+/)*([A-Za-z0-9_]+)\.java")
VITEST_RE = re.compile(r"ui2/frontend/((?:tests|src/product-modules/[a-z0-9-]+/tests)/[A-Za-z0-9_./-]+\.test\.tsx?)")
FRONTEND_SOURCE_RE = re.compile(r"ui2/frontend/src/(?:[^/]+/)*([A-Za-z0-9_-]+)(?:\.[A-Za-z0-9_-]+)*\.tsx?")
PROJECT_PLAN_READER = ("service", "com.securityexpert.nexus.ui2.service.projectplan.ProjectPlanReaderTest")


class NotPartial(Exception):
    """This movement cannot be covered by a narrow selection: the caller runs the full pretest."""


def hard_path(path: str, module_map, build_file_re, migration_re) -> bool:
    """A moved path that keeps the full run."""
    if build_file_re.search(path) or migration_re.search(path) or LOCK_RE.search(path) or path == CHECK_MANIFEST:
        return True
    if not path.startswith("ui2/"):
        return False
    return module_map.test_scope_of(path) is None and module_map.rule_for(path) is None


def runnable_test(file: Path, simple: str, scope_module) -> bool:
    """Whether `--tests <class>` finds a test in this file: not a helper and not an abstract base (Gradle fails a task
    whose filter matches nothing)."""
    source = scope_module._java_source(file)
    return bool(scope_module.TEST_ANNOTATION.search(source)) \
        and not re.search(r"\babstract\s+(?:static\s+)?class\s+%s\b" % re.escape(simple), source)


def build(worktree: Path, scope: dict, batch: set, main: set, both: set, scope_module) -> dict:
    """The selection for the merged tree at `worktree`. `scope` is the pretest_scope.py verdict of the batch (what would
    run today), `batch` and `main` the paths each side changed since the reported base, `both` those changed by both."""
    modules = scope_module.modules_of(worktree)
    if ARCHITECTURE not in modules:
        raise NotPartial("no architecture-tests module")
    either = batch | main
    if scope.get("scope") == "scoped":
        compiled = {task.split(":")[1] for key in ("gradle_tasks", "compile_tasks") for task in scope.get(key) or []}
    else:
        compiled = set(modules) - {INTEGRATION}
    classes: dict[str, set] = {}

    def add(module: str, file: Path, relative: str) -> None:
        if module not in modules or module == ARCHITECTURE:
            return                                   # the architecture suite runs whole
        if module == INTEGRATION:
            compiled.add(module)
            return
        if not file.is_file():
            return                                   # deleted or renamed away
        fqn = relative.replace("/", ".")
        if runnable_test(file, fqn.rpartition(".")[2], scope_module):
            classes.setdefault(module, set()).add(fqn)

    for path in either:
        match = JAVA_TEST_RE.fullmatch(path)
        if match:
            add(match.group(1), worktree / path, match.group(2))
        elif path.startswith("ui2/%s/" % INTEGRATION):
            compiled.add(INTEGRATION)
    names = {match.group(1) for match in (JAVA_SOURCE_RE.fullmatch(p) for p in both) if match}
    if names:
        named = re.compile(r"(?:%s)(?:[A-Z0-9]\w*)?(?:Test|Tests)" % "|".join(map(re.escape, sorted(names))))
        for file in sorted(worktree.glob("ui2/*/src/test/java/**/*.java")):
            match = JAVA_TEST_RE.fullmatch(file.relative_to(worktree).as_posix())
            if match and named.fullmatch(file.stem):
                add(match.group(1), file, match.group(2))
    if any(p.startswith(scope_module.PROJECT_PLAN_READER_PREFIX) for p in batch):
        module, fqn = PROJECT_PLAN_READER
        relative = fqn.replace(".", "/")
        add(module, worktree / "ui2" / module / "src/test/java" / (relative + ".java"), relative)

    frontend = any(p.startswith("ui2/frontend/") for p in either)
    vitest = {match.group(1) for match in (VITEST_RE.fullmatch(p) for p in either) if match}
    stems = {match.group(1) for match in (FRONTEND_SOURCE_RE.fullmatch(p) for p in both) if match}
    if stems:
        for pattern in ("tests/**/*.test.ts*", "src/product-modules/*/tests/**/*.test.ts*"):
            for file in (worktree / "ui2" / "frontend").glob(pattern):
                if file.name.split(".")[0] in stems:
                    vitest.add(file.relative_to(worktree / "ui2" / "frontend").as_posix())
    vitest = sorted(f for f in vitest if ".." not in f and (worktree / "ui2" / "frontend" / f).is_file())

    filters = {":%s:test" % module: sorted(classes[module]) for module in modules if module in classes}
    count = sum(len(v) for v in filters.values())
    if count > MAX_TEST_CLASSES or len(vitest) > MAX_VITEST_FILES:
        raise NotPartial("%d test classes and %d frontend files are not a narrow selection" % (count, len(vitest)))
    compile_tasks = [":%s:testClasses" % m for m in modules if m in compiled]
    tasks = list(filters) + [":%s:test" % ARCHITECTURE]
    return {"scope": "partial", "compile": compile_tasks, "gradle_tasks": tasks, "test_filters": filters,
            "frontend": frontend, "tsc": frontend, "vitest_files": vitest,
            "test_classes": count, "frontend_files": len(vitest)}
