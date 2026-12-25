#!/usr/bin/env python3
"""By day, run only the tests related to a change (PO decision record 2026-12-25 "daytime tests of the change").

One function, `select`, used by the lane harness (through pretest_scope.py's JSON), by hosta_test_run.py and by the ship
pretest (jt_hosta.py). It only narrows: pretest_scope.py's own keys stay what they were (the "wide" selection), and the
answer sits under the verdict's `related` key, so a reader that does not know it runs the wide set.

  Java      test classes changed or added; test classes that name a changed class; test classes that name a class which
            directly uses a changed class (one step, by source reference); test classes that read a changed source file by
            its name. Always: the architecture suite, the authorisation and route tests, the masked-session sweeps, the
            tests that boot an application context or walk the source tree, and for a migration the migration tests.
            Every module of the wide selection still compiles its tests.
  Frontend  `vitest related` over the changed files, plus the sweep, role, route and source-walking tests; the build and
            the type check stay whole.
  Wide      (fail closed) a changed build file, shared test fixture, resource, configuration property, deleted or renamed
            class that is still mentioned, generated code, a path no rule knows, any error here; the switch file
            $NEXUS_OPS_STATE/RELATED_TESTS_OFF (default ~/Codo/ops-scripts); and while the nightly full run on main is older
            than 48 hours or its last two finished runs were both not green (a missing answer is not green).
"""
from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pretest_scope  # noqa: E402

SWITCH_FILE = "RELATED_TESTS_OFF"
ARCHITECTURE = "architecture-tests"
INTEGRATION = "integration-tests"
NOT_UNIT_MODULES = (INTEGRATION, "worker")
# A module whose selection reaches this share of its test classes runs whole (a superset, and a shorter command).
WHOLE_MODULE_SHARE = 0.8
MAX_TEST_CLASSES, MAX_VITEST_FILES = 1500, 800

JAVA_RE = re.compile(r"ui2/([a-z0-9-]+)/src/(main|test|testFixtures)/java/(.+)\.java")
MIGRATION_RE = re.compile(r"ui2/.+/db/migration/[^/]+\.sql")
BUILD_FILE_RE = re.compile(
    r"(^|/)(build\.gradle[^/]*|settings\.gradle[^/]*|gradle\.properties|[^/]*\.lockfile|libs\.versions\.toml|"
    r"verification-metadata\.xml|gradle-wrapper\.[a-z]+|package[^/]*\.json|requirements[^/]*\.txt|pyproject\.toml|"
    r"tsconfig[^/]*\.json|vite\.config\.[a-z]+|vitest\.(config|workspace)[^/]*|Containerfile[^/]*|MODULE_MAP\.yaml)$")
CONFIG_PROPERTY_RE = re.compile(
    r"@ConfigurationProperties|@ConditionalOnProperty|@Value\s*\(|System\.(?:getenv|getProperty)\s*\(")
GENERATED_RE = re.compile(r"@Generated\b")

# "Authorisation and route tests" and "masked-session sweeps", by the class name or the service's security package.
ALWAYS_NAME_RE = re.compile(r"Authoriz|Authz|Rbac|Aiview|AiView|ReplayViewer|Mask|LeakAudit|LeakOracle|SecurityRoute|"
                            r"RouteGate|RouteRole|ModuleRoutes|RouteResolution|PermissionGate")
ALWAYS_PACKAGE = "/nexus/ui2/service/security/"
# Tests that see every class without naming it: a booted application context, or a walk over the source tree.
CONTEXT_RE = re.compile(r"@SpringBootTest|@WebMvcTest|@ContextConfiguration|@SpringJUnitConfig|"
                        r"AnnotationConfigApplicationContext|SpringApplication")
WALK_RE = re.compile(r"Files\.(?:walk|walkFileTree|list|find|newDirectoryStream)\b")
SOURCE_TREE_RE = re.compile(r'"src"|src/main|"\.java"')
MIGRATION_TEST_RE = re.compile(r"db/migration|Flyway")
MIGRATION_NAME_RE = re.compile(r"Migration|Schema|Flyway")

FRONTEND = "ui2/frontend/"
FRONTEND_DIRS = ("ui2/frontend/src/", "ui2/frontend/tests/", "ui2/frontend/e2e/")
FRONTEND_CODE_RE = re.compile(r"\.(?:tsx?|jsx?|mjs|cjs)$")
# What the pod accepts as a `vitest related` argument (hosta_test_run_remote.VITEST_RELATED_FILE is the same rule).
VITEST_ARG_RE = re.compile(r"(?:src|tests|e2e)/[A-Za-z0-9_./@-]{1,200}\.(?:tsx?|jsx?|mjs|cjs|css|json|svg)")
VITEST_TEST_RE = re.compile(r"(?:tests|src/product-modules/[a-z0-9-]+/tests)/.+\.test\.tsx?")
FRONTEND_TEST_DIR_RE = re.compile(r"ui2/frontend/(?:tests|src/product-modules/[a-z0-9-]+/tests)/")
FRONTEND_ALWAYS_NAME_RE = re.compile(r"mask|aiview|viewer|replay|role|rbac|permission|authoriz|authgate|route|nav|"
                                     r"module(?:fence|boundary|map)", re.I)
FRONTEND_WALK_RE = re.compile(r"\breaddirSync\b|\breaddir\s*\(|import\.meta\.glob")

NIGHTLY_WORKFLOW = "validation.yml"
NIGHTLY_JOB = "full-regression"      # the job that runs `tools/delivery/nightly_regression.py result`
NIGHTLY_EVENTS = ("schedule", "workflow_dispatch")
NIGHTLY_MAX_AGE_H = 48


class Wide(Exception):
    """The related selection cannot be trusted for this change: today's wide selection runs."""


# ---------------------------------------------------------------------------------------------- the two switches

def switch_path(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("NEXUS_OPS_STATE") or Path.home() / "Codo" / "ops-scripts") / SWITCH_FILE


def nightly_state(repo: Path, run=subprocess.run, now: dt.datetime | None = None) -> tuple[bool, str]:
    """(related selection allowed, one line naming the state). Allowed only when the newest finished nightly full run on
    main is at most 48 hours old and at least one of the last two finished runs was green. Any error, a missing run or a
    missing second run counts as not green."""
    now = now or dt.datetime.now(dt.timezone.utc)

    def gh(*argv):
        done = run(["gh", *argv], cwd=str(repo), capture_output=True, text=True, timeout=30, check=True)
        return json.loads(done.stdout)
    try:
        runs = []
        for event in NIGHTLY_EVENTS:
            runs += gh("run", "list", "--workflow", NIGHTLY_WORKFLOW, "--branch", "main", "--event", event,
                       "--status", "completed", "--limit", "5", "--json", "databaseId,createdAt")
        runs.sort(key=lambda r: r["createdAt"], reverse=True)
        finished = []                                       # (run id, started, green)
        for entry in runs:
            if len(finished) == 2:
                break
            jobs = gh("run", "view", str(entry["databaseId"]), "--json", "jobs")["jobs"]
            verdict = [j["conclusion"] for j in jobs if j["name"] == NIGHTLY_JOB]
            if not verdict or verdict[0] == "skipped":
                continue                                    # not a full run
            started = dt.datetime.fromisoformat(entry["createdAt"].replace("Z", "+00:00"))
            finished.append((entry["databaseId"], started, verdict[0] == "success"))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        return False, "nightly: unreadable (%s), counted as not green" % type(error).__name__
    if not finished:
        return False, "nightly: no finished full run on main, counted as not green"
    age_h = int((now - finished[0][1]).total_seconds() // 3600)
    colours = ", ".join("run %s %s" % (i, "green" if ok else "not green") for i, _, ok in finished)
    if len(finished) == 1:
        colours += ", no run before it (counted as not green)"
    if age_h > NIGHTLY_MAX_AGE_H:
        return False, "nightly: newest full run is %d h old (%s)" % (age_h, colours)
    if not any(ok for _, _, ok in finished):
        return False, "nightly: the last two full runs are not green (%s)" % colours
    return True, "nightly: %s; newest %d h old" % (colours, age_h)


# ---------------------------------------------------------------------------------------------- the change

def changed_statuses(repo: Path, base: str, head: str) -> dict[str, str]:
    """path -> A | M | D of base...head (a rename is a D and an A)."""
    done = subprocess.run(["git", "diff", "--name-status", "--no-renames", "-z", base + "..." + head], cwd=str(repo),
                          capture_output=True, text=True, timeout=120)
    if done.returncode != 0:
        raise Wide("git diff failed")
    fields = [f for f in done.stdout.split("\0") if f]
    return {path: status[0] for status, path in zip(fields[::2], fields[1::2])}


def property_lines_changed(repo: Path, base: str, head: str, paths: list[str]) -> str:
    """The first changed main source whose added or removed lines read a configuration property, else ""."""
    for path in paths:
        done = subprocess.run(["git", "diff", "-U0", "--no-renames", base + "..." + head, "--", path], cwd=str(repo),
                              capture_output=True, text=True, errors="replace", timeout=120)
        if done.returncode != 0:
            raise Wide("git diff failed")
        for line in done.stdout.splitlines():
            if line.startswith(("+", "-")) and not line.startswith(("+++", "---")) and CONFIG_PROPERTY_RE.search(line):
                return path
    return ""


class Sources:
    """Every Java source of the unit modules, comments removed: {path: (module, kind, fqn, text)}."""

    def __init__(self, repo: Path):
        self.files = {}
        for file in sorted(repo.glob("ui2/*/src/*/java/**/*.java")):
            path = file.relative_to(repo).as_posix()
            match = JAVA_RE.fullmatch(path)
            if match:
                self.files[path] = (match.group(1), match.group(2), match.group(3).replace("/", "."),
                                    pretest_scope._java_source(file))

    def is_test(self, path: str) -> bool:
        """A runnable test class: in a test tree, with a test annotation, not abstract."""
        _module, kind, fqn, text = self.files[path]
        simple = fqn.rpartition(".")[2]
        return kind == "test" and bool(pretest_scope.TEST_ANNOTATION.search(text)) \
            and not re.search(r"\babstract\s+(?:static\s+)?class\s+%s\b" % re.escape(simple), text)

    def naming(self, targets: set[str]) -> set[str]:
        """The paths whose source uses one of the `targets` (qualified class names)."""
        by_simple: dict[str, list[str]] = {}
        for target in targets:
            by_simple.setdefault(target.rpartition(".")[2], []).append(target)
        if not by_simple:
            return set()
        wanted = re.compile(r"\b(%s)\b" % "|".join(sorted(map(re.escape, by_simple), key=len, reverse=True)))
        found = set()
        for path, (_module, _kind, fqn, text) in self.files.items():
            package = fqn.rpartition(".")[0]
            for simple in set(wanted.findall(text)):
                if any(t != fqn and pretest_scope._names(text, package, t) for t in by_simple[simple]):
                    found.add(path)
                    break
        return found


def literal_readers(files: dict[str, str], names: set[str]) -> set[str]:
    """The keys of `files` (key -> text) whose text names one of `names` (file names) inside a path or a string."""
    if not names:
        return set()
    wanted = re.compile(r"""["'`/](?:%s)["'`?]""" % "|".join(map(re.escape, sorted(names))))
    return {key for key, text in files.items() if wanted.search(text)}


# ---------------------------------------------------------------------------------------------- the selection

def classify(statuses: dict[str, str], repo: Path, module_map, sources: Sources, base: str, head: str) -> dict:
    """The changed paths by kind; raises Wide for a change the selection cannot follow."""
    out = {"main": [], "test": [], "frontend": [], "migration": False, "project": False, "literal": set(),
           "compile_integration": False}
    for path, status in sorted(statuses.items()):
        if pretest_scope.is_docs(path):
            continue
        name = path.rsplit("/", 1)[-1]
        if BUILD_FILE_RE.search(path):
            raise Wide("changed build file: %s" % path)
        if "/generated/" in path:
            raise Wide("generated code: %s" % path)
        if MIGRATION_RE.fullmatch(path):
            out["migration"] = True
            out["literal"].add(name)
            continue
        java = JAVA_RE.fullmatch(path)
        if java:
            module, kind = java.group(1), java.group(2)
            if module == "test-support" or kind == "testFixtures":
                raise Wide("changed shared test fixture: %s" % path)
            if module == INTEGRATION:
                out["compile_integration"] = True
                continue
            if status == "D":
                simple = name[:-len(".java")]
                used = next((p for p, f in sources.files.items() if re.search(r"\b%s\b" % re.escape(simple), f[3])), None)
                if used:
                    raise Wide("deleted or renamed class still mentioned: %s (in %s)" % (simple, used))
                continue
            if path not in sources.files:
                raise Wide("changed source cannot be read: %s" % path)
            if GENERATED_RE.search(sources.files[path][3]):
                raise Wide("generated code: %s" % path)
            if kind == "test" and status != "A" and not pretest_scope.TEST_ANNOTATION.search(sources.files[path][3]):
                raise Wide("changed shared test fixture: %s" % path)
            out[kind].append(path)
            out["literal"].add(name)
            continue
        if path.startswith(FRONTEND):
            if not path.startswith(FRONTEND_DIRS):
                raise Wide("changed build file: %s" % path)
            if FRONTEND_TEST_DIR_RE.match(path) and status != "A" and not re.search(r"\.test\.tsx?$", path):
                raise Wide("changed shared test fixture: %s" % path)
            out["frontend"].append((path[len(FRONTEND):], status))
            continue
        kind = module_map.test_scope_of(path)
        if kind is not None:            # project/, tools/, the architecture and integration test modules
            if kind == "bookkeeping" and path.startswith(pretest_scope.PROJECT_PLAN_READER_PREFIX):
                out["project"] = True
            if kind == "compile":
                out["compile_integration"] = True
            if path.startswith("ui2/") and "/src/test/resources/" in path:
                raise Wide("changed resource read by name: %s" % path)
            out["literal"].add(name)
            continue
        if path.startswith("ui2/") and "/resources/" in path:
            raise Wide("changed resource read by name: %s" % path)
        raise Wide("path no related rule knows: %s" % path)
    changed_property = property_lines_changed(repo, base, head, out["main"])
    if changed_property:
        raise Wide("changed configuration property: %s" % changed_property)
    return out


def java_selection(change: dict, sources: Sources) -> set[str]:
    """The test class paths related to the change, the always-run ones included."""
    changed_classes = {sources.files[p][2] for p in change["main"]}
    helpers = {sources.files[p][2] for p in change["test"] if not sources.is_test(p)}
    # One step: main classes and test helpers that directly use a changed class.
    users = {sources.files[p][2] for p in sources.naming(changed_classes) if not sources.is_test(p)}
    targets = changed_classes | helpers | users
    selected = {p for p in sources.naming(targets) if sources.is_test(p)}
    selected |= {p for p in change["test"] if sources.is_test(p)}
    tests = {p: f[3] for p, f in sources.files.items() if sources.is_test(p)}
    selected |= literal_readers(tests, change["literal"])
    for path, text in tests.items():
        name = sources.files[path][2].rpartition(".")[2]
        if (ALWAYS_NAME_RE.search(name) or ALWAYS_PACKAGE in path or CONTEXT_RE.search(text)
                or (WALK_RE.search(text) and SOURCE_TREE_RE.search(text))):
            selected.add(path)
        if change["migration"] and (MIGRATION_NAME_RE.search(name) or MIGRATION_TEST_RE.search(text)):
            selected.add(path)
        if change["project"] and name == "ProjectPlanReaderTest":
            selected.add(path)
    return selected


def java_plan(change: dict, sources: Sources, wide: dict, modules: list[str]) -> dict:
    """{"tasks", "test_filters", "compile", "test_classes"} for the pod. It only narrows: no module runs that the wide
    selection would leave out (a frontend-only change keeps the architecture suite alone); on a project/ change service
    is allowed too, because the wide run holds its whole suite for ProjectPlanReaderTest."""
    if wide.get("scope") == "scoped":
        compiled = {t.split(":")[1] for t in wide.get("gradle_tasks") or []}
    else:
        compiled = set(modules)
    allowed = compiled | ({"service"} if change["project"] else set())
    selected: dict[str, list[str]] = {}
    for path in sorted(java_selection(change, sources)):
        module, _kind, fqn, text = sources.files[path]
        if module in modules and module in allowed and module not in NOT_UNIT_MODULES:
            selected.setdefault(module, []).append(fqn + ("$*" if "@Nested" in text else ""))
    compiled = (compiled | set(selected)) & set(modules)
    compiled -= set(NOT_UNIT_MODULES) | {ARCHITECTURE}
    if change["compile_integration"] and INTEGRATION in modules:
        compiled.add(INTEGRATION)
    totals: dict[str, int] = {}
    for path, entry in sources.files.items():
        if sources.is_test(path):
            totals[entry[0]] = totals.get(entry[0], 0) + 1
    tasks, filters, count = [], {}, 0
    for module in modules:
        if module == ARCHITECTURE:
            tasks.append(":%s:test" % module)
            continue
        names = selected.get(module)
        if not names:
            continue
        tasks.append(":%s:test" % module)
        count += len(names)
        if len(names) < WHOLE_MODULE_SHARE * totals[module]:
            filters[":%s:test" % module] = [n for name in names
                                             for n in ([name[:-2], name] if name.endswith("$*") else [name])]
    if sum(map(len, filters.values())) > MAX_TEST_CLASSES:
        raise Wide("the related selection has more than %d test classes" % MAX_TEST_CLASSES)
    if not tasks:
        raise Wide("no architecture-tests module")
    return {"tasks": tasks, "test_filters": filters, "test_classes": count,
            "compile": [":%s:testClasses" % m for m in modules if m in compiled]}


def vitest_selection(change: dict, repo: Path) -> list[str]:
    """The `vitest related` arguments (ui2/frontend relative): the changed files and the tests that always run."""
    front = repo / FRONTEND.rstrip("/")
    tests = {}
    for pattern in ("tests/**/*.test.ts*", "src/product-modules/*/tests/**/*.test.ts*"):
        for file in front.glob(pattern):
            relative = file.relative_to(front).as_posix()
            if VITEST_TEST_RE.fullmatch(relative):
                tests[relative] = file.read_text(encoding="utf-8", errors="replace")
    always = {path for path, text in tests.items()
              if FRONTEND_ALWAYS_NAME_RE.search(path.rsplit("/", 1)[1].split(".")[0]) or FRONTEND_WALK_RE.search(text)}
    selected = set(always)
    code_names, other_names = set(), set()
    for relative, status in change["frontend"]:
        name = relative.rsplit("/", 1)[1]
        stem = name.split(".")[0]
        if FRONTEND_CODE_RE.search(name):
            code_names |= {name, stem} if stem != "index" else {name}
        else:
            other_names.add(name)
        if status == "D":
            if stem == "index":
                raise Wide("deleted or renamed file cannot be followed: ui2/frontend/%s" % relative)
            imported = re.compile(r"""(?:from\s*|import\s*\(\s*|import\s+)['"][^'"]*/%s(?:\.[jt]sx?)?['"]""" % re.escape(stem))
            for file in front.glob("src/**/*.[jt]s*"):
                if imported.search(file.read_text(encoding="utf-8", errors="replace")):
                    raise Wide("deleted or renamed file still imported: ui2/frontend/%s" % relative)
            continue
        if not VITEST_ARG_RE.fullmatch(relative):
            raise Wide("changed resource read by name: ui2/frontend/%s" % relative)
        selected.add(relative)
    named = literal_readers(tests, other_names)
    if named:
        raise Wide("changed resource read by name (%s)" % sorted(named)[0])
    reads = {path: text for path, text in tests.items() if "readFileSync" in text or "?raw" in text}
    selected |= literal_readers(reads, code_names)
    if len(selected) > MAX_VITEST_FILES:
        raise Wide("the related selection has more than %d frontend files" % MAX_VITEST_FILES)
    if not selected:
        raise Wide("no frontend test to run")
    return sorted(selected)


def select_paths(wide: dict, repo: Path, base: str, head: str = "HEAD") -> dict:
    """The related selection of base...head, or raises Wide. No switch and no nightly rule here (`select` has them)."""
    statuses = changed_statuses(repo, base, head)
    if not statuses:
        raise Wide("no changed paths")
    modules = pretest_scope.modules_of(repo)
    module_map = pretest_scope.load_module_map(repo)
    sources = Sources(repo)
    change = classify(statuses, repo, module_map, sources, base, head)
    result = java_plan(change, sources, wide, modules)
    result["vitest_related"] = vitest_selection(change, repo) if wide.get("frontend") else []
    return result


def select(wide: dict, repo: Path, base: str, head: str = "HEAD", run=subprocess.run, now=None, env=None) -> dict:
    """The `related` entry of a pretest_scope verdict `wide`: {"on": True, "why", "nightly", "tasks", "test_filters",
    "compile", "test_classes", "vitest_related"} or {"on": False, "why", "nightly"} (run the wide set). Never raises."""
    nightly = "nightly: not asked"
    try:
        if switch_path(env).exists():
            return {"on": False, "why": "switched off by %s" % SWITCH_FILE, "nightly": nightly}
        green, nightly = nightly_state(repo, run, now)
        if not green:
            return {"on": False, "why": nightly, "nightly": nightly}
        found = select_paths(wide, Path(repo), base, head)
    except Wide as reason:
        return {"on": False, "why": str(reason)[:200], "nightly": nightly}
    except Exception as error:  # fail closed: any doubt runs the wide set
        return {"on": False, "why": "selection error: %s %s" % (type(error).__name__, str(error)[:120]), "nightly": nightly}
    why = "related: %d Java test class(es) in %d task(s), %d frontend file(s)" % (
        found["test_classes"], len(found["tasks"]), len(found["vitest_related"]))
    return {"on": True, "why": why, "nightly": nightly, **found}
