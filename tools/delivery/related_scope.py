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
            A changed class under ui2/test-support (compiled into every module's test sources): the test classes of every
            module that reach it by name, over test-support classes and test sources; integration-tests compiles.
            A changed class in a module's test sources (a helper, a fixture, a base class, a test other tests use): the
            same walk, over the test sources that can see it: its own module, and a module whose build file compiles that
            directory. A .md file under ui2/test-support adds only the tests that name it.
  Frontend  the test files that reach a changed file over imports without passing through the shell and route table
            (SHELL_FILES; G2858), plus the sweep, role, route, shell and source-walking tests, run as plain files. Where
            that walk cannot answer: `vitest related` over the changed files. The build and the type check stay whole.
  Wide      (fail closed) a changed build file, shared test fixture (testFixtures; a helper in test-support or a
            module's test sources that is deleted or renamed, package-level, named in a string or a service file, named by
            no test, or reaching more than MAX_TEST_CLASSES tests; non-Java under test-support except .md), resource,
            configuration property, deleted or renamed class that is still mentioned, generated code, a path no rule
            knows, any error here; the switch file
            $NEXUS_OPS_STATE/RELATED_TESTS_OFF (default ~/Codo/ops-scripts); and while the nightly full run on main is older
            than 48 hours or its last two finished runs were both not green (a missing answer is not green).
            Not wide: an added or modified architecture-tests test resource that no non-test Java source outside it names.
"""
from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import posixpath
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pretest_scope  # noqa: E402

SWITCH_FILE = "RELATED_TESTS_OFF"
ARCHITECTURE = "architecture-tests"
ARCHITECTURE_RESOURCES = "ui2/%s/src/test/resources/" % ARCHITECTURE
INTEGRATION = "integration-tests"
NOT_UNIT_MODULES = (INTEGRATION, "worker")
# A module whose selection reaches this share of its test classes runs whole (a superset, and a shorter command).
WHOLE_MODULE_SHARE = 0.8
MAX_TEST_CLASSES, MAX_VITEST_FILES = 1500, 800

JAVA_RE = re.compile(r"ui2/([a-z0-9-]+)/src/(main|test|testFixtures)/java/(.+)\.java")
MIGRATION_RE = re.compile(r"ui2/.+/db/migration/[^/]+\.sql")
# ui2/build.gradle.kts adds this one directory to the test source set of every Java module (TestSupportIsTestOnlyFenceTest).
SUPPORT = "test-support"
SUPPORT_RE = re.compile(r"ui2/test-support/java/(.+)\.java")
# A class named in a string or a service file is loaded without a source reference: the walk by name cannot see it.
SUPPORT_BY_TEXT_RE = re.compile(r"""["'][^"'\n]*nexus[./]ui2[./]testsupport""")
SUPPORT_PACKAGE = "nexus.ui2.testsupport"
SERVICE_FILE_GLOBS = ("ui2/*/src/*/resources/META-INF/services/*", "ui2/*/src/*/resources/junit-platform.properties")
# A module build file that compiles another module's test directory (worker-devices and worker-operations take files of
# ui2/worker/src/test/java), with the block that names the files.
BORROWED_TESTS_RE = re.compile(r"""(?<![\w-])([a-z0-9-]+)/src/test\b[^"'\n]*["']\s*\)?(?:\s*\{([^{}]*)\})?""")
STRING_RE = re.compile(r'''"(?:\\.|[^"\\\n])*"''')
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
# What the pod accepts as a plain test file (hosta_test_run_remote.VITEST_FILE is the same rule).
VITEST_PLAIN_RE = re.compile(r"(?:tests|src/product-modules/[a-z0-9-]+/tests)/[A-Za-z0-9_./-]{1,200}\.test\.tsx?")
FRONTEND_TEST_DIR_RE = re.compile(r"ui2/frontend/(?:tests|src/product-modules/[a-z0-9-]+/tests)/")
FRONTEND_ALWAYS_NAME_RE = re.compile(r"mask|aiview|viewer|replay|role|rbac|permission|authoriz|authgate|route|nav|"
                                     r"module(?:fence|boundary|map)", re.I)
FRONTEND_WALK_RE = re.compile(r"\breaddirSync\b|\breaddir\s*\(|import\.meta\.glob")

# The import walk (G2858; measured in PO_DECISION_RECORD_2026_12_25_DAYTIME_TESTS_OF_THE_CHANGE.md, "Evidence").
# Paths are ui2/frontend relative. The walk does not pass through a shell file: every test that renders the application
# would count for every screen.
SHELL_FILES = {
    "src/main.tsx": "the bundle entry: it mounts the whole application",
    "src/App.tsx": "the route table: it imports every screen and preview",
}
# A re-export file that most tests import is followed by name, not stopped: an importer reaches only the files whose
# export names it mentions.
NAMED_BARRELS = {
    "src/auth/adminApi.ts": "re-exports every module's API client; a test of one screen would reach all of them",
}
SETUP_FILES = ("tests/setup.ts",)     # vite.config.ts setupFiles: every test loads it
WALKED_DIRS = ("src/", "tests/", "e2e/")
CODE_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
STATEMENT_RE = re.compile(r"""(?:^|;)[ \t]*(import|export)\b([^;'"]*?)\bfrom\s*["']([^"'\n]+)["']""", re.M)
SIDE_IMPORT_RE = re.compile(r"""(?:^|;)[ \t]*import\s*["']([^"'\n]+)["']""", re.M)
CALL_IMPORT_RE = re.compile(r"""(?<![\w$])(typeof\s+)?(import|require|vi\.(?:mock|doMock|importActual|importMock))"""
                            r"""\s*(?:<(?:[^;()<>]|\([^()\n]*\)|<[^<>]*>)*>)?\(\s*["'`]([^"'`$\n]+)["'`]""")
URL_IMPORT_RE = re.compile(r"""\bnew\s+URL\(\s*["']([^"'\n]+)["']\s*,\s*import\.meta\.url""")
# No blank before the bracket: screen text such as "the last import (left out)" is not a call.
VARIABLE_IMPORT_RE = re.compile(r"""(?<![\w$.])import\(\s*(?:(?!["'`\s])|`[^`]*\$\{)""")
GLOB_RE = re.compile(r"\bimport\.meta\.glob")
COMMENT_RE = re.compile(r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*.*?\*/""", re.S)
IDENTIFIER_RE = re.compile(r"[A-Za-z_$][\w$]*")

NIGHTLY_WORKFLOW = "validation.yml"
NIGHTLY_JOB = "full-regression"      # the job that runs `tools/delivery/nightly_regression.py result`
NIGHTLY_EVENTS = ("schedule", "workflow_dispatch")
NIGHTLY_MAX_AGE_H = 48


class Wide(Exception):
    """The related selection cannot be trusted for this change: today's wide selection runs."""


class GiveUp(Exception):
    """The import walk cannot answer for this change: `vitest related` over the changed files, as before G2858."""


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
    """Every Java source of the unit modules and of test-support (kind "support"), comments removed:
    {path: (module, kind, fqn, text)}."""

    def __init__(self, repo: Path):
        self.files = {}
        self.borrowed = borrowed_tests(repo)
        for file in sorted(repo.glob("ui2/*/src/*/java/**/*.java")):
            path = file.relative_to(repo).as_posix()
            match = JAVA_RE.fullmatch(path)
            if match:
                self.files[path] = (match.group(1), match.group(2), match.group(3).replace("/", "."),
                                    pretest_scope._java_source(file))
        for file in sorted(repo.glob("ui2/%s/java/**/*.java" % SUPPORT)):
            path = file.relative_to(repo).as_posix()
            self.files[path] = (SUPPORT, "support", SUPPORT_RE.fullmatch(path).group(1).replace("/", "."),
                                pretest_scope._java_source(file))

    def compilers(self, path: str) -> set[str]:
        """The modules whose test or main sources hold `path`: its own, and for a test source a module that borrows it."""
        module, kind = self.files[path][:2]
        if kind != "test":
            return {module}
        return {module} | {borrower for owner, endings, borrower in self.borrowed
                           if owner == module and (endings is None or path.endswith(endings))}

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


def borrowed_tests(repo: Path) -> list[tuple[str, tuple | None, str]]:
    """(owner module, path endings, borrowing module) for each test directory a module build file takes from another
    module. Endings None: the whole directory (also for a block this reader does not know)."""
    found = []
    for build in sorted(repo.glob("ui2/*/build.gradle.kts")):
        borrower = build.parent.name
        for owner, block in BORROWED_TESTS_RE.findall(pretest_scope._java_source(build)):
            if owner == borrower:
                continue
            names = re.findall(r'"([^"]*)"', block)
            known = "include(" in block and "exclude" not in block and names \
                and all(re.fullmatch(r"\*\*/[^*?{]+\.java", name) for name in names)
            found.append((owner, tuple(name[2:] for name in names) if known else None, borrower))
    return found


def literal_readers(files: dict[str, str], names: set[str]) -> set[str]:
    """The keys of `files` (key -> text) whose text names one of `names` (file names) inside a path or a string."""
    if not names:
        return set()
    wanted = re.compile(r"""["'`/](?:%s)["'`?]""" % "|".join(map(re.escape, sorted(names))))
    return {key for key, text in files.items() if wanted.search(text)}


# ---------------------------------------------------------------------------------------------- the frontend import walk

def _code_only(text: str) -> str:
    """`text` without comments; strings stay."""
    return COMMENT_RE.sub(lambda m: m.group(1) or " ", text)


def _top_level(text: str) -> str:
    """The rest of one declaration with everything inside brackets and strings left out."""
    out, depth = [], 0
    for ch in re.sub(r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""", '""', text[:20000]):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                break
        elif depth == 0:
            if ch == ";" or (ch == "\n" and not "".join(out).rstrip().endswith(",")):
                break
            out.append(ch)
    return "".join(out)


class ImportWalk:
    """Who imports what under ui2/frontend, read lazily; `deps` is the set of files a file leads to."""

    def __init__(self, front: Path):
        self.front = front
        self._texts: dict[str, str] = {}
        self._deps: dict[str, set[str]] = {}
        self._barrels: dict[str, tuple | None] = {}

    def text(self, path: str) -> str:
        if path not in self._texts:
            self._texts[path] = (self.front / path).read_text(encoding="utf-8", errors="replace")
        return self._texts[path]

    def resolve(self, importer: str, spec: str) -> str | None:
        """The file a relative or root specifier names (query dropped, so `?raw` counts), "" for a package, None when
        no such file exists."""
        clean = spec.split("?")[0].split("#")[0]
        if not clean.startswith((".", "/")):
            return ""
        base = posixpath.normpath(clean.lstrip("/") if clean.startswith("/")
                                  else posixpath.join(posixpath.dirname(importer), clean))
        candidates = [base] + [base + s for s in CODE_SUFFIXES + (".d.ts",)] + [base + "/index" + s for s in CODE_SUFFIXES]
        if base.endswith((".js", ".jsx")):
            candidates += [base.rsplit(".", 1)[0] + s for s in (".ts", ".tsx")]
        return next((c for c in candidates if (self.front / c).is_file()), None)

    def imports(self, path: str) -> list[tuple[str, str, str]]:
        """(kind, clause, target) of every value import of `path`; kind is import, export, side, dynamic or mock."""
        text = self.text(path)
        found = []
        for keyword, clause, spec in STATEMENT_RE.findall(text):
            if not re.match(r"\s*type(?:\s+[\w$*{]|\s*[{*])", clause):     # `import type` never runs
                found.append((keyword, clause, spec))
        found += [("side", "", spec) for spec in SIDE_IMPORT_RE.findall(text)]
        for typed, call, spec in CALL_IMPORT_RE.findall(text):
            if not typed:
                found.append(("dynamic" if call in ("import", "require") else "mock", "", spec))
        out = []
        for kind, clause, spec in found:
            target = self.resolve(path, spec)
            if target is None:
                raise GiveUp("unresolved import %s in %s" % (spec[:80], path))
            if target:
                out.append((kind, clause, target))
        out += [("dynamic", "", t) for t in (self.resolve(path, s) for s in URL_IMPORT_RE.findall(text)) if t]
        return out

    def exports(self, path: str, seen: frozenset = frozenset()) -> tuple[set, set, bool]:
        """(value names, type names, opaque) that `path` exports; opaque = a form this reader does not know."""
        code = _code_only(self.text(path))
        values, types, opaque = set(), set(), False
        for start in re.finditer(r"(?:^|;)[ \t]*export\b", code, re.M):
            rest = code[start.end():]
            listed = re.match(r"\s*(type\s+)?\{([^}]*)\}", rest)
            star = re.match(r"""\s*(?:type\s+)?\*\s*from\s*["']([^"']+)["']""", rest)
            declared = re.match(r"\s+(?:declare\s+)?(?:(?:async\s+)?function\b\s*\*?|(?:abstract\s+)?class\s|"
                                r"(?:const\s+)?enum\s|((?:const|let|var)\s))\s*([\w$]+)", rest)
            typed = re.match(r"\s+(?:declare\s+)?(?:type|interface)\s+([\w$]+)", rest)
            spaced = re.match(r"\s*\*\s*as\s+([\w$]+)\s+from\b", rest)
            if listed:
                for item in filter(None, (i.strip() for i in listed.group(2).split(","))):
                    kind = types if listed.group(1) or item.startswith("type ") else values
                    kind.add(item.split()[-1])
            elif star:
                target = self.resolve(path, star.group(1))
                if not target or target in seen:
                    opaque = opaque or not target
                    continue
                more = self.exports(target, seen | {path})
                values, types, opaque = values | more[0], types | more[1], opaque or more[2]
            elif declared:
                values.add(declared.group(2))
                if declared.group(1):                   # `export const a = 1, b = 2`
                    values.update(re.findall(r",\s*([\w$]+)\s*(?::[^=,]*)?=(?!>)", _top_level(rest[declared.end():])))
            elif typed:
                types.add(typed.group(1))
            elif spaced:
                values.add(spaced.group(1))
            elif not re.match(r"\s+default\b", rest):
                opaque = True
        return values, types, opaque

    def barrel(self, path: str) -> tuple | None:
        """For a file of re-exports alone: (targets, {value name: targets}, type names, opaque targets); else None."""
        if path not in self._barrels:
            statement = re.compile(r"""export\s+(type\s+)?(\*|\{[^}]*\})\s*from\s*["']([^"']+)["']\s*;?""")
            code = _code_only(self.text(path))
            if statement.sub("", code).strip():
                self._barrels[path] = None
                return None
            targets, owners, types, opaque = set(), {}, set(), set()
            for type_only, what, spec in statement.findall(code):
                target = self.resolve(path, spec)
                if not target:
                    raise GiveUp("unresolved import %s in %s" % (spec[:80], path))
                targets.add(target)
                if what == "*":
                    values, more_types, unknown = self.exports(target)
                    if unknown:
                        opaque.add(target)
                else:
                    items = [i.strip() for i in what[1:-1].split(",") if i.strip()]
                    values = {i.split()[-1] for i in items if not i.startswith("type ")}
                    more_types = {i.split()[-1] for i in items if i.startswith("type ")}
                if type_only:
                    values, more_types = set(), more_types | values
                types |= more_types
                for name in values:
                    owners.setdefault(name, set()).add(target)
            self._barrels[path] = (targets, owners, types, opaque)
        return self._barrels[path]

    def by_name(self, barrel: str, importer: str, kind: str, clause: str) -> set[str]:
        """What `importer` reaches through a named barrel: the targets whose export names it mentions, all of them when
        it can use a name without writing it."""
        parts = self.barrel(barrel)
        if parts is None:
            return {barrel}
        targets, owners, types, opaque = parts
        everything = targets | {barrel}
        if kind in ("export", "side", "dynamic"):
            return everything
        code = _code_only(self.text(importer))
        space = re.search(r"\*\s*as\s+([\w$]+)", clause)
        if space and re.search(r"(?<![\w$.])%s\s*\[|Object\.\w+\(\s*%s\b" % ((re.escape(space.group(1)),) * 2), code):
            return everything
        listed = re.search(r"\{([^}]*)\}", clause)
        for item in filter(None, (i.strip() for i in (listed.group(1) if listed else "").split(","))):
            if not item.startswith("type ") and item.split()[0] not in owners and item.split()[0] not in types:
                return everything
        if kind == "import" and re.match(r"\s*[\w$]+\s*(?:,|$)", clause):      # a default import: nothing to follow
            return everything
        mentioned = set(IDENTIFIER_RE.findall(code))
        return {barrel} | opaque | {t for name in mentioned & set(owners) for t in owners[name]}

    def deps(self, path: str) -> set[str]:
        if path not in self._deps:
            found: set[str] = set()
            barrel = path in NAMED_BARRELS and self.barrel(path) is not None     # its importers lead past it
            if not barrel and path not in SHELL_FILES and path.startswith(WALKED_DIRS) and path.endswith(CODE_SUFFIXES):
                code = _code_only(self.text(path))
                if VARIABLE_IMPORT_RE.search(code):
                    raise GiveUp("an import of a computed name in %s" % path)
                if GLOB_RE.search(code) and not re.search(r"\.test\.tsx?$", path):   # such a test always runs
                    raise GiveUp("import.meta.glob in %s" % path)
                for kind, clause, target in self.imports(path):
                    found |= self.by_name(target, path, kind, clause) if target in NAMED_BARRELS else {target}
            self._deps[path] = found
        return self._deps[path]

    def reaching(self, roots, targets: set[str]) -> set[str]:
        """The `roots` that are, or lead to, one of `targets`."""
        seen, todo, back = set(roots), list(roots), {}
        while todo:
            path = todo.pop()
            for dep in self.deps(path):
                back.setdefault(dep, set()).add(path)
                if dep not in seen:
                    seen.add(dep)
                    todo.append(dep)
        found = set(targets) & seen
        todo = list(found)
        while todo:
            for path in back.get(todo.pop(), ()):
                if path not in found:
                    found.add(path)
                    todo.append(path)
        return found & set(roots)

    def shell_test(self, path: str) -> bool:
        """A test of the shell itself: it imports a shell file and no product module's code."""
        text = self.text(path)
        specs = [spec for _k, _c, spec in STATEMENT_RE.findall(text)] + SIDE_IMPORT_RE.findall(text)
        direct = {self.resolve(path, spec) for spec in specs}
        return bool(direct & set(SHELL_FILES)) and not any(str(d).startswith("src/product-modules/") for d in direct)


def walked_tests(walk: ImportWalk, tests: dict[str, str], changed: list[str]) -> set[str]:
    """The test files related to the changed ui2/frontend paths over imports; GiveUp when the walk cannot answer."""
    for path in changed:
        if path in SHELL_FILES or path in NAMED_BARRELS:
            raise GiveUp("a listed shell or re-export file changed: %s" % path)
        if not path.endswith(CODE_SUFFIXES):
            raise GiveUp("a changed file that is not code: %s" % path)
    setup = [p for p in SETUP_FILES if (walk.front / p).is_file()]
    found = walk.reaching(list(tests) + setup, set(changed))
    if found & set(setup):
        raise GiveUp("the test setup reaches a changed file")
    return found


# ---------------------------------------------------------------------------------------------- the selection

def classify(statuses: dict[str, str], repo: Path, module_map, sources: Sources, base: str, head: str) -> dict:
    """The changed paths by kind; raises Wide for a change the selection cannot follow."""
    out = {"main": [], "test": [], "support": [], "frontend": [], "migration": False, "project": False, "literal": set(),
           "compile_integration": False}
    for path, status in sorted(statuses.items()):
        if pretest_scope.is_docs(path):
            continue
        name = path.rsplit("/", 1)[-1]
        if path.startswith("ui2/%s/" % SUPPORT) and name.endswith(".md"):     # documentation: only a test that names it
            out["literal"].add(name)
            continue
        if BUILD_FILE_RE.search(path):
            raise Wide("changed build file: %s" % path)
        if "/generated/" in path:
            raise Wide("generated code: %s" % path)
        if MIGRATION_RE.fullmatch(path):
            out["migration"] = True
            out["literal"].add(name)
            continue
        if SUPPORT_RE.fullmatch(path):
            if status == "D":
                raise Wide("deleted or renamed shared test class: %s" % path)
            if name in ("package-info.java", "module-info.java"):
                raise Wide("changed package-level shared test source: %s" % path)
            if path not in sources.files:
                raise Wide("changed source cannot be read: %s" % path)
            if GENERATED_RE.search(sources.files[path][3]):
                raise Wide("generated code: %s" % path)
            if pretest_scope.TEST_ANNOTATION.search(sources.files[path][3]):
                raise Wide("changed shared test class holds tests: %s" % path)
            out["support"].append(path)
            out["literal"].add(name)
            out["compile_integration"] = True
            continue
        java = JAVA_RE.fullmatch(path)
        if java:
            module, kind = java.group(1), java.group(2)
            if module == SUPPORT or kind == "testFixtures":       # test-support outside java/ is compiled nowhere known
                raise Wide("changed shared test fixture: %s" % path)
            if module == INTEGRATION:
                out["compile_integration"] = True
                continue
            if status == "D":
                if kind == "test" and not name.endswith(("Test.java", "IT.java")):
                    raise Wide("deleted or renamed shared test class: %s" % path)
                simple = name[:-len(".java")]
                used = next((p for p, f in sources.files.items() if re.search(r"\b%s\b" % re.escape(simple), f[3])), None)
                if used:
                    raise Wide("deleted or renamed class still mentioned: %s (in %s)" % (simple, used))
                continue
            if path not in sources.files:
                raise Wide("changed source cannot be read: %s" % path)
            if GENERATED_RE.search(sources.files[path][3]):
                raise Wide("generated code: %s" % path)
            if kind == "test" and name in ("package-info.java", "module-info.java"):
                raise Wide("changed package-level shared test source: %s" % path)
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
            if path.startswith("ui2/") and "/src/test/resources/" in path \
                    and not architecture_resource(path, status, sources):
                raise Wide("changed resource read by name: %s" % path)
            out["literal"].add(name)
            continue
        if path.startswith("ui2/") and "/resources/" in path:
            raise Wide("changed resource read by name: %s" % path)
        raise Wide("path no related rule knows: %s" % path)
    by_text = loaded_by_text(repo, sources) if out["support"] else ""
    if by_text:
        raise Wide("shared test class named for reflection or a service loader: %s" % by_text)
    changed_property = property_lines_changed(repo, base, head, out["main"])
    if changed_property:
        raise Wide("changed configuration property: %s" % changed_property)
    return out


def architecture_resource(path: str, status: str, sources: Sources) -> bool:
    """True for an added or modified test resource of the architecture tests (its suite always runs whole) whose file and
    folder names appear in no non-test Java source outside that module."""
    if status not in ("A", "M") or not path.startswith(ARCHITECTURE_RESOURCES):
        return False
    wanted = path[len(ARCHITECTURE_RESOURCES):].split("/")
    return not any(name in entry[3] for source, entry in sources.files.items()
                   if entry[0] != ARCHITECTURE and not sources.is_test(source) for name in wanted)


def loaded_by_text(repo: Path, sources: Sources) -> str:
    """The first Java source with a string, or service file, that names the test-support package; else ""."""
    for path, entry in sources.files.items():
        if SUPPORT_BY_TEXT_RE.search(entry[3]):
            return path
    for pattern in SERVICE_FILE_GLOBS:
        for file in sorted(repo.glob(pattern)):
            if SUPPORT_PACKAGE in file.name or SUPPORT_PACKAGE in file.read_text(encoding="utf-8", errors="replace"):
                return file.relative_to(repo).as_posix()
    return ""


def loaded_by_name(repo: Path, sources: Sources, paths: set[str]) -> str:
    """The first Java string or service file that holds the qualified name of a class of `paths`, else ""."""
    if not paths:
        return ""
    names = "|".join(sorted(re.escape(sources.files[p][2]).replace(r"\.", "[./]") for p in paths))
    wanted = re.compile(r"(?:%s)(?!\w|\.java)" % names)
    for path, entry in sources.files.items():
        if wanted.search(entry[3]) and any(wanted.search(text) for text in STRING_RE.findall(entry[3])):
            return path
    for pattern in SERVICE_FILE_GLOBS:
        for file in sorted(repo.glob(pattern)):
            if wanted.search(file.name) or wanted.search(file.read_text(encoding="utf-8", errors="replace")):
                return file.relative_to(repo).as_posix()
    return ""


def shared_readers(repo: Path, changed: list[str], sources: Sources) -> set[str]:
    """The test classes that reach a changed test source by name, to any depth (a helper, an abstract base, a fixture
    method of another test). A test-support class: over test-support classes and test sources of every module. A module's
    test class: over the test sources of the modules that compile it. A changed test is itself selected."""
    selected: set[str] = set()
    for path in changed:
        support = sources.files[path][1] == "support"
        seen_by = sources.compilers(path)
        if seen_by <= {ARCHITECTURE} and not support:
            continue                                        # that suite always runs whole
        seen = frontier = {sources.files[path][2]}
        found = {path} if sources.is_test(path) else set()
        helpers = set() if sources.is_test(path) else {path}
        while frontier:
            users = [p for p in sources.naming(frontier)
                     if (sources.files[p][1] != "main" if support
                         else sources.files[p][1] == "test" and sources.compilers(p) & seen_by)]
            found |= {p for p in users if sources.is_test(p)}
            helpers |= {p for p in users if not sources.is_test(p)}
            frontier = {sources.files[p][2] for p in users} - seen
            seen = seen | frontier
        if not support:                                     # test-support: classify refused the whole package name
            by_text = loaded_by_name(repo, sources, helpers)
            if by_text:
                raise Wide("shared test class named for reflection or a service loader: %s" % by_text)
        if not found:
            raise Wide("changed shared test class that no test names: %s" % path)
        if len(found) > MAX_TEST_CLASSES:
            raise Wide("changed shared test class used by more than %d test classes: %s" % (MAX_TEST_CLASSES, path))
        selected |= found
    return selected


def java_selection(repo: Path, change: dict, sources: Sources) -> set[str]:
    """The test class paths related to the change, the always-run ones included."""
    changed_classes = {sources.files[p][2] for p in change["main"]}
    # One step: main classes and test helpers that directly use a changed class.
    users = {sources.files[p][2] for p in sources.naming(changed_classes) if not sources.is_test(p)}
    targets = changed_classes | users
    selected = {p for p in sources.naming(targets) if sources.is_test(p)}
    selected |= {p for p in change["test"] if sources.is_test(p)}
    selected |= shared_readers(repo, change["support"] + change["test"], sources)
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


def java_plan(repo: Path, change: dict, sources: Sources, wide: dict, modules: list[str]) -> dict:
    """{"tasks", "test_filters", "compile", "test_classes"} for the pod. It only narrows: no module runs that the wide
    selection would leave out (a frontend-only change keeps the architecture suite alone); on a project/ change service
    is allowed too, because the wide run holds its whole suite for ProjectPlanReaderTest."""
    if wide.get("scope") == "scoped":
        compiled = {t.split(":")[1] for t in wide.get("gradle_tasks") or []}
    else:
        compiled = set(modules)
    allowed = compiled | ({"service"} if change["project"] else set())
    selected: dict[str, list[str]] = {}
    for path in sorted(java_selection(repo, change, sources)):
        _module, _kind, fqn, text = sources.files[path]
        for module in sorted(sources.compilers(path)):      # ui2/worker's test files run in the module that takes them
            if module in modules and module in allowed and module not in NOT_UNIT_MODULES:
                selected.setdefault(module, []).append(fqn + ("$*" if "@Nested" in text else ""))
    compiled = (compiled | set(selected)) & set(modules)
    compiled -= set(NOT_UNIT_MODULES) | {ARCHITECTURE}
    if change["compile_integration"] and INTEGRATION in modules:
        compiled.add(INTEGRATION)
    totals: dict[str, int] = {}
    for path in sources.files:
        if sources.is_test(path):
            for module in sources.compilers(path):
                totals[module] = totals.get(module, 0) + 1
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


def vitest_selection(change: dict, repo: Path) -> tuple[list[str], list[str], str]:
    """(test files to run, `vitest related` arguments, why the import walk gave up), ui2/frontend relative. One of the
    two lists is filled: the walk's plain test files, or the changed files and the tests that always run."""
    front = repo / FRONTEND.rstrip("/")
    tests = {}
    for pattern in ("tests/**/*.test.ts*", "src/product-modules/*/tests/**/*.test.ts*"):
        for file in front.glob(pattern):
            relative = file.relative_to(front).as_posix()
            if VITEST_TEST_RE.fullmatch(relative):
                tests[relative] = file.read_text(encoding="utf-8", errors="replace")
    walk = ImportWalk(front)
    always = {path for path, text in tests.items()
              if FRONTEND_ALWAYS_NAME_RE.search(path.rsplit("/", 1)[1].split(".")[0]) or FRONTEND_WALK_RE.search(text)
              or walk.shell_test(path)}
    selected = set(always)
    changed: list[str] = []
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
        changed.append(relative)
    named = literal_readers(tests, other_names)
    if named:
        raise Wide("changed resource read by name (%s)" % sorted(named)[0])
    reads = {path: text for path, text in tests.items() if "readFileSync" in text or "?raw" in text}
    readers = literal_readers(reads, code_names)
    selected |= readers
    gave_up = ""
    try:
        files = always | readers | walked_tests(walk, tests, changed)
        odd = next((f for f in sorted(files) if not VITEST_PLAIN_RE.fullmatch(f)), None)
        if odd:
            raise GiveUp("a test file name the pod does not take: %s" % odd)
        selected = files
    except GiveUp as reason:
        files, gave_up = None, str(reason)[:160]
    if len(selected) > MAX_VITEST_FILES:
        raise Wide("the related selection has more than %d frontend files" % MAX_VITEST_FILES)
    if not selected:
        raise Wide("no frontend test to run")
    return ([], sorted(selected), gave_up) if files is None else (sorted(files), [], "")


def select_paths(wide: dict, repo: Path, base: str, head: str = "HEAD") -> dict:
    """The related selection of base...head, or raises Wide. No switch and no nightly rule here (`select` has them)."""
    statuses = changed_statuses(repo, base, head)
    if not statuses:
        raise Wide("no changed paths")
    modules = pretest_scope.modules_of(repo)
    module_map = pretest_scope.load_module_map(repo)
    sources = Sources(repo)
    change = classify(statuses, repo, module_map, sources, base, head)
    result = java_plan(Path(repo), change, sources, wide, modules)
    files, related, gave_up = vitest_selection(change, repo) if wide.get("frontend") else ([], [], "")
    result.update(vitest_files=files, vitest_related=related, vitest_walk=gave_up)
    return result


def select(wide: dict, repo: Path, base: str, head: str = "HEAD", run=subprocess.run, now=None, env=None) -> dict:
    """The `related` entry of a pretest_scope verdict `wide`: {"on": True, "why", "nightly", "tasks", "test_filters",
    "compile", "test_classes", "vitest_files", "vitest_related", "vitest_walk"} or {"on": False, "why", "nightly"} (run
    the wide set). Never raises."""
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
    front = "%d frontend test file(s)" % len(found["vitest_files"])
    if found["vitest_related"]:
        front = "`vitest related` over %d frontend file(s) (%s)" % (len(found["vitest_related"]), found["vitest_walk"])
    why = "related: %d Java test class(es) in %d task(s), %s" % (found["test_classes"], len(found["tasks"]), front)
    return {"on": True, "why": why, "nightly": nightly, **found}
