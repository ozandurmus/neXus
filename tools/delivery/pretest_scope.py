#!/usr/bin/env python3
"""Scope the pre-ship unit tests to what a narrow diff can break; fail closed to the full suite.

The queue wrapper used to run every Java test (about 5,600) plus vitest before every ship (8-10 minutes). When every
changed path sits inside Gradle modules (`ui2/<module>/...`) and/or the frontend, only those modules and the modules
that depend on them (any configuration, runtimeOnly included) need their tests, plus `architecture-tests`, which
reads the whole code base, and the modules whose tests read a changed source file by its name (source_readers).
Anything else -- build files, the dependency lockfile, gradle properties, tools, deploy manifests, scripts, an unknown path, an unparseable diff -- selects the full suite, as does `--full`. Documentation
paths need no tests of their own and never widen the scope. The nightly run keeps the full suite.

  pretest_scope.py [--repo DIR] [--base origin/main] [--branch HEAD]      # git diff --name-only base...branch
  pretest_scope.py --paths-from-stdin                                       # one path per line

Prints one JSON line: {"scope": "full"|"scoped", "gradle_tasks": [":worker:test", ...], "frontend": bool,
"modules": [...], "why": "...", "tool_tests": [...], "tool_commands": [[...]], "project_plan_reader": bool}. For "full",
gradle_tasks is empty and the caller runs everything it ran before.

One gate list (G1599, ship failure class 3): `gate_list` is THE pretest test set of a diff -- the tooling checks jt.sh
runs first, the ProjectPlanReaderTest on a project/ change, the Gradle tasks and the frontend tests. The lane harness
selects its test steps from this same function (tools/delivery/lane_harness.py, every profile), and
tools/tests/test_lane_harness_gate_list.py pins jt.sh's tooling commands to PRETEST_TOOL_TESTS / PRETEST_TOOL_COMMANDS,
so a harness PASS means the pretest set already passed for that lane's tree.

Related selection (PO 2026-12-25): the command line adds a `related` entry (related_scope.py): the narrower set the check and
the ship pretest run by day. Every other key stays the wide selection, which runs when `related.on` is false.

Module map (Fable module-independence review 2026-12-02, step 1): every changed path is looked up in ui2/MODULE_MAP.yaml
first (`load_module_map`, longest prefix wins). An unmapped path, or one the map marks shared (the cross-module
contracts: platform-core, job-engine, capability registry, scheduler, persistence shared types, the worker composition
root, Flyway migrations, Gradle build files), selects the full suite. A mapped path keeps the Gradle dependents closure
above; that closure must stay inside the `gradle_tests` its module declares, or the map is stale and the full suite runs.
The same loader serves ci_regression_scope.py (GitHub's targeted-regression components) and standalone_orchestrate.py
(the deploy targets of a ship); the map is read with the small YAML-subset reader below because the GitHub scope job
has no YAML library.

Test scopes (module independence phase 2, step 1, PO decision D6 2026-12-07): the map's `test_scopes` section names the
paths that are not Java modules and says what they need, instead of leaving them unmapped (an unmapped path runs the whole
suite, which is what 28 of the last 30 ships did). `bookkeeping` (project/**, docs/repo_inventory.csv) needs only its own
tool checks and the ProjectPlanReaderTest; `tools` (tools/**) needs tools/tests; `architecture` (ui2/architecture-tests/**)
needs :architecture-tests; `compile` (ui2/integration-tests/**) needs a compile of that module. Every kind still adds
:architecture-tests (the pod runner refuses an empty task list and that module reads the whole tree). A path no rule
maps still selects the full suite. A batch is scoped as the union of its lanes' scopes (`scope_for_lanes`).

Worker star and finer scopes (module independence phase 2, step 3, D6): the worker modules depend on worker-core only, so a
change in one worker unit selects that unit, app and :architecture-tests (a compliance-only evaluator change: 3 tasks, it was
6). Two ADVISORY keys narrow the rest, both None when they do not apply and both ignored by every runner that does not read
them (the runners still run `:service:test` and the whole vitest suite): `service_test_filters` lists `--tests` patterns for a
change that sits only in module-owned `service` packages (the packages of the changed module and of every module that
depends on it along a KNOWN_EDGES line of ServiceModuleVerticalFenceTest, plus the route authorization tests), and
`frontend_related` lists the files of a frontend change that sits only under ui2/frontend/src/modules/<m>/ for
`vitest related`."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

REPO = Path(__file__).resolve().parents[2]
# Always selected: it scans every module's classes and the repository layout.
ALWAYS = ("architecture-tests",)
# Never run by the pre-ship suite: it needs a database. Nothing else in a default ship waits for it either (GitHub's
# `integration` check is advisory), so the lane harness runs the classes a diff can break (affected_integration_tests).
NOT_IN_PRESHIP = ("integration-tests",)
# ui2/worker is a compatibility aggregate over worker-* and app: a change under it still counts as a changed module, but
# its own test task is never emitted (it re-runs every worker module on a merged classpath).
AGGREGATE_MODULES = ("worker",)
FRONTEND_PREFIX = "ui2/frontend/"
# Under ui2/frontend/ only source, unit tests and e2e specs leave the frontend scope questions to vitest/tsc;
# build configuration changes how the Java service image is assembled, so they run everything.
FRONTEND_SCOPED = ("ui2/frontend/src/", "ui2/frontend/tests/", "ui2/frontend/e2e/")
DOCS_EXTENSIONS = (".md",)
# Step 3: the advisory narrow scopes. The known module-pair edges of the service live in one place, this fence test.
FENCE_TEST = "ui2/architecture-tests/src/test/java/com/securityexpert/nexus/ui2/architecture/ServiceModuleVerticalFenceTest.java"
SERVICE_PACKAGE_ROOT = "com.securityexpert.nexus.ui2.service."
# Service tests that read every module's routes: they run whatever module package changed.
SERVICE_ALWAYS_TESTS = ("*RouteAuthorizationDecisionTableTest*", "*ModuleRoutesTest*")
MODULE_FRONTEND_RE = re.compile(r"ui2/frontend/src/modules/([a-z][a-z-]*)/[^/]+")
# What jt.sh runs before any Java test, on every ship (the order is jt.sh's).
PRETEST_TOOL_TESTS = ("tools/tests/test_live_project_governance.py", "tools/tests/test_project_files_budget.py",
                      "tools/tests/test_cold_start_budget.py")
PRETEST_TOOL_COMMANDS = (("tools/delivery/build_history_index.py", "--check"), ("tools/delivery/project_queue.py", "check"))
# A project/ change is read by the Java ProjectPlanReaderTest (2026-11-23: an archive move broke main).
PROJECT_PLAN_READER_PREFIX = "project/"
# Gate data (V306, 2026-12-05): a changed gate registry fixture or Flyway migration can break the legacy Python
# gate-contract assertions, so every tools/tests/test_*gate_contract.py joins the tooling checks.
GATE_DATA_FIXTURE = "ui2/capability-registry/src/main/resources/capabilities/gate_registry_fixture.yaml"
GATE_CONTRACT_TEST_GLOB = "tools/tests/test_*gate_contract.py"
# The module map (path prefix -> module -> gradle_tests, deploy_targets, ui_bundle, shared).
MODULE_MAP_PATH = "ui2/MODULE_MAP.yaml"
JAVA_PACKAGE_ROOT = "src/%s/java/com/securityexpert/nexus/ui2/"
# Sources that never reach the image: a change there rolls out nothing (tests run them before the merge).
TEST_ONLY_PREFIXES = ("ui2/frontend/tests/", "ui2/frontend/e2e/")
# The persistence core and its per-unit slices (module independence phase 2, step 4b): all of them are read by the service.
PERSISTENCE_PREFIXES = ("ui2/persistence/", "ui2/persistence-")
# The kinds a `test_scopes` entry of the module map may name (see the module docstring).
TEST_SCOPE_KINDS = ("bookkeeping", "tools", "architecture", "compile")
# Kinds whose prefix is a Gradle test module nothing depends on: the module name is the second path segment.
GRADLE_TEST_KINDS = ("architecture", "compile")
# A changed bookkeeping file that has its own tool check besides the governance tests every pretest runs.
BOOKKEEPING_TOOL_TESTS = {"docs/repo_inventory.csv": "tools/tests/test_live_tooling_discovery.py"}


# The integration classes a diff can break (2026-12-23: a Policy Insights DEFINITION_VERSION change reached main with
# failing integration tests). More than the maximum is not run: the whole suite is what the lead time cannot take.
INTEGRATION_TEST_ROOT = "ui2/integration-tests/src/test/java/"
INTEGRATION_MAX_CLASSES = 12
MAIN_CLASS_RE = re.compile(r"ui2/[a-z0-9-]+/src/main/java/(.+)\.java")
TEST_ANNOTATION = re.compile(r"@(?:Test|ParameterizedTest|RepeatedTest|TestFactory|TestTemplate)\b")
CONSTANT_DECL = re.compile(r"\bstatic\s+final\s+[\w.<>\[\]?, ]+?\s([A-Z][A-Z0-9_]*)\s*=")
# A string literal (kept) or a comment (dropped): a class named only in a comment is not used by the test.
COMMENT_OR_STRING = re.compile(r'("(?:\\.|[^"\\\n])*")|//[^\n]*|/\*.*?\*/', re.S)


class ModuleMapError(ValueError):
    """ui2/MODULE_MAP.yaml is missing, outside the supported YAML subset, or inconsistent."""


# ---- YAML subset reader ------------------------------------------------------------------------------------------
# Full-line comments, block mappings, block lists of scalars or flow collections, flow lists/mappings of scalars,
# double-quoted strings, true/false and integers. Anything else is an error, never a guess
# (tools/tests/test_module_map.py checks the result equals a YAML library's reading of the same file).

def parse_yaml_subset(text: str):
    lines = []
    for number, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw:
            raise ModuleMapError("line %d: tab character" % number)
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append((len(raw) - len(raw.lstrip(" ")), stripped, number))
    if not lines:
        raise ModuleMapError("empty document")
    if lines[0][0] != 0:
        raise ModuleMapError("line %d: the document must start at column 0" % lines[0][2])
    value, index = _yaml_block(lines, 0, 0)
    if index != len(lines):
        raise ModuleMapError("line %d: unexpected indentation" % lines[index][2])
    return value


def _yaml_block(lines, index, indent):
    if lines[index][1] == "-" or lines[index][1].startswith("- "):
        items = []
        while index < len(lines) and lines[index][0] == indent and lines[index][1].startswith("- "):
            items.append(_yaml_flow(lines[index][1][2:].strip(), lines[index][2]))
            index += 1
            if index < len(lines) and lines[index][0] > indent:
                raise ModuleMapError("line %d: nested block under a list item" % lines[index][2])
        return items, index
    mapping = {}
    while index < len(lines) and lines[index][0] == indent:
        content, number = lines[index][1], lines[index][2]
        key, sep, rest = content.partition(":")
        if content.startswith("- ") or not sep or not re.fullmatch(r"[A-Za-z0-9_-]+", key) or (rest and rest[0] != " "):
            raise ModuleMapError("line %d: expected 'key: value'" % number)
        if key in mapping:
            raise ModuleMapError("line %d: duplicate key %s" % (number, key))
        rest = rest.strip()
        index += 1
        if rest:
            mapping[key] = _yaml_flow(rest, number)
        else:
            if index >= len(lines) or lines[index][0] <= indent:
                raise ModuleMapError("line %d: key %s has no value" % (number, key))
            mapping[key], index = _yaml_block(lines, index, lines[index][0])
    if index < len(lines) and lines[index][0] > indent:
        raise ModuleMapError("line %d: unexpected indentation" % lines[index][2])
    return mapping, index


def _yaml_flow(text, number):
    position = [0]

    def fail(why):
        raise ModuleMapError("line %d: %s" % (number, why))

    def skip():
        while position[0] < len(text) and text[position[0]] == " ":
            position[0] += 1

    def scalar(stops):
        start = position[0]
        if text[start] == '"':
            out, position[0] = [], start + 1
            while position[0] < len(text) and text[position[0]] != '"':
                if text[position[0]] == "\\":
                    position[0] += 1
                    if position[0] >= len(text) or text[position[0]] not in '"\\':
                        fail("unsupported escape")
                out.append(text[position[0]])
                position[0] += 1
            if position[0] >= len(text):
                fail("unterminated string")
            position[0] += 1
            return "".join(out)
        if text[start] in "'&*!|>%@`#?[]{},":
            fail("unsupported scalar start %r" % text[start])
        while position[0] < len(text) and text[position[0]] not in stops:
            if text[position[0]] == "#" and text[position[0] - 1] == " ":
                fail("inline comments are not supported")
            if text[position[0]] == ":" and position[0] + 1 < len(text) and text[position[0] + 1] == " ":
                break
            position[0] += 1
        word = text[start:position[0]].rstrip()
        if not word:
            fail("empty scalar")
        if word in ("true", "false"):
            return word == "true"
        if re.fullmatch(r"-?[0-9]+", word):
            return int(word)
        if word.lower() in ("null", "~", "yes", "no", "on", "off", "true", "false", ".inf", "-.inf", ".nan") \
                or re.fullmatch(r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?|0[xo][0-9a-fA-F]+", word):
            fail("ambiguous scalar %r: quote it" % word)
        return word

    def value(stops):
        skip()
        if position[0] >= len(text):
            fail("missing value")
        char = text[position[0]]
        if char in "[{":
            closing = "]" if char == "[" else "}"
            position[0] += 1
            result = [] if char == "[" else {}
            skip()
            if position[0] < len(text) and text[position[0]] == closing:
                position[0] += 1
                return result
            while True:
                skip()
                if char == "[":
                    result.append(value(",]"))
                else:
                    key = scalar(",}:")
                    if not isinstance(key, str) or position[0] >= len(text) or text[position[0]] != ":":
                        fail("expected 'key: value' in a flow mapping")
                    position[0] += 1
                    if key in result:
                        fail("duplicate key %s" % key)
                    result[key] = value(",}")
                skip()
                if position[0] >= len(text):
                    fail("unterminated flow collection")
                if text[position[0]] == closing:
                    position[0] += 1
                    return result
                if text[position[0]] != ",":
                    fail("expected ',' or %r" % closing)
                position[0] += 1
        return scalar(stops)

    result = value("")
    skip()
    if position[0] != len(text):
        fail("trailing text %r" % text[position[0]:position[0] + 20])
    return result


# ---- the module map ----------------------------------------------------------------------------------------------

class MapRule:
    """One prefix of ui2/MODULE_MAP.yaml with its module's attributes resolved."""

    def __init__(self, prefix: str, module: str, shared: bool, deploy_targets, contract: tuple):
        self.prefix, self.module, self.shared = prefix, module, shared
        self.deploy_targets = deploy_targets          # the rule's own list, or None (location rule)
        self.contract = contract                      # producer and consumer modules of a contract path


class ModuleMap:
    def __init__(self, data: dict):
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ModuleMapError("version 1 expected")
        self.all_targets = tuple(_str_list(data, "all_deploy_targets"))
        self.ui_targets = tuple(_str_list(data, "ui_deploy_targets"))
        self.always_tasks = tuple(_str_list(data, "always_gradle_tests"))
        self.fallback_targets = tuple(_str_list(data, "general_fallback_targets"))
        self.shared_suffixes = tuple(_str_list(data, "shared_suffixes"))
        if len(set(self.all_targets)) != len(self.all_targets) or not self.all_targets:
            raise ModuleMapError("all_deploy_targets must be non-empty and unique")
        for name in ("ui_deploy_targets", "general_fallback_targets"):
            if not set(_str_list(data, name)) <= set(self.all_targets):
                raise ModuleMapError(name + " names an unknown target")
        modules = data.get("modules")
        if not isinstance(modules, dict) or not modules:
            raise ModuleMapError("modules missing")
        self.modules = {}
        required_module_keys = {"gradle_tests", "deploy_targets", "ui_bundle", "shared"}
        optional_module_keys = {"title", "route_class", "route_golden", "frontend_api", "route_prefixes"}
        for name, attrs in modules.items():
            if not isinstance(attrs, dict) or not (required_module_keys <= set(attrs) <= required_module_keys | optional_module_keys):
                raise ModuleMapError("module %s needs gradle_tests, deploy_targets, ui_bundle, shared" % name)
            if not isinstance(attrs["ui_bundle"], bool) or not isinstance(attrs["shared"], bool):
                raise ModuleMapError("module %s: ui_bundle and shared are true/false" % name)
            tasks = _str_list(attrs, "gradle_tests")
            if any(not re.fullmatch(r":[a-z0-9-]+:test", task) for task in tasks):
                raise ModuleMapError("module %s: gradle_tests are ':<subproject>:test' tasks" % name)
            self._check_targets(attrs["deploy_targets"], "module " + name)
            self.modules[name] = attrs
        self.rules: list[MapRule] = []
        seen = set()
        for entry in data.get("paths") or []:
            for rule in self._rules_of(entry):
                if rule.prefix in seen:
                    raise ModuleMapError("prefix listed twice: " + rule.prefix)
                seen.add(rule.prefix)
                self.rules.append(rule)
        if not self.rules:
            raise ModuleMapError("paths missing")
        # Longest prefix first: the first match is the most specific rule.
        self.rules.sort(key=lambda rule: len(rule.prefix), reverse=True)
        self.test_scopes: list[tuple[str, str]] = []
        for entry in data.get("test_scopes") or []:
            if not isinstance(entry, dict) or set(entry) != {"prefix", "kind"} or entry["kind"] not in TEST_SCOPE_KINDS \
                    or not isinstance(entry["prefix"], str) or not entry["prefix"] or entry["prefix"].startswith("/") \
                    or "\\" in entry["prefix"] or any(part in (".", "..") for part in entry["prefix"].split("/")):
                raise ModuleMapError("test_scopes entry needs a relative prefix and a kind of %s: %r" % (
                    "/".join(TEST_SCOPE_KINDS), entry))
            if entry["kind"] in GRADLE_TEST_KINDS and not re.fullmatch(r"ui2/[a-z0-9-]+/", entry["prefix"]):
                raise ModuleMapError("a %s test scope is one Gradle module directory: %r" % (entry["kind"], entry))
            if any(prefix == entry["prefix"] or prefix.startswith(entry["prefix"]) or entry["prefix"].startswith(prefix)
                   for prefix, _kind in self.test_scopes) or any(
                    rule.prefix.startswith(entry["prefix"]) or entry["prefix"].startswith(rule.prefix)
                    for rule in self.rules):
                raise ModuleMapError("test_scopes prefix overlaps another prefix: " + entry["prefix"])
            self.test_scopes.append((entry["prefix"], entry["kind"]))
        self.test_scopes.sort(key=lambda item: len(item[0]), reverse=True)
        self.ci_components = data.get("ci_components") or {}
        for name, component in self.ci_components.items():
            if not isinstance(component, dict) or component.get("module") not in self.modules \
                    or not _str_list(component, "prefixes"):
                raise ModuleMapError("ci component %s needs a known module and prefixes" % name)

    def _check_targets(self, targets, where):
        if not isinstance(targets, list) or not targets or any(t not in self.all_targets for t in targets) \
                or len(set(targets)) != len(targets):
            raise ModuleMapError(where + ": deploy_targets must be known, unique and non-empty")

    def _rules_of(self, entry):
        if not isinstance(entry, dict):
            raise ModuleMapError("a paths entry is a mapping")
        allowed = {"prefix", "gradle", "package", "module", "shared", "deploy_targets", "contract"}
        if set(entry) - allowed or entry.get("module") not in self.modules:
            raise ModuleMapError("paths entry with unknown keys or module: %r" % (entry,))
        module = self.modules[entry["module"]]
        shared = entry.get("shared", module["shared"])
        if not isinstance(shared, bool):
            raise ModuleMapError("shared is true/false: %r" % (entry,))
        targets = entry.get("deploy_targets")
        if targets is not None:
            self._check_targets(targets, "paths entry %r" % (entry,))
            targets = tuple(targets)
        contract = tuple(entry.get("contract") or ())
        if any(name not in self.modules for name in contract) or (contract and entry["module"] not in contract):
            raise ModuleMapError("a contract lists known modules, its own module included: %r" % (entry,))
        if "prefix" in entry:
            if "gradle" in entry or "package" in entry or not isinstance(entry["prefix"], str):
                raise ModuleMapError("a paths entry has either prefix or gradle+package: %r" % (entry,))
            prefixes = [entry["prefix"]]
        else:
            gradle, package = entry.get("gradle"), entry.get("package")
            if not isinstance(gradle, str) or not isinstance(package, str) \
                    or not (package.endswith("/") or package.endswith(".java")):
                raise ModuleMapError("gradle+package entry malformed: %r" % (entry,))
            prefixes = ["ui2/%s/%s%s" % (gradle, JAVA_PACKAGE_ROOT % kind, package) for kind in ("main", "test")]
        for prefix in prefixes:
            if not prefix.startswith("ui2/") or ".." in prefix.split("/"):
                raise ModuleMapError("prefix outside ui2/: " + prefix)
            yield MapRule(prefix, entry["module"], shared, targets, contract)

    def rule_for(self, path: str) -> MapRule | None:
        """The most specific rule for `path`; None when no prefix matches (unmapped). A Gradle build file or lockfile
        is shared wherever it sits."""
        for rule in self.rules:
            if path.startswith(rule.prefix):
                if path.endswith(self.shared_suffixes):
                    return MapRule(rule.prefix, "platform-shared" if "platform-shared" in self.modules else rule.module,
                                   True, None, ())
                return rule
        return None

    def test_scope_of(self, path: str) -> str | None:
        """The kind of the `test_scopes` entry that covers `path` (longest prefix), or None. Checked before rule_for: a Gradle
        build file of a test-only module is not a shared path, nothing depends on that module."""
        for prefix, kind in self.test_scopes:
            # A prefix ending in "/" is a directory; any other prefix names exactly one file.
            if path.startswith(prefix) if prefix.endswith("/") else path == prefix:
                return kind
        return None

    def deploy_targets_of(self, path: str, rule: MapRule) -> set[str]:
        """The workloads that run the code at `path` (rule is rule_for(path), mapped and not shared)."""
        if is_test_only(path):
            return set()
        if rule.deploy_targets is not None:
            targets = set(rule.deploy_targets)
        elif path.startswith("ui2/frontend/"):
            targets = set(self.ui_targets)
        elif path.startswith("ui2/service/"):
            targets = {"service"}
        else:
            targets = set(self.modules[rule.module]["deploy_targets"])
            # The core (ui2/persistence/) and every slice (ui2/persistence-<unit>/, module step 4b): the service reads every table.
            if path.startswith(PERSISTENCE_PREFIXES):
                targets.add("service")
        for name in rule.contract:
            targets |= set(self.modules[name]["deploy_targets"])
        return targets

    def ordered(self, targets) -> tuple:
        return tuple(t for t in self.all_targets if t in targets)


def _str_list(data: dict, key: str) -> list:
    value = data.get(key)
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise ModuleMapError(key + " must be a list of strings")
    return value


def is_test_only(path: str) -> bool:
    """Test sources: never part of the image (Gradle src/test, the frontend's unit tests and e2e specs)."""
    return path.startswith(TEST_ONLY_PREFIXES) or (path.startswith("ui2/") and "/src/test/" in path)


def load_module_map(repo: Path = REPO) -> ModuleMap:
    try:
        text = (repo / MODULE_MAP_PATH).read_text(encoding="utf-8")
    except OSError as error:
        raise ModuleMapError("cannot read %s: %s" % (MODULE_MAP_PATH, error.strerror or error)) from None
    return ModuleMap(parse_yaml_subset(text))


def modules_of(repo: Path = REPO) -> list[str]:
    # Comments go first: "// ... CONTRACT.md §4)." inside the block ended the match early, so sanitizer and
    # packet-analysis were never seen as modules (their paths always ran the full suite; found 2026-12-02).
    text = re.sub(r"//[^\n]*", "", (repo / "ui2" / "settings.gradle.kts").read_text())
    block = re.search(r"include\((.*?)\)", text, re.S)
    if block is None:
        raise ValueError("settings.gradle.kts has no include block")
    return re.findall(r'"([a-z0-9-]+)"', block.group(1))


def dependencies(repo: Path = REPO, modules: list[str] | None = None) -> dict[str, set[str]]:
    """module -> modules it depends on, from every `project(":x")` in its build file (any configuration)."""
    modules = modules if modules is not None else modules_of(repo)
    graph: dict[str, set[str]] = {}
    for module in modules:
        build = repo / "ui2" / module / "build.gradle.kts"
        if not build.is_file():
            raise ValueError("no build file for module " + module)
        graph[module] = set(re.findall(r'project\(":([a-z0-9-]+)"\)', build.read_text())) - {module}
    return graph


def dependents_closure(changed: set[str], graph: dict[str, set[str]]) -> set[str]:
    result = set(changed)
    grew = True
    while grew:
        grew = False
        for module, deps in graph.items():
            if module not in result and deps & result:
                result.add(module)
                grew = True
    return result


def is_docs(path: str) -> bool:
    return path.endswith(DOCS_EXTENSIONS) and not path.startswith(("ui2/", "tools/", "deploy/", "scripts/"))


def full(why: str) -> dict:
    return {"scope": "full", "gradle_tasks": [], "frontend": True, "modules": [], "why": why}


def known_service_edges(repo: Path = REPO) -> set[tuple[str, str]] | None:
    """(from, to) module pairs of ServiceModuleVerticalFenceTest.KNOWN_EDGES (`from` depends on `to`); None if unreadable."""
    try:
        text = (repo / FENCE_TEST).read_text(encoding="utf-8")
    except OSError:
        return None
    edges = set(re.findall(r'edges\.put\("([\w-]+) -> ([\w-]+)"', text))
    return edges or None


def service_test_filters(service_paths: set[str], module_map: "ModuleMap", repo: Path) -> list[str] | None:
    """`--tests` patterns for a change that sits only in module-owned service packages; None when it does not (a platform
    service package, a resource, anything with no `gradle: service` rule, or an unreadable edge list)."""
    edges = known_service_edges(repo)
    if not service_paths or edges is None:
        return None
    package_rules = [rule for rule in module_map.rules if rule.prefix.startswith("ui2/service/src/")
                     and "/java/" in rule.prefix and rule.module != "platform-shared"]
    owners = set()
    for path in service_paths:
        rule = next((r for r in package_rules if path.startswith(r.prefix)), None)
        if rule is None:
            return None
        owners.add(rule.module)
    # A module that depends on a changed module along a known edge can break with it.
    modules = set(owners) | {a for a, b in edges if b in owners}
    marker = "/java/com/securityexpert/nexus/ui2/service/"
    packages = sorted({rule.prefix.split(marker, 1)[1].rstrip("/").replace("/", ".") for rule in package_rules
                       if rule.module in modules and marker in rule.prefix})
    return [SERVICE_PACKAGE_ROOT + package + ".*" for package in packages] + list(SERVICE_ALWAYS_TESTS)


def source_readers(paths: list[str], repo: Path, modules: list[str]) -> set[str]:
    """The modules with a test that names a changed main source file ("ZoneMatrixController.java") and its module in
    strings; the file name alone also matches fixture text such as "src/A.java". Ship
    D20261224-40 ran :service, :app and :architecture-tests for a new route; the :cli test that reads the controller did not
    run, and every full run after it failed."""
    names: dict[str, set[str]] = {}
    for path in paths:
        if re.fullmatch(r"ui2/[a-z-]+/src/main/java/.+/[A-Za-z0-9_]+\.java", path):
            names.setdefault(path.rsplit("/", 1)[1], set()).add(path.split("/")[1])
    if not names:
        return set()
    wanted = re.compile(r'["/](' + "|".join(re.escape(name) for name in sorted(names)) + r')"')
    found = set()
    for module in modules:
        for test in sorted((repo / "ui2" / module / "src/test/java").rglob("*.java")):
            source = test.read_text(encoding="utf-8", errors="replace")
            owners = {owner for hit in wanted.findall(source) for owner in names[hit]} - {module}
            if any(re.search(r'["/]%s["/]' % re.escape(owner), source) for owner in owners):
                found.add(module)
                break
    return found


def scope_for(paths: list[str], repo: Path = REPO) -> dict:
    paths = [p for p in paths if p]
    if not paths:
        return full("no changed paths")
    try:
        modules = modules_of(repo)
        graph = dependencies(repo, modules)
        module_map = load_module_map(repo)
    except (OSError, ValueError) as error:
        return full("module graph or map unreadable: " + str(error)[:120])
    changed: set[str] = set()
    owners: set[str] = set()
    kinds: set[str] = set()
    compile_tasks: set[str] = set()
    frontend = False
    service_paths: set[str] = set()
    other_paths = 0
    module_frontend: set[str] = set()
    frontend_other = False
    for path in paths:
        if (not path or path.startswith("/") or "\\" in path
                or any(part in ("", ".", "..") for part in path.split("/"))):
            return full("unusual path: " + path[:80])
        if is_docs(path):
            continue
        kind = module_map.test_scope_of(path)
        if kind is not None:
            if kind in GRADLE_TEST_KINDS:
                # A test-only module scopes itself only while no module depends on it and settings.gradle.kts lists it.
                module = path.split("/")[1]
                if module not in modules or dependents_closure({module}, graph) != {module}:
                    return full("test scope %s: module %s is unknown or has dependents: %s" % (kind, module, path[:120]))
                if kind == "compile":
                    compile_tasks.add(":%s:compileTestJava" % module)
            kinds.add(kind)
            continue
        rule = module_map.rule_for(path)
        if rule is None:
            return full("path outside the module map (%s): %s" % (MODULE_MAP_PATH, path[:120]))
        if rule.shared:
            return full("shared path (%s module %s): %s" % (MODULE_MAP_PATH, rule.module, path[:120]))
        owners.add(rule.module)
        if path.startswith(FRONTEND_SCOPED) and path.startswith(FRONTEND_PREFIX):
            frontend = True
            related = MODULE_FRONTEND_RE.fullmatch(path)
            if related is not None and related.group(1) == rule.module:
                module_frontend.add(path)
            else:
                frontend_other = True
            continue
        head = path.split("/")
        if len(head) >= 3 and head[0] == "ui2" and head[1] in modules and head[1] not in NOT_IN_PRESHIP:
            changed.add(head[1])
            if head[1] == "service":
                service_paths.add(path)
            else:
                other_paths += 1
            continue
        return full("path outside the closed module scope: " + path[:120])
    selected = dependents_closure(changed, graph) if changed else set()
    if changed or frontend:
        selected |= set(ALWAYS)
    selected -= set(NOT_IN_PRESHIP) | set(AGGREGATE_MODULES)
    if not changed and not frontend:
        # Documentation only: nothing to test beyond the structural architecture tests that read the repository.
        selected = set(ALWAYS)
    tasks = [":%s:test" % module for module in modules if module in selected]
    declared = set(module_map.always_tasks).union(*(module_map.modules[o]["gradle_tests"] for o in owners))
    undeclared = [task for task in tasks if task not in declared]
    if undeclared:
        return full("%s gradle_tests of %s miss %s" % (MODULE_MAP_PATH, ", ".join(sorted(owners)) or "-",
                                                         " ".join(undeclared)))
    # A test may read another module's source file by name (the command line parity tests read the controllers); no Gradle
    # dependency says so. Added after the declared check: the map lists what depends on a module, not who reads its text.
    readers = source_readers(paths, repo, modules) - set(NOT_IN_PRESHIP) - set(AGGREGATE_MODULES)
    tasks = [":%s:test" % module for module in modules if module in selected | readers]
    filters = None
    # Narrow only when :service:test is selected by the service packages alone (no other changed module reaches it).
    if service_paths and ":service:test" in tasks and "service" not in dependents_closure(changed - {"service"}, graph) \
            - (changed - {"service"}):
        filters = service_test_filters(service_paths, module_map, repo)
    related_files = sorted(module_frontend) if frontend and module_frontend and not frontend_other else None
    notes = "".join(", " + note for kind, note in (("bookkeeping", "bookkeeping tool checks"), ("tools", "tools/tests"),
                                                   ("architecture", "architecture tests"),
                                                   ("compile", "compile " + " ".join(sorted(compile_tasks))))
                    if kind in kinds)
    return {"scope": "scoped", "gradle_tasks": tasks, "frontend": frontend,
            "modules": sorted(changed), "map_modules": sorted(owners),
            "tools_suite": "tools" in kinds, "compile_tasks": sorted(compile_tasks),
            "service_test_filters": filters, "frontend_related": related_files,
            "why": "%d changed module(s), %d test task(s)%s%s" % (
                len(changed), len(tasks), ", frontend tests" if frontend else "", notes)}


def _union_narrow(verdicts: dict, key: str, needs) -> list | None:
    """An advisory narrow scope of a batch: the union of the lanes' lists, and None as soon as one lane that needs the
    wide run (every :service:test, every vitest test) has no narrow list: the wide run covers it, so the batch stays wide."""
    merged: set[str] = set()
    for verdict in verdicts.values():
        if not needs(verdict):
            continue
        if verdict.get(key) is None:
            return None
        merged |= set(verdict[key])
    return sorted(merged) or None


def scope_for_lanes(lanes: dict[str, list[str]], repo: Path = REPO) -> dict:
    """The scope of a batch as the UNION of its lanes' scopes (module independence phase 2, step 1, D6). `lanes` maps a lane
    name to its changed paths. One lane that selects the full suite makes the batch full and names the lane; a lane with no
    changed paths adds nothing; no lane with any path is `full("no changed paths")`. The union is monotone: a task, module
    or flag one lane selects stays selected, so a batch is never scoped narrower than any single lane."""
    verdicts = {name: scope_for(paths, repo) for name, paths in lanes.items() if any(paths)}
    if not verdicts:
        return full("no changed paths")
    for name, verdict in verdicts.items():
        if verdict["scope"] != "scoped":
            return full("lane %s: %s" % (name, verdict["why"]))
    try:
        order = {module: index for index, module in enumerate(modules_of(repo))}
    except (OSError, ValueError) as error:
        return full("module graph unreadable: " + str(error)[:120])
    tasks = {task for verdict in verdicts.values() for task in verdict["gradle_tasks"]}
    tasks = sorted(tasks, key=lambda task: order.get(task.split(":")[1], len(order)))
    frontend = any(verdict["frontend"] for verdict in verdicts.values())
    union = {"scope": "scoped", "gradle_tasks": tasks, "frontend": frontend,
             "modules": sorted({m for v in verdicts.values() for m in v["modules"]}),
             "map_modules": sorted({m for v in verdicts.values() for m in v["map_modules"]}),
             "tools_suite": any(v["tools_suite"] for v in verdicts.values()),
             "compile_tasks": sorted({t for v in verdicts.values() for t in v["compile_tasks"]}),
             "service_test_filters": _union_narrow(verdicts, "service_test_filters", lambda v: ":service:test" in v["gradle_tasks"]),
             "frontend_related": _union_narrow(verdicts, "frontend_related", lambda v: v["frontend"]),
             "lanes": {name: verdict["why"] for name, verdict in verdicts.items()}}
    union["why"] = "union of %d lane scope(s): %d test task(s)%s" % (
        len(verdicts), len(tasks), ", frontend tests" if frontend else "")
    return union


def is_gate_data(path: str) -> bool:
    """The gate registry fixture, or any Flyway migration file (`**/db/migration/V*.sql`)."""
    return path == GATE_DATA_FIXTURE or bool(re.fullmatch(r"(?:.*/)?db/migration/V[^/]*\.sql", path))


def gate_list(paths: list[str], repo: Path = REPO, lanes: dict[str, list[str]] | None = None) -> dict:
    """The whole pretest test set for these changed paths: scope_for's Java/frontend selection plus the tooling checks
    and the project-plan reader test. Callers that know only the old keys keep working (the keys are added, not changed).
    `lanes` (a batch: lane name -> its paths) scopes the Java and frontend part as the union of the lanes' scopes."""
    verdict = scope_for(paths, repo) if lanes is None else scope_for_lanes(lanes, repo)
    paths = [p for lane in lanes.values() for p in lane] if lanes is not None else paths
    verdict["tool_tests"] = list(PRETEST_TOOL_TESTS)
    if any(is_gate_data(p) for p in paths if p):
        verdict["tool_tests"] += sorted(p.relative_to(repo).as_posix() for p in repo.glob(GATE_CONTRACT_TEST_GLOB))
    verdict["tool_tests"] += sorted({test for path, test in BOOKKEEPING_TOOL_TESTS.items()
                                     if path in paths and test not in verdict["tool_tests"]})
    verdict["tool_commands"] = [list(command) for command in PRETEST_TOOL_COMMANDS]
    verdict["project_plan_reader"] = any(p.startswith(PROJECT_PLAN_READER_PREFIX) for p in paths if p)
    return verdict


def _java_source(path: Path) -> str:
    return COMMENT_OR_STRING.sub(lambda m: m.group(1) or " ", path.read_text(encoding="utf-8", errors="replace"))


def _names(source: str, package: str, fqn: str) -> bool:
    """Whether Java `source` of `package` uses the class `fqn`: its simple name, and a way to resolve it (same package,
    an import of it or of its package, or the qualified name)."""
    owner, _, simple = fqn.rpartition(".")
    if simple not in source or not re.search(r"\b%s\b" % re.escape(simple), source):
        return False
    return (package == owner or re.search(r"\b%s\b" % re.escape(fqn), source) is not None
            or re.search(r"\bimport\s+%s\.\*\s*;" % re.escape(owner), source) is not None)


def changed_constants(repo: Path, base: str, head: str, paths: list[str]) -> dict[str, set[str]] | None:
    """main source path -> the names of the `static final` constants whose declaration line the diff adds, removes or
    changes; None when a diff cannot be read."""
    found: dict[str, set[str]] = {}
    for path in paths:
        if not MAIN_CLASS_RE.fullmatch(path):
            continue
        result = subprocess.run(["git", "diff", "-U0", "--no-renames", base, head, "--", path], cwd=str(repo),
                                capture_output=True, text=True, errors="replace", timeout=120)
        if result.returncode != 0:
            return None
        names = {name for line in result.stdout.splitlines()
                 if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
                 for name in CONSTANT_DECL.findall(line)}
        if names:
            found[path] = names
    return found


def affected_integration_tests(paths: list[str], repo: Path = REPO, constants: dict[str, set[str]] | None = None,
                               maximum: int = INTEGRATION_MAX_CLASSES) -> dict:
    """The integration test classes these changed paths can break: {"run": bool, "classes": [qualified names], "why"}.
    A class is affected when it names a changed main class (or changed integration-test source), when it is itself changed,
    or when it names a main class that reads a constant whose declaration changed (`constants`, changed_constants).
    `run` is False when nothing is affected, when the answer cannot be determined (only a test helper names the class) or
    when more than `maximum` classes are; `why` says which, so a report never reads as if the suite had run."""
    changed: dict[str, str] = {}                              # qualified name -> path
    for path in paths:
        match = MAIN_CLASS_RE.fullmatch(path)
        if match:
            name = match.group(1)
        elif path.startswith(INTEGRATION_TEST_ROOT) and path.endswith(".java"):
            name = path[len(INTEGRATION_TEST_ROOT):-len(".java")]
        else:
            continue
        if not name.endswith(("package-info", "module-info")):
            changed[name.replace("/", ".")] = path
    if not changed:
        return {"run": False, "classes": [], "why": "no changed Java class that an integration test could name"}
    tests, helpers = {}, {}
    root = repo / INTEGRATION_TEST_ROOT
    for file in sorted(root.rglob("*.java")):
        fqn = file.relative_to(root).as_posix()[:-len(".java")].replace("/", ".")
        source = _java_source(file)
        (tests if TEST_ANNOTATION.search(source) else helpers)[fqn] = source
    if not tests:
        return {"run": False, "classes": [], "why": "cannot be determined: no integration test source found"}
    targets = set(changed)
    wanted = {(fqn, name) for fqn, path in changed.items() for name in (constants or {}).get(path, ())}
    if wanted:
        for file in sorted(repo.glob("ui2/*/src/main/java/**/*.java")):
            raw = file.read_text(encoding="utf-8", errors="replace")
            if not any(name in raw for _fqn, name in wanted):
                continue
            source = COMMENT_OR_STRING.sub(lambda m: m.group(1) or " ", raw)
            reader = MAIN_CLASS_RE.fullmatch(file.relative_to(repo).as_posix()).group(1).replace("/", ".")
            for fqn, name in wanted:
                simple = fqn.rpartition(".")[2]
                if (re.search(r"\b%s\.%s\b" % (re.escape(simple), name), source) and _names(source, reader.rpartition(".")[0], fqn)) \
                        or (re.search(r"\bimport\s+static\s+%s\.(?:%s|\*)\s*;" % (re.escape(fqn), name), source)
                            and re.search(r"\b%s\b" % name, source)):
                    targets.add(reader)
    classes, only_helpers = [], set()
    for fqn, source in tests.items():
        package = fqn.rpartition(".")[0]
        if fqn in changed or any(_names(source, package, target) for target in targets):
            classes.append(fqn)
    for target in changed:
        if not any(target == fqn or _names(source, fqn.rpartition(".")[0], target) for fqn, source in tests.items()) \
                and any(_names(source, fqn.rpartition(".")[0], target) for fqn, source in helpers.items()):
            only_helpers.add(target.rpartition(".")[2])
    unknown = ("; not determined for %s (named only by test helper sources)" % ", ".join(sorted(only_helpers))
               if only_helpers else "")
    simple = ", ".join(c.rpartition(".")[2] for c in classes[:maximum]) \
        + (" (+%d more)" % (len(classes) - maximum) if len(classes) > maximum else "")
    if len(classes) > maximum:
        return {"run": False, "classes": classes, "why": "%d integration classes name a changed class, more than %d: none "
                "run (%s)%s" % (len(classes), maximum, simple, unknown)}
    if not classes:
        return {"run": False, "classes": [], "why": ("cannot be determined: " + unknown[2:]) if only_helpers else
                "no integration test class names one of the %d changed class(es)" % len(changed)}
    return {"run": True, "classes": classes, "why": "%d integration class(es) name a changed class: %s%s" % (
        len(classes), simple, unknown)}


def changed_paths(repo: Path, base: str, branch: str) -> list[str] | None:
    result = subprocess.run(["git", "diff", "--name-only", "--no-renames", "-z", base + "..." + branch],
                            cwd=str(repo), capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        return None
    return [p for p in result.stdout.split("\0") if p]


def lane_paths(repo: Path, base: str, branch: str, refs: list[str]) -> dict[str, list[str]] | None:
    """lane ref -> its own changed paths (merge-base diff against `base`), plus a `(batch-only)` group for any path the
    batch diff has that no lane diff has (a rebase, a renumbered migration, a re-rendered index). None when any diff fails or
    no lane is named: the caller then scopes the whole batch diff, which describes the same tree."""
    batch = changed_paths(repo, base, branch)
    if batch is None or not refs:
        return None
    lanes: dict[str, list[str]] = {}
    for ref in refs:
        paths = changed_paths(repo, base, ref)
        if paths is None:
            return None
        lanes[ref] = paths
    extra = sorted(set(batch) - {p for paths in lanes.values() for p in paths})
    if extra:
        lanes["(batch-only)"] = extra
    return lanes


def related_of(verdict: dict, repo: Path, base: str, head: str = "HEAD") -> dict:
    """related_scope.select for this verdict (PO 2026-12-25: by day only the tests related to the change). The verdict's
    own keys stay the wide selection; a module that cannot be loaded leaves it wide."""
    try:
        here = str(Path(__file__).resolve().parent)
        if here not in sys.path:
            sys.path.insert(0, here)
        import related_scope
        return related_scope.select(verdict, repo, base, head)
    except Exception as error:  # fail closed
        return {"on": False, "why": "selection error: %s" % type(error).__name__}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", type=Path, default=REPO)
    parser.add_argument("--base", default="origin/main")
    parser.add_argument("--branch", default="HEAD")
    parser.add_argument("--paths-from-stdin", action="store_true")
    parser.add_argument("--full", action="store_true", help="force the full suite")
    parser.add_argument("--lane", action="append", default=[], metavar="REF",
                        help="a batch lane's branch (repeatable): the scope is the union of the lanes' scopes; a lane whose "
                             "diff cannot be read falls back to the whole batch diff")
    args = parser.parse_args(argv)
    if args.paths_from_stdin:
        paths = sys.stdin.read().splitlines()
    else:
        paths = changed_paths(args.repo, args.base, args.branch)
    if paths is None:
        verdict = gate_list([], args.repo)
        verdict.update(full("git diff failed"))
        verdict["project_plan_reader"] = True          # fail closed: the diff is unknown
    else:
        lanes = lane_paths(args.repo, args.base, args.branch, args.lane) if args.lane and not args.paths_from_stdin else None
        verdict = gate_list(paths, args.repo, lanes)
        if args.full:
            verdict.update(full("--full requested"))
    if args.full or args.paths_from_stdin or paths is None:
        verdict["related"] = {"on": False, "why": "no related selection without a diff, or with --full"}
    else:
        verdict["related"] = related_of(verdict, args.repo, args.base, args.branch)
    print("test selection: %s | %s" % ("related" if verdict["related"]["on"] else "wide (%s)" % verdict["related"]["why"],
                                       verdict["related"].get("nightly", "nightly: not asked")), file=sys.stderr)
    print(json.dumps(verdict))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
