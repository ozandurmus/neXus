"""Module independence phase 2, step 1 (PO decision D6, 2026-12-07): test-scope tooling.

Bookkeeping files select only their own tool checks, `tools/**` selects tools/tests, `ui2/architecture-tests/**` selects
:architecture-tests, `ui2/integration-tests/**` selects a compile of that module; the two Gradle test modules roll no
workload; a batch is scoped as the union of its lanes' scopes; and a path nothing maps still runs the full suite. Synthetic
paths only; the git tests build a throw-away repository."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import pretest_scope as ps  # noqa: E402
import standalone_orchestrate as sa  # noqa: E402

J = "com/securityexpert/nexus/ui2/"
ARCH = [":architecture-tests:test"]
SERVICE_POLICY = "ui2/service/src/main/java/" + J + "service/policy/PolicyQueryService.java"
WORKER_POLICY = "ui2/worker-policy/src/main/java/" + J + "worker/policy/CheckPointPolicyRuleParser.java"
PERSISTENCE_SHARED = "ui2/persistence/src/main/java/" + J + "persistence/Synthetic.java"
FRONTEND = "ui2/frontend/src/product-modules/policy/PolicyScreen.tsx"


def scoped(paths):
    verdict = ps.scope_for(paths, ROOT)
    assert verdict["scope"] == "scoped", verdict["why"]
    return verdict


def is_full(paths, why=""):
    verdict = ps.scope_for(paths, ROOT)
    assert verdict["scope"] == "full" and why in verdict["why"], verdict
    assert verdict["gradle_tasks"] == [] and verdict["frontend"] is True


# ------------------------------------------------------------------------------------- the five rules, one by one

@pytest.mark.parametrize("paths", [
    ["project/archive/backlog_terminal.json"],
    ["project/roadmap.json", "project/backlog.json", "project/build_history.json"],
    ["docs/repo_inventory.csv"],
    ["project/archive/backlog_terminal.json", "docs/repo_inventory.csv", "docs/design/X.md", "CURRENT_STATE.md"],
])
def test_bookkeeping_files_select_only_their_own_checks(paths):
    verdict = scoped(paths)
    assert verdict["gradle_tasks"] == ARCH and verdict["frontend"] is False
    assert verdict["modules"] == [] and verdict["tools_suite"] is False and verdict["compile_tasks"] == []
    gate = ps.gate_list(paths, ROOT)
    assert gate["scope"] == "scoped" and gate["project_plan_reader"] is any(p.startswith("project/") for p in paths)


def test_the_repository_inventory_adds_the_discovery_test_and_project_files_do_not():
    discovery = "tools/tests/test_live_tooling_discovery.py"
    assert (ROOT / discovery).is_file()
    assert ps.gate_list(["docs/repo_inventory.csv"], ROOT)["tool_tests"] == list(ps.PRETEST_TOOL_TESTS) + [discovery]
    assert ps.gate_list(["project/backlog.json"], ROOT)["tool_tests"] == list(ps.PRETEST_TOOL_TESTS)
    both = ps.gate_list(["docs/repo_inventory.csv", "project/backlog.json"], ROOT)
    assert both["tool_tests"] == list(ps.PRETEST_TOOL_TESTS) + [discovery] and both["project_plan_reader"] is True


@pytest.mark.parametrize("paths", [
    ["tools/delivery/hosta_deploy.sh"],
    ["tools/tests/test_pretest_test_scopes.py", "tools/security/aiview_leak_audit/routes.json"],
    ["tools/delivery/ops/jt.sh", "tools/README.md"],
])
def test_tools_select_tools_tests_only(paths):
    verdict = scoped(paths)
    assert verdict["tools_suite"] is True
    assert verdict["gradle_tasks"] == ARCH and verdict["frontend"] is False and verdict["modules"] == []


@pytest.mark.parametrize("path", [
    "ui2/architecture-tests/src/test/java/" + J + "architecture/Ui2ArchitectureTest.java",
    "ui2/architecture-tests/build.gradle.kts",
    "ui2/architecture-tests/gradle.lockfile",
])
def test_architecture_tests_select_only_themselves_and_their_build_files_are_not_shared(path):
    verdict = scoped([path])
    assert verdict["gradle_tasks"] == ARCH and verdict["frontend"] is False
    assert verdict["compile_tasks"] == [] and verdict["tools_suite"] is False and verdict["modules"] == []


@pytest.mark.parametrize("path", [
    "ui2/integration-tests/src/test/java/" + J + "integration/SyntheticIT.java",
    "ui2/integration-tests/build.gradle.kts",
    "ui2/integration-tests/gradle.lockfile",
])
def test_integration_tests_select_a_compile_of_that_module_only(path):
    verdict = scoped([path])
    assert verdict["compile_tasks"] == [":integration-tests:compileTestJava"]
    # The pod runner takes only :<module>:test tasks and never :integration-tests:test (it needs a database), so the
    # task list carries the architecture tests alone and the compile rides in its own key.
    assert verdict["gradle_tasks"] == ARCH and ":integration-tests:test" not in verdict["gradle_tasks"]
    assert verdict["frontend"] is False and verdict["modules"] == []


def test_every_gradle_task_the_scope_emits_is_one_the_pod_runner_accepts():
    import hosta_test_run_remote as remote
    for paths in (["project/x.json"], ["tools/x.py"], ["ui2/architecture-tests/build.gradle.kts"],
                  ["ui2/integration-tests/build.gradle.kts"], [SERVICE_POLICY, "tools/x.py"]):
        tasks = scoped(paths)["gradle_tasks"]
        assert remote.validate_scope({"java": "scoped", "tasks": tasks, "integration": False, "vitest": False})


# --------------------------------------------------------------------------------------------------- fail closed

@pytest.mark.parametrize("path", [
    "scripts/argon_task.py", "deploy/ui2-test/40-test-run-job.yaml", "ui2/Containerfile", "ui2/gradle/libs.versions.toml",
    "ui2/settings.gradle.kts", "ui2/MODULE_MAP.yaml", "ui2/frontend/browser-tests/policy.spec.ts", ".github/workflows/x.yml",
    "docs/other.csv", "docs/repo_inventory.csv.bak", "projectx/a.json", "toolsx/a.py", "pytest.ini", "Makefile",
    "ui2/architecture-tests-extra/build.gradle.kts", "ui2/integration-testsx/a.java",
])
def test_a_path_nothing_maps_still_selects_the_full_suite(path):
    is_full([path], "outside the module map")
    is_full(["project/backlog.json", "tools/x.py", "ui2/architecture-tests/build.gradle.kts", path], "outside the module map")


def test_a_shared_path_beside_the_new_kinds_is_still_full():
    is_full(["project/backlog.json", "tools/x.py", PERSISTENCE_SHARED], "shared path")
    is_full(["tools/x.py", "ui2/service/src/main/resources/db/migration/V999__synthetic.sql"], "shared path")


def test_empty_unusual_and_traversal_paths_are_still_full():
    is_full([], "no changed paths")
    for path in ("../tools/x.py", "/tools/x.py", "tools//x.py", "tools/./x.py", "tools\\x.py"):
        is_full(["project/backlog.json", path], "unusual path")


def test_kinds_combine_with_module_changes_by_union():
    verdict = scoped(["tools/x.py", "project/archive/x.json", WORKER_POLICY, FRONTEND])
    assert verdict["tools_suite"] is True and verdict["frontend"] is True and verdict["modules"] == ["worker-policy"]
    assert ":worker-policy:test" in verdict["gradle_tasks"] and ":architecture-tests:test" in verdict["gradle_tasks"]
    assert ":persistence:test" not in verdict["gradle_tasks"]
    again = scoped([WORKER_POLICY, FRONTEND])
    assert again["gradle_tasks"] == verdict["gradle_tasks"] and again["tools_suite"] is False


def test_a_test_module_with_a_dependent_or_no_settings_entry_is_full(monkeypatch):
    real = ps.dependencies(ROOT)
    assert not any({"architecture-tests", "integration-tests"} & deps for deps in real.values())
    monkeypatch.setattr(ps, "dependencies", lambda repo=ROOT, modules=None: {**real, "service": real["service"] | {"integration-tests"}})
    is_full(["ui2/integration-tests/build.gradle.kts"], "has dependents")
    is_full(["project/backlog.json", "ui2/integration-tests/src/test/java/A.java"], "has dependents")
    monkeypatch.setattr(ps, "dependencies", lambda repo=ROOT, modules=None: real)
    monkeypatch.setattr(ps, "modules_of", lambda repo=ROOT: [m for m in real if m != "architecture-tests"])
    monkeypatch.setattr(ps, "dependencies", lambda repo=ROOT, modules=None: {m: d for m, d in real.items() if m != "architecture-tests"})
    is_full(["ui2/architecture-tests/build.gradle.kts"], "unknown or has dependents")


# ------------------------------------------------------------------------------------------------- the map section

def test_the_maps_test_scopes_are_exactly_the_five_rules_and_name_things_that_exist():
    module_map = ps.load_module_map(ROOT)
    assert dict(module_map.test_scopes) == {
        "project/": "bookkeeping", "docs/repo_inventory.csv": "bookkeeping", "tools/": "tools",
        "ui2/architecture-tests/": "architecture", "ui2/integration-tests/": "compile"}
    for prefix, _kind in module_map.test_scopes:
        assert (ROOT / prefix).exists(), prefix
    # Longest prefix first, and no path of the Java module rules is shadowed by a test scope.
    assert [len(p) for p, _ in module_map.test_scopes] == sorted((len(p) for p, _ in module_map.test_scopes), reverse=True)
    assert not [rule.prefix for rule in module_map.rules if module_map.test_scope_of(rule.prefix) is not None]
    assert module_map.test_scope_of("docs/repo_inventory.csv.bak") is None and module_map.test_scope_of("tools") is None


def _map_with(extra):
    data = ps.parse_yaml_subset((ROOT / ps.MODULE_MAP_PATH).read_text(encoding="utf-8"))
    data["test_scopes"] = extra
    return data


@pytest.mark.parametrize("entry", [
    {"prefix": "tools/", "kind": "elsewhere"},
    {"prefix": "tools/"},
    {"prefix": "tools/", "kind": "tools", "module": "policy"},
    {"prefix": "/tools/", "kind": "tools"},
    {"prefix": "tools/../ui2/", "kind": "tools"},
    {"prefix": "", "kind": "tools"},
    {"prefix": "ui2/architecture-tests/src/", "kind": "architecture"},     # a Gradle kind names one module directory
    {"prefix": "ui2/service/", "kind": "tools"},                             # overlaps a module rule
    {"prefix": "ui2/", "kind": "tools"},
])
def test_a_malformed_test_scope_entry_is_a_map_error(entry):
    with pytest.raises(ps.ModuleMapError):
        ps.ModuleMap(_map_with([entry]))


def test_two_test_scopes_may_not_overlap():
    with pytest.raises(ps.ModuleMapError):
        ps.ModuleMap(_map_with([{"prefix": "tools/", "kind": "tools"}, {"prefix": "tools/delivery/", "kind": "tools"}]))


def test_a_map_without_test_scopes_leaves_those_paths_unmapped(monkeypatch):
    monkeypatch.setattr(ps, "load_module_map", lambda repo=ROOT: ps.ModuleMap(_map_with([])))
    is_full(["tools/x.py"], "outside the module map")
    is_full(["project/backlog.json"], "outside the module map")


def test_the_other_map_readers_are_unaffected_by_the_section():
    module_map = ps.load_module_map(ROOT)
    assert module_map.rule_for("tools/x.py") is None and module_map.rule_for("project/x.json") is None
    assert module_map.rule_for("ui2/integration-tests/build.gradle.kts") is None
    assert sa.deploy_plan(["ui2/service/src/main/java/" + J + "service/policy/PolicyQueryService.java"])["targets"] == ("service",)


# --------------------------------------------------------------------------------- no workload rolls for test trees

@pytest.mark.parametrize("path", [
    "ui2/integration-tests/build.gradle.kts", "ui2/integration-tests/gradle.lockfile",
    "ui2/integration-tests/src/test/java/" + J + "integration/SyntheticIT.java",
    "ui2/architecture-tests/build.gradle.kts", "ui2/architecture-tests/src/test/java/A.java",
])
def test_the_two_gradle_test_modules_roll_no_workload(path):
    assert sa.is_no_runtime_path(path)
    plan = sa.deploy_plan([path])
    assert plan["all"] is False and plan["targets"] == () and plan["no_runtime"] is True
    assert sa.deploy_plan([path, SERVICE_POLICY])["targets"] == ("service",)


@pytest.mark.parametrize("path", [
    "ui2/integration-testsx/build.gradle.kts", "ui2/architecture-tests-extra/a.java", "ui2/integration-test/a.java",
    "ui2/service/build.gradle.kts", "ui2/platform-core/gradle.lockfile",
])
def test_neighbouring_and_shared_paths_still_roll_everything(path):
    assert not sa.is_no_runtime_path(path)
    assert sa.deploy_plan([path])["all"] is True


# --------------------------------------------------------------------------------- batch scope: union of lane scopes

LANES_OK = {
    "lane-a": ["project/archive/backlog_terminal.json", "docs/repo_inventory.csv", "tools/delivery/x.py"],
    "lane-b": [SERVICE_POLICY, FRONTEND, "project/backlog.json"],
    "lane-c": [WORKER_POLICY, "ui2/integration-tests/build.gradle.kts"],
}


def test_a_batch_is_the_union_of_its_lanes():
    union = ps.scope_for_lanes(LANES_OK, ROOT)
    singles = [ps.scope_for(paths, ROOT) for paths in LANES_OK.values()]
    assert union["scope"] == "scoped" and set(union["lanes"]) == set(LANES_OK)
    assert set(union["gradle_tasks"]) == {t for v in singles for t in v["gradle_tasks"]}
    assert union["frontend"] is True and union["tools_suite"] is True
    assert union["compile_tasks"] == [":integration-tests:compileTestJava"]
    assert union["modules"] == sorted({m for v in singles for m in v["modules"]})
    assert union["gradle_tasks"] == sorted(union["gradle_tasks"], key=lambda t: ps.modules_of(ROOT).index(t.split(":")[1]))


@pytest.mark.parametrize("lanes", [
    LANES_OK,
    {"a": ["project/x.json"], "b": ["tools/x.py"], "c": ["ui2/architecture-tests/build.gradle.kts"]},
    {"a": [WORKER_POLICY], "b": [SERVICE_POLICY], "c": []},
    {"a": [FRONTEND], "b": ["docs/design/X.md"]},
])
def test_the_union_of_lane_scopes_equals_the_scope_of_the_joined_paths(lanes):
    joined = [p for paths in lanes.values() for p in paths]
    flat, union = ps.scope_for(joined, ROOT), ps.scope_for_lanes(lanes, ROOT)
    for key in ("scope", "gradle_tasks", "frontend", "modules", "map_modules", "tools_suite", "compile_tasks"):
        assert union[key] == flat[key], key


def test_one_full_lane_makes_the_batch_full_and_names_the_lane():
    for bad, why in ((["scripts/x.py"], "outside the module map"), ([PERSISTENCE_SHARED], "shared path")):
        verdict = ps.scope_for_lanes({**LANES_OK, "lane-bad": bad}, ROOT)
        assert verdict["scope"] == "full" and verdict["why"].startswith("lane lane-bad: ") and why in verdict["why"]
        assert verdict["gradle_tasks"] == [] and verdict["frontend"] is True


def test_a_batch_without_any_changed_path_is_full():
    for lanes in ({}, {"a": []}, {"a": [], "b": [""]}):
        assert ps.scope_for_lanes(lanes, ROOT)["scope"] == "full"


def test_an_empty_lane_adds_nothing_to_a_scoped_batch():
    assert ps.scope_for_lanes({"a": ["project/x.json"], "b": []}, ROOT)["gradle_tasks"] == ARCH


def test_gate_list_takes_the_lanes_and_keeps_every_other_key():
    lanes = {"a": ["docs/repo_inventory.csv"], "b": ["project/backlog.json"]}
    gate = ps.gate_list([], ROOT, lanes)
    assert gate["scope"] == "scoped" and gate["project_plan_reader"] is True
    assert gate["tool_tests"] == list(ps.PRETEST_TOOL_TESTS) + ["tools/tests/test_live_tooling_discovery.py"]
    assert gate["tool_commands"] == [list(c) for c in ps.PRETEST_TOOL_COMMANDS]
    assert ps.gate_list([], ROOT, {"a": ["scripts/x.py"]})["scope"] == "full"


# ------------------------------------------------------------ the CLI against a throw-away repository with real lanes

def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def batch_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for source in [ROOT / ps.MODULE_MAP_PATH, ROOT / "ui2/settings.gradle.kts", *ROOT.glob("ui2/*/build.gradle.kts")]:
        target = repo / source.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(source, target)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "lane@example.invalid")
    git(repo, "config", "user.name", "lane")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")

    def lane(name, files):
        git(repo, "checkout", "-q", "-b", name, base)
        for relative in files:
            (repo / relative).parent.mkdir(parents=True, exist_ok=True)
            (repo / relative).write_text(name + "\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", name)

    lane("lane-books", ["project/archive/backlog_terminal.json", "docs/repo_inventory.csv"])
    lane("lane-tools", ["tools/delivery/x.py"])
    lane("lane-java", ["ui2/service/src/main/java/" + J + "service/policy/A.java"])
    git(repo, "checkout", "-q", "-b", "batch", base)
    for name in ("lane-books", "lane-tools", "lane-java"):
        git(repo, "merge", "-q", "--no-ff", "-m", "batch " + name, name)
    return repo


def cli(repo, *args):
    out = subprocess.run([sys.executable, str(ROOT / "tools/delivery/pretest_scope.py"), "--repo", str(repo), "--base", "main",
                          "--branch", "batch", *args], capture_output=True, text=True, check=True)
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_the_cli_scopes_a_batch_as_the_union_of_its_lanes(batch_repo):
    verdict = cli(batch_repo, "--lane", "lane-books", "--lane", "lane-tools", "--lane", "lane-java")
    assert verdict["scope"] == "scoped" and set(verdict["lanes"]) == {"lane-books", "lane-tools", "lane-java"}
    assert ":service:test" in verdict["gradle_tasks"] and ":architecture-tests:test" in verdict["gradle_tasks"]
    assert verdict["tools_suite"] is True and verdict["project_plan_reader"] is True
    assert "tools/tests/test_live_tooling_discovery.py" in verdict["tool_tests"]


def test_the_cli_whole_diff_and_lane_runs_agree_on_what_to_test(batch_repo):
    lanes = cli(batch_repo, "--lane", "lane-books", "--lane", "lane-tools", "--lane", "lane-java")
    whole = cli(batch_repo)
    assert "lanes" not in whole
    for key in ("scope", "gradle_tasks", "frontend", "modules", "tools_suite", "compile_tasks", "tool_tests",
                "project_plan_reader"):
        assert lanes[key] == whole[key], key


def test_a_lane_whose_diff_cannot_be_read_falls_back_to_the_whole_batch_diff(batch_repo):
    verdict = cli(batch_repo, "--lane", "lane-books", "--lane", "lane-does-not-exist")
    assert "lanes" not in verdict and verdict == cli(batch_repo)


def test_a_path_only_the_batch_has_is_scoped_as_its_own_group_and_fails_closed(batch_repo):
    git(batch_repo, "checkout", "-q", "batch")
    (batch_repo / "scripts").mkdir()
    (batch_repo / "scripts/rebase_fallout.py").write_text("x\n")
    git(batch_repo, "add", "-A")
    git(batch_repo, "commit", "-q", "-m", "fallout")
    verdict = cli(batch_repo, "--lane", "lane-books", "--lane", "lane-tools", "--lane", "lane-java")
    assert verdict["scope"] == "full" and verdict["why"].startswith("lane (batch-only): ")
    # A batch-only path the map knows is carried by its own group, not dropped.
    git(batch_repo, "rm", "-q", "-f", "scripts/rebase_fallout.py")
    (batch_repo / "project").mkdir(exist_ok=True)
    (batch_repo / "project/QUEUE.json").write_text("{}\n")
    git(batch_repo, "add", "-A")
    git(batch_repo, "commit", "-q", "-m", "bookkeeping fallout")
    verdict = cli(batch_repo, "--lane", "lane-books", "--lane", "lane-tools", "--lane", "lane-java")
    assert verdict["scope"] == "scoped" and "(batch-only)" in verdict["lanes"]


def test_one_unmapped_lane_makes_the_cli_batch_full(batch_repo):
    git(batch_repo, "checkout", "-q", "-b", "lane-bad", "main")
    (batch_repo / "deploy").mkdir()
    (batch_repo / "deploy/x.yaml").write_text("x\n")
    git(batch_repo, "add", "-A")
    git(batch_repo, "commit", "-q", "-m", "bad")
    git(batch_repo, "checkout", "-q", "batch")
    git(batch_repo, "merge", "-q", "--no-ff", "-m", "batch bad", "lane-bad")
    verdict = cli(batch_repo, "--lane", "lane-books", "--lane", "lane-bad")
    assert verdict["scope"] == "full" and verdict["why"].startswith("lane lane-bad: ")


def test_the_cli_ignores_lanes_when_paths_come_from_stdin():
    out = subprocess.run([sys.executable, str(ROOT / "tools/delivery/pretest_scope.py"), "--paths-from-stdin", "--lane", "nope"],
                         input="project/backlog.json\n", capture_output=True, text=True, check=True)
    verdict = json.loads(out.stdout.strip().splitlines()[-1])
    assert verdict["scope"] == "scoped" and "lanes" not in verdict


# --------------------------------------------------------------------------------------------- the ship script

SHIPQ3 = (ROOT / "tools/delivery/ops/shipq3.sh").read_text(encoding="utf-8")


def test_shipq3_names_every_item_branch_as_a_lane_and_reads_the_items_first():
    assert subprocess.run(["bash", "-n", str(ROOT / "tools/delivery/ops/shipq3.sh")]).returncode == 0
    assert SHIPQ3.index("\nITEMS=${NEXUS_SHIP_ITEMS-") < SHIPQ3.index("LANE_ARGS=()") < SHIPQ3.index("SCOPE=$(cd $W")
    scope_line, = [line for line in SHIPQ3.splitlines() if line.startswith("SCOPE=$(cd $W")]
    assert 'pretest_scope.py --repo $W --base $M --branch HEAD ${LANE_ARGS[@]+"${LANE_ARGS[@]}"}' in scope_line
    assert SHIPQ3.count("pretest_scope.py") == 2        # one call (plus the comment naming it): the scope is computed once
    assert SHIPQ3.index("\nITEMS=${NEXUS_SHIP_ITEMS-") == SHIPQ3.rindex("\nITEMS=${NEXUS_SHIP_ITEMS-")
    assert '[ "${NEXUS_PRETEST_FULL:-0}" = 1 ] && SCOPE=\'{"scope": "full"}\'' in SHIPQ3
    assert '[ "${NEXUS_PRETEST_FULL:-0}" = 1 ] && ITEMS=""' in SHIPQ3


def test_the_lane_args_block_builds_one_flag_per_entry_and_survives_an_empty_batch(tmp_path):
    block = re.search(r"^LANE_ARGS=\(\)\n.*?^fi\n", SHIPQ3, re.S | re.M).group(0)
    (tmp_path / "a.ship").write_text("name=a\nbranch=lane/a\n")
    (tmp_path / "b.ship").write_text("name=b\nbranch=lane/old\nbranch=lane/b\n")
    (tmp_path / "c.ship").write_text("name=c\n")                                  # no branch: no flag, never a bare --lane
    (tmp_path / "ignored.txt").write_text("branch=lane/x\n")

    def run(items):
        script = 'set -u\nITEMS=%s\n%s\nfor a in ${LANE_ARGS[@]+"${LANE_ARGS[@]}"}; do printf "<%%s>" "$a"; done\n' % (json.dumps(items), block)
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout

    assert run(str(tmp_path)) == "<--lane><lane/a><--lane><lane/b>"
    assert run("") == "" and run(str(tmp_path / "missing")) == ""
    assert run(str(tmp_path / "empty-dir-that-does-not-exist")) == ""


# ------------------------------------------------------------------ the replay of recent batches, as a path table

BATCHES = {   # shape of the batches measured on 2026-12-07 (baseline doc), synthetic names
    "books-only": (["project/archive/backlog_terminal.json", "docs/repo_inventory.csv", "project/QUEUE.md"], False),
    "ui-lane": ([FRONTEND, SERVICE_POLICY, "project/archive/backlog_terminal.json", "docs/repo_inventory.csv"], False),
    "tools-lane": (["tools/delivery/module_deploy.py", "tools/tests/test_module_map.py", "project/backlog.json"], False),
    "integration-build": (["ui2/integration-tests/build.gradle.kts", "project/archive/backlog_terminal.json"], False),
    "architecture-lane": (["ui2/architecture-tests/src/test/java/A.java", "docs/repo_inventory.csv"], False),
    "persistence-shared": ([PERSISTENCE_SHARED, "project/backlog.json"], True),
    "migration": (["ui2/service/src/main/resources/db/migration/V999__synthetic.sql", "tools/x.py"], True),
    "deploy-manifest": (["deploy/ui2-test/40-test-run-job.yaml", "project/backlog.json"], True),
}


@pytest.mark.parametrize("name", sorted(BATCHES))
def test_recent_batch_shapes_select_full_only_for_a_shared_or_unmapped_path(name):
    paths, expect_full = BATCHES[name]
    assert (ps.scope_for(paths, ROOT)["scope"] == "full") is expect_full


# ------------------------------------------------------------------------------- tests that read another module's source

def test_a_controller_change_also_runs_the_command_line_parity_tests():
    """Ship D20261224-40: a new zone matrix route shipped without its command because :cli was not selected."""
    controller = "ui2/service/src/main/java/" + J + "service/zonematrix/ZoneMatrixController.java"
    assert (ROOT / controller).is_file()
    assert ":cli:test" in scoped([controller])["gradle_tasks"]
    assert ps.source_readers([controller], ROOT, ps.modules_of(ROOT)) >= {"cli"}


def test_a_file_no_other_module_reads_adds_no_module_and_a_test_file_counts_never():
    modules = ps.modules_of(ROOT)
    assert ps.source_readers(["ui2/service/src/main/java/" + J + "service/policy/NoTestNamesThisFile.java"], ROOT, modules) == set()
    assert ps.source_readers(["ui2/service/src/test/java/" + J + "service/zonematrix/ZoneMatrixController.java"], ROOT, modules) == set()
    assert ps.source_readers(["docs/design/X.md"], ROOT, modules) == set()


def test_a_module_that_reads_only_its_own_source_is_not_a_reader(tmp_path):
    own = tmp_path / "ui2/cli/src/test/java/OwnTest.java"
    own.parent.mkdir(parents=True)
    own.write_text('Path.of("src", "main", "Alpha.java");')
    other = tmp_path / "ui2/worker-core/src/test/java/OtherTest.java"
    other.parent.mkdir(parents=True)
    other.write_text('Path.of("../cli/src/main/java/x/Alpha.java");')
    assert ps.source_readers(["ui2/cli/src/main/java/x/Alpha.java"], tmp_path, ["cli", "worker-core"]) == {"worker-core"}


def test_a_file_name_in_fixture_text_without_its_module_is_not_a_reader(tmp_path):
    test = tmp_path / "ui2/service/src/test/java/SummaryTest.java"
    test.parent.mkdir(parents=True)
    test.write_text('finding(root, "src/A.java");')
    assert ps.source_readers(["ui2/worker-policy/src/main/java/x/A.java"], tmp_path, ["service", "worker-policy"]) == set()
