"""By day only the tests related to a change (PO 2026-12-25; tools/delivery/related_scope.py): one test per rule, over a
small synthetic repository, and the readers of the answer (hosta_test_run, the job env, the harness plan, the ship pretest)."""
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OPS, ROOT  # noqa: E402
from test_hosta_test_run import IMAGE, JAVA, RUN_NAME, calls, pod, run_pod, template  # noqa: E402,F401

sys.path.insert(0, str(OPS))
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import hosta_test_run as driver  # noqa: E402
import hosta_test_run_remote as remote  # noqa: E402
import jt_hosta  # noqa: E402
import lane_harness  # noqa: E402
import pretest_scope  # noqa: E402
import related_scope  # noqa: E402
import test_shards  # noqa: E402

BASE_PACKAGE = "com.securityexpert.nexus.ui2."
MODULE_MAP = """version: 1
all_deploy_targets: [service]
ui_deploy_targets: [service]
always_gradle_tests: []
general_fallback_targets: [service]
shared_suffixes: [build.gradle.kts]
modules:
  core: {gradle_tests: [":service:test"], deploy_targets: [service], ui_bundle: false, shared: false}
paths:
  - {prefix: ui2/service/, module: core}
test_scopes:
  - {prefix: project/, kind: bookkeeping}
  - {prefix: tools/, kind: tools}
"""
NOW = dt.datetime(2026, 12, 26, 12, 0, tzinfo=dt.timezone.utc)


def jpath(module, tree, name):
    return "ui2/%s/src/%s/java/com/securityexpert/nexus/ui2/%s.java" % (module, tree, name.replace(".", "/"))


def main_class(package, name, body=""):
    return "package %s%s;\nclass %s { %s }\n" % (BASE_PACKAGE, package, name, body)


def java_test(package, name, body="", imports=(), head=""):
    lines = "".join("import %s%s;\n" % (BASE_PACKAGE, i) for i in imports)
    return "package %s%s;\n%s%sclass %s { @Test void works() { %s } }\n" % (BASE_PACKAGE, package, lines, head, name, body)


class Repo:
    def __init__(self, root: Path):
        self.root = root
        self.git("init", "-q", "-b", "main")
        self.write("ui2/settings.gradle.kts", 'include(\n  "service", "engine", "architecture-tests", "integration-tests"\n)\n')
        for module in ("service", "engine", "architecture-tests", "integration-tests"):
            self.write("ui2/%s/build.gradle.kts" % module, "// %s\n" % module)
        self.write("ui2/MODULE_MAP.yaml", MODULE_MAP)
        # Changed -> used directly by User -> used by Far (two steps: not selected).
        self.write(jpath("service", "main", "core.Changed"), main_class("core", "Changed"))
        self.write(jpath("service", "main", "core.User"), main_class("core", "User", "Changed changed;"))
        self.write(jpath("service", "main", "core.Far"), main_class("core", "Far", "User user;"))
        for name in ("ChangedTest", "UserTest", "FarTest", "UnrelatedTest", "OtherTest", "ThirdTest"):
            body = {"ChangedTest": "Changed c;", "UserTest": "User u;", "FarTest": "Far f;"}.get(name, "")
            self.write(jpath("service", "test", "core." + name), java_test("core", name, body))
        self.write(jpath("service", "test", "service.security.LoginTest"), java_test("service.security", "LoginTest"))
        self.write(jpath("service", "test", "api.ViewMaskingTest"), java_test("api", "ViewMaskingTest"))
        self.write(jpath("service", "test", "boot.StartTest"), java_test("boot", "StartTest", head="@SpringBootTest\n"))
        self.write(jpath("service", "test", "scan.ScanTest"),
                   java_test("scan", "ScanTest", 'Files.walk(Path.of("src/main"));'))
        self.write(jpath("service", "test", "db.StoreMigrationTest"), java_test("db", "StoreMigrationTest"))
        for i in range(3):
            self.write(jpath("engine", "test", "engine.Engine%dTest" % i), java_test("engine", "Engine%dTest" % i))
        self.write(jpath("architecture-tests", "test", "architecture.ArchTest"), java_test("architecture", "ArchTest"))
        self.write("ui2/frontend/src/Panel.tsx", "export const Panel = 1;\n")
        self.write("ui2/frontend/src/Page.tsx", "import { Panel } from './Panel';\nexport const Page = Panel;\n")
        self.write("ui2/frontend/src/theme.css", "a {}\n")
        self.write("ui2/frontend/tests/Panel.test.tsx", "import '../src/Panel';\nit('a', () => {});\n")
        self.write("ui2/frontend/tests/Other.test.tsx", "it('b', () => {});\n")
        self.write("ui2/frontend/tests/previewMasking.test.ts", "it('c', () => {});\n")
        self.write("ui2/frontend/tests/lint.test.ts", "readdirSync('.'); it('d', () => {});\n")
        self.write("ui2/frontend/tests/words.test.ts", "readFileSync('../src/Page.tsx'); it('e', () => {});\n")
        self.write("ui2/frontend/tests/setup.ts", "export {};\n")
        self.commit("base")
        self.git("tag", "base")

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t" + "@" + "localhost", *args],
                       check=True, capture_output=True)

    def write(self, path, text):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)

    def commit(self, message="change"):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def select(self, scope="scoped", frontend=True, tasks=(":service:test", ":architecture-tests:test")):
        wide = {"scope": scope, "gradle_tasks": list(tasks), "frontend": frontend}
        return related_scope.select_paths(wide, self.root, "base")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    return Repo(root)


def names(selection, task=":service:test"):
    return sorted(n.rpartition(".")[2] for n in selection["test_filters"].get(task, []))


ALWAYS = ["LoginTest", "ScanTest", "StartTest", "ViewMaskingTest"]


# ---- Java -------------------------------------------------------------------------------------------------------------

def test_a_changed_class_selects_its_tests_one_step_further_and_the_always_set(repo):
    repo.write(jpath("service", "main", "core.Changed"), main_class("core", "Changed", "int a;"))
    repo.commit()
    selection = repo.select()
    assert names(selection) == sorted(["ChangedTest", "UserTest"] + ALWAYS)          # FarTest is two steps away
    assert selection["tasks"] == [":service:test", ":architecture-tests:test"]        # architecture runs whole
    assert ":architecture-tests:test" not in selection["test_filters"]
    assert selection["compile"] == [":service:testClasses"]                           # the wide modules still compile


def test_the_selection_never_runs_a_module_the_wide_set_leaves_out(repo):
    repo.write("ui2/frontend/src/Panel.tsx", "export const Panel = 2;\n")
    repo.commit()
    wide = {"scope": "scoped", "gradle_tasks": [":architecture-tests:test"], "frontend": True}
    assert related_scope.select_paths(wide, repo.root, "base")["tasks"] == [":architecture-tests:test"]


def test_added_and_changed_tests_run_and_a_changed_test_helper_is_a_shared_fixture(repo):
    repo.write(jpath("service", "test", "core.OtherTest"), java_test("core", "OtherTest", "int changed;"))
    repo.write(jpath("service", "test", "core.NewTest"), java_test("core", "NewTest"))
    repo.commit()
    assert names(repo.select()) == sorted(["NewTest", "OtherTest"] + ALWAYS)
    repo.write(jpath("service", "test", "core.Helper"), "package x;\nclass Helper {}\n")
    repo.commit()
    repo.git("tag", "-f", "base")
    repo.write(jpath("service", "test", "core.Helper"), "package x;\nclass Helper { int a; }\n")
    repo.commit()
    with pytest.raises(related_scope.Wide, match="shared test fixture"):
        repo.select()


def test_a_test_that_reads_a_source_by_name_a_migration_and_a_project_change_add_their_tests(repo):
    repo.write(jpath("service", "test", "core.OtherTest"), java_test("core", "OtherTest", 'read("core/Changed.java");'))
    repo.write(jpath("service", "test", "plan.ProjectPlanReaderTest"), java_test("plan", "ProjectPlanReaderTest"))
    repo.commit()
    repo.git("tag", "-f", "base")
    repo.write(jpath("service", "main", "core.Changed"), main_class("core", "Changed", "int a;"))
    repo.write("ui2/service/src/main/resources/db/migration/V7__x.sql", "select 1;\n")
    repo.write("project/backlog.json", "{}\n")
    repo.commit()
    selection = repo.select(frontend=False)
    assert {"OtherTest", "StoreMigrationTest", "ProjectPlanReaderTest"} <= set(names(selection))
    assert selection["vitest_related"] == []


def test_a_module_that_is_nearly_all_selected_runs_whole_and_nested_classes_are_named(repo):
    for i in range(3):
        repo.write(jpath("engine", "test", "engine.Engine%dTest" % i), java_test("engine", "Engine%dTest" % i, "int a;"))
    repo.write(jpath("service", "test", "core.NewTest"), java_test("core", "NewTest", head="@Nested\n"))
    repo.commit()
    selection = repo.select(tasks=[":service:test", ":engine:test", ":architecture-tests:test"])
    assert ":engine:test" in selection["tasks"] and ":engine:test" not in selection["test_filters"]
    nested = BASE_PACKAGE + "core.NewTest"
    assert {nested, nested + "$*"} <= set(selection["test_filters"][":service:test"])


# ---- frontend ---------------------------------------------------------------------------------------------------------

def test_the_frontend_gets_the_changed_files_the_sweeps_and_the_readers_by_name(repo):
    repo.write("ui2/frontend/src/Panel.tsx", "export const Panel = 2;\n")
    repo.write("ui2/frontend/src/Page.tsx", "export const Page = 2;\n")
    repo.commit()
    assert repo.select()["vitest_related"] == ["src/Page.tsx", "src/Panel.tsx", "tests/lint.test.ts",
                                               "tests/previewMasking.test.ts", "tests/words.test.ts"]


@pytest.mark.parametrize("path,text,why", [
    ("ui2/frontend/tests/setup.ts", "export const a = 1;\n", "shared test fixture"),
    ("ui2/frontend/vite.config.ts", "export default {};\n", "build file"),
    ("ui2/frontend/public/a.svg", "<svg/>\n", "build file"),
])
def test_a_frontend_change_the_selection_cannot_follow_is_wide(repo, path, text, why):
    repo.write(path, text)
    repo.commit()
    with pytest.raises(related_scope.Wide, match=why):
        repo.select()


def test_a_style_a_test_reads_and_a_deleted_file_that_is_still_imported_are_wide(repo):
    repo.write("ui2/frontend/tests/style.test.ts", "readFileSync('../src/theme.css'); it('f', () => {});\n")
    repo.commit()
    repo.git("tag", "-f", "base")
    repo.write("ui2/frontend/src/theme.css", "a { b: c }\n")
    repo.commit()
    with pytest.raises(related_scope.Wide, match="resource read by name"):
        repo.select()
    repo.git("tag", "-f", "base")
    (repo.root / "ui2/frontend/src/Panel.tsx").unlink()
    repo.commit()
    with pytest.raises(related_scope.Wide, match="still imported"):
        repo.select()


# ---- wide, fail closed ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path,text,why", [
    ("ui2/service/build.gradle.kts", "// changed\n", "build file"),
    ("ui2/service/gradle.lockfile", "a=1\n", "build file"),
    ("ui2/test-support/src/main/java/a/B.java", "class B {}\n", "shared test fixture"),
    ("ui2/service/src/testFixtures/java/a/B.java", "class B {}\n", "shared test fixture"),
    ("ui2/service/src/main/resources/application.yml", "a: 1\n", "resource read by name"),
    ("ui2/service/src/test/resources/golden.txt", "a\n", "resource read by name"),
    ("ui2/service/src/main/java/a/P.java", 'class P { @Value("${a.b}") String b; }\n', "configuration property"),
    ("ui2/service/src/main/java/a/G.java", "@Generated class G {}\n", "generated code"),
    ("deploy/ui2/x.yaml", "a: 1\n", "no related rule knows"),
])
def test_a_change_the_selection_cannot_follow_is_wide(repo, path, text, why):
    repo.write(path, text)
    repo.commit()
    with pytest.raises(related_scope.Wide, match=why):
        repo.select()


def test_a_deleted_class_is_followed_only_when_nothing_mentions_it_any_more(repo):
    (repo.root / jpath("service", "main", "core.Changed")).unlink()
    repo.commit()
    with pytest.raises(related_scope.Wide, match="still mentioned"):
        repo.select()
    (repo.root / jpath("service", "test", "core.ChangedTest")).unlink()
    repo.write(jpath("service", "main", "core.User"), main_class("core", "User"))
    repo.commit()
    selected = names(repo.select())
    assert {"UserTest", "FarTest"} <= set(selected) and "ThirdTest" not in selected     # User changed now: Far is one step


# ---- the switch file and the nightly ----------------------------------------------------------------------------------

def gh(runs):
    """A fake `gh`: `runs` = [(id, hours old, full-regression conclusion or None)], newest first."""
    def run(argv, **_kwargs):
        if argv[1:3] == ["run", "list"]:
            listed = [{"databaseId": i, "createdAt": (NOW - dt.timedelta(hours=age)).isoformat().replace("+00:00", "Z")}
                      for i, age, _ in runs] if "schedule" in argv else []
            return subprocess.CompletedProcess(argv, 0, json.dumps(listed), "")
        jobs = [{"name": "full-regression", "conclusion": c} for i, _, c in runs if str(i) == argv[3] and c]
        return subprocess.CompletedProcess(argv, 0, json.dumps({"jobs": jobs}), "")
    return run


@pytest.mark.parametrize("runs,allowed", [
    ([(2, 8, "success"), (1, 32, "success")], True),
    ([(2, 8, "failure"), (1, 32, "success")], True),                        # one red night
    ([(2, 8, "success"), (1, 32, "failure")], True),
    ([(2, 8, "failure"), (1, 32, "failure")], False),                       # the last two not green
    ([(2, 8, "cancelled"), (1, 32, "failure")], False),
    ([(2, 49, "success"), (1, 73, "success")], False),                      # older than 48 hours
    ([(2, 8, "success")], True),
    ([(2, 8, "failure")], False),                                           # a missing answer is not green
    ([], False),
    ([(3, 1, None), (2, 8, "failure"), (1, 32, "failure")], False),         # a run without the verdict job is not counted
])
def test_the_nightly_state_decides(tmp_path, runs, allowed):
    ok, line = related_scope.nightly_state(tmp_path, gh(runs), NOW)
    assert ok is allowed and line.startswith("nightly: ")


def test_an_unreadable_nightly_counts_as_not_green(tmp_path):
    def broken(argv, **_kwargs):
        raise FileNotFoundError("gh")
    assert related_scope.nightly_state(tmp_path, broken, NOW) == (False, "nightly: unreadable (FileNotFoundError), counted as not green")


def test_select_answers_for_the_switch_the_nightly_and_any_error(repo, tmp_path):
    repo.write(jpath("service", "main", "core.Changed"), main_class("core", "Changed", "int a;"))
    repo.commit()
    state = tmp_path / "ops"
    state.mkdir()
    env = {"NEXUS_OPS_STATE": str(state)}
    wide = {"scope": "full", "gradle_tasks": [], "frontend": False}
    green, red = gh([(2, 8, "success"), (1, 32, "success")]), gh([(2, 8, "failure"), (1, 32, "failure")])
    answer = related_scope.select(wide, repo.root, "base", run=green, now=NOW, env=env)
    assert answer["on"] and answer["why"].startswith("related: ") and answer["nightly"].startswith("nightly: ")
    assert not related_scope.select(wide, repo.root, "base", run=red, now=NOW, env=env)["on"]
    failed = related_scope.select(wide, repo.root, "no-such-ref", run=green, now=NOW, env=env)
    assert not failed["on"] and failed["why"] == "git diff failed"
    (state / related_scope.SWITCH_FILE).write_text("")
    off = related_scope.select(wide, repo.root, "base", run=green, now=NOW, env=env)
    assert off == {"on": False, "why": "switched off by RELATED_TESTS_OFF", "nightly": "nightly: not asked"}


def test_the_command_line_keeps_the_wide_keys_and_adds_the_related_one(capsys, monkeypatch):
    monkeypatch.setattr(pretest_scope, "changed_paths", lambda *a: ["docs/x.md"])
    monkeypatch.setattr(pretest_scope, "related_of", lambda *a: {"on": False, "why": "no", "nightly": "nightly: x"})
    assert pretest_scope.main([]) == 0
    out = capsys.readouterr()
    verdict = json.loads(out.out)
    assert verdict["scope"] == "scoped" and verdict["related"]["on"] is False
    assert out.err == "test selection: wide (no) | nightly: x\n"


# ---- the readers ------------------------------------------------------------------------------------------------------

FQN = BASE_PACKAGE + "service."
RELATED = {"on": True, "why": "related", "nightly": "nightly: x", "tasks": [":service:test", ":architecture-tests:test"],
           "test_filters": {":service:test": [FQN + "FooTest", FQN + "BarTest$*"]}, "compile": [":service:testClasses"],
           "test_classes": 2, "vitest_related": ["src/Panel.tsx", "tests/previewMasking.test.ts"]}


def test_the_related_scope_reaches_the_job_env_the_shards_and_the_closed_form():
    scope, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False, tasks=RELATED["tasks"],
                                  compile_tasks=RELATED["compile"],
                                  test_classes=[":service:test=" + n for n in RELATED["test_filters"][":service:test"]],
                                  vitest_related=RELATED["vitest_related"])
    job = remote.render_job(template(), RUN_NAME, IMAGE, scope, 900)
    env = {e["name"]: e.get("value") for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["TEST_VITEST_RELATED"] == "src/Panel.tsx tests/previewMasking.test.ts" and env["TEST_VITEST"] == "1"
    assert env["TEST_CLASS_FILTERS"].endswith("BarTest$*")
    plan = test_shards.plan(scope, ["service", "architecture-tests"], {}, 60, 3, test_shards.load_quota(),
                            test_shards.load_pod_max(), test_shards.load_template())
    vitest, = [s for s in plan["shards"] if s["vitest"]]
    assert vitest["vitest_related"] == RELATED["vitest_related"]
    for shard in plan["shards"]:
        remote.validate_scope(shard)
    for bad in ({"vitest_related": []}, {"vitest_related": ["../x.ts"]}, {"vitest_related": ["--config=x.ts"]},
                {"vitest": False}, {"vitest_files": ["tests/a.test.ts"]},
                {"test_filters": {":service:test": [FQN + "FooTest$x"]}}):
        with pytest.raises(ValueError):
            remote.validate_scope(dict(scope, **bad))


def test_a_long_related_selection_still_fits_one_argument():
    many = [":service:test=%sarea%d.SomeQuiteLongBehaviourName%dSecurityRouteTest" % (FQN, i % 30, i) for i in range(900)]
    scope, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False, tasks=[":service:test"], test_classes=many)
    command = driver.remote_command(RUN_NAME, "a" * 40, "b" * 40, 2640, driver.payload(scope))
    assert len(command) < 118_000


def test_java_scoped_without_narrow_arguments_takes_the_related_selection(monkeypatch):
    wide = {"scope": "full", "gradle_tasks": [], "frontend": True, "why": "shared path"}
    monkeypatch.setattr(pretest_scope, "changed_paths", lambda *a: ["ui2/x"])
    monkeypatch.setattr(pretest_scope, "scope_for", lambda *a: wide)
    monkeypatch.setattr(pretest_scope, "related_of", lambda *a: RELATED)
    scope, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False)
    assert scope["java"] == "scoped" and scope["tasks"] == RELATED["tasks"] and scope["vitest_related"]
    monkeypatch.setattr(pretest_scope, "related_of", lambda *a: {"on": False, "why": "red"})
    scope, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False)
    assert scope == {"java": "full", "tasks": [], "integration": False, "vitest": False}


def test_the_harness_keeps_accept_tasks_whole_and_adds_the_plan_reader():
    reader = lane_harness.PROJECT_PLAN_READER_CLASS
    tasks, filters, compiled = lane_harness.related_java(RELATED, [":service:test", ":engine:test"], [":engine:test"])
    assert tasks == [":service:test", ":architecture-tests:test", ":engine:test"] and compiled == RELATED["compile"]
    assert filters[":service:test"][-1] == reader and ":engine:test" not in filters
    tasks, filters, _ = lane_harness.related_java(RELATED, [":service:test"], [":service:test"])
    assert ":service:test" not in filters                                       # the accept command asked for all of it
    other = dict(RELATED, tasks=[":architecture-tests:test"], test_filters={})
    assert lane_harness.related_java(other, [":service:test"], [])[1] == {":service:test": [reader]}


def test_the_ship_pretest_runs_the_check_s_selection_and_never_a_wider_one(tmp_path, monkeypatch):
    calls_ = []
    monkeypatch.setattr(jt_hosta, "call", lambda wt, base, plan, timeout, script=None: calls_.append(plan) or (3, {}, False))
    scope = {"scope": "full", "gradle_tasks": [], "frontend": True, "related": RELATED}
    old = tmp_path / "old.py"
    old.write_text("# knows --test-classes only\n")
    for script in (ROOT / "tools/delivery/hosta_test_run.py", old):
        jt_hosta.run(tmp_path, scope, "m", True, out=(tmp_path / "out").open("a"), script=script)
    assert calls_[0]["java"] == "scoped" and calls_[0]["tasks"] == RELATED["tasks"]
    assert calls_[0]["vitest_related"] == RELATED["vitest_related"] and calls_[0]["tsc"]
    assert calls_[0]["test_classes"][-1].endswith("ProjectPlanReaderTest")
    assert calls_[-1]["java"] == "full" and "test_classes" not in calls_[-1]      # that runner: the wide set
    off = dict(scope, related={"on": False, "why": "switch"})
    assert jt_hosta.plan_for(off, False)["java"] == "full"


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_the_pod_runs_vitest_related_and_passes_a_nested_filter_literally(pod, tmp_path):
    modules = tmp_path / "node_modules"
    (modules / ".bin").mkdir(parents=True)
    fake = modules / ".bin" / "vitest"
    fake.write_text('#!/bin/bash\necho "vitest $*" >> "$FAKE_LOG"\nfor a in "$@"; do case "$a" in --outputFile=*) out=${a#*=} ;; '
                    'esac; done\nprintf \'<testsuites><testsuite name="t" tests="1" failures="0" errors="0" skipped="0">'
                    '<testcase classname="tests/A.test.tsx" name="a"/></testsuite></testsuites>\\n\' > "$out"\n')
    fake.chmod(0o755)
    nested = "com.securityexpert.ui2.ATest$*"
    code, summary, stdout = run_pod(pod, TEST_INTEGRATION="0", TEST_VITEST="1", TEST_NODE_MODULES=str(modules),
                                    TEST_CLASS_FILTERS=":worker:test=" + nested,
                                    TEST_VITEST_RELATED="src/Panel.tsx tests/a.test.ts")
    assert code == 0, stdout
    ran, = [" ".join(c) for c in calls(pod) if c[0] == "vitest"]
    assert ran.startswith("vitest related --run --reporter=junit") and ran.endswith("src/Panel.tsx tests/a.test.ts")
    assert Path(str(pod["calls"]) + ".args").read_text().strip().endswith("--tests " + nested)
