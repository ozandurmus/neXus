"""The "partial" ship pretest (PO 2026-12-25; tools/delivery/ops/pretest_partial.py): a moved shared path or a file changed
by both sides runs a narrow selection on the merged tree, not the whole selection again; a moved build, lock, migration,
manifest or unmapped path still runs everything. The replay fixture holds the paths of the ships D20261225-20..39."""
import ast
import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OPS, ROOT, OpsEnv  # noqa: E402
from test_hosta_test_run import IMAGE, JAVA, RUN_NAME, pod, run_pod, template  # noqa: E402,F401

sys.path.insert(0, str(OPS))
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import hosta_test_run as driver  # noqa: E402
import hosta_test_run_remote as remote  # noqa: E402
import jt_hosta  # noqa: E402
import pretest_partial  # noqa: E402
import pretest_reuse  # noqa: E402
import pretest_scope  # noqa: E402
import test_shards  # noqa: E402

SVC = "com/securityexpert/nexus/ui2/service"
SVC_MAIN = "ui2/service/src/main/java/%s/policy/" % SVC
SVC_TEST = "ui2/service/src/test/java/%s/policy/" % SVC
FQN = "com.securityexpert.nexus.ui2.service.policy."
ARCH = "ui2/architecture-tests/src/test/java/com/securityexpert/nexus/ui2/architecture/ListTest.java"
WORKER_MAIN = "ui2/app/src/main/java/com/securityexpert/nexus/ui2/worker/Ui2WorkerMain.java"
ANALYSIS = "ui2/frontend/src/auth/adminApiPathAnalysis.ts"
MIGRATION = "ui2/service/src/main/resources/db/migration/V900__x.sql"
SCOPE = {"scope": "scoped", "gradle_tasks": [":service:test", ":architecture-tests:test"], "compile_tasks": [],
         "frontend": True}
TEST_BODY = "class %s { @Test void works() {} }\n"
REPORT_SCHEMA = "lane-harness-report/1"


def stub(name):
    return TEST_BODY % name


@pytest.fixture
def ops(tmp_path):
    return OpsEnv(tmp_path)


def write(root, rel, body):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)


class Setup:
    """A merged tree: base, then main's change, then the lane's (the shipped HEAD), with one report per item."""

    def __init__(self, ops, tmp, lane, main, extra=None):
        self.ops = ops
        base = {"tools/delivery/checks.yaml": "version: 1\nsteps: []\n",
                "ui2/MODULE_MAP.yaml": (ROOT / "ui2/MODULE_MAP.yaml").read_text(),
                "ui2/settings.gradle.kts": (ROOT / "ui2/settings.gradle.kts").read_text(),
                SVC_TEST + "FooTest.java": stub("FooTest"), SVC_TEST + "FooRouteTest.java": stub("FooRouteTest"),
                SVC_TEST + "FooTestSupport.java": "class FooTestSupport {}\n",
                SVC_TEST + "BarTest.java": stub("BarTest"),
                "ui2/frontend/tests/Panel.test.tsx": "t\n", "ui2/frontend/tests/Other.test.tsx": "t\n"}
        base.update(extra or {})
        self.wt = ops.git_repo(tmp / "pretest-wt", base)
        self.base = ops.git(self.wt, "rev-parse", "HEAD")
        self.main = self.commit(main, "main")
        self.commit(lane, "lane")
        self.items = tmp / "inflight" / "B1"
        self.items.mkdir(parents=True)
        self.item("lane-a", sorted(lane))

    def commit(self, files, message):
        for rel, body in files.items():
            write(self.wt, rel, body)
        self.ops.git(self.wt, "add", "-A")
        self.ops.git(self.wt, "commit", "-q", "--allow-empty", "-m", message)
        return self.ops.git(self.wt, "rev-parse", "HEAD")

    def item(self, name, files, **overrides):
        report = self.items.parent / ("harness-%s.json" % name)
        data = {"schema": REPORT_SCHEMA, "exit_code": 0, "result": "PASS", "tree_id": "0" * 40, "base_sha": self.base,
                "tested_commit": "f" * 40, "complete": True, "profile": "quick", "checks": [],
                "manifest_sha256": hashlib.sha256((self.wt / "tools/delivery/checks.yaml").read_bytes()).hexdigest(),
                "changed_files": files, "changed_paths": len(files)}
        data.update(overrides)
        report.write_text(json.dumps(data))
        (self.items / ("%s.ship" % name)).write_text(
            "branch=lane/q-%s\nname=%s\nharness=PASS\nharness_report=%s\n" % (name, name, report))

    def decide(self, scope=SCOPE):
        flag = "" if scope is None else " --scope '%s'" % json.dumps(scope)
        r = self.ops.bash('python3 "%s" --worktree "%s" --items "%s" --main-ref "%s"%s'
                          % (OPS / "pretest_reuse.py", self.wt, self.items, self.main, flag))
        lines = r.stdout.strip().splitlines()
        return r.returncode, lines[0], json.loads(lines[1]) if r.returncode == 3 else None


LANE = {SVC_MAIN + "Baz.java": "lane\n", "tools/lane.py": "lane\n"}


def test_a_moved_architecture_test_runs_the_narrow_selection(ops, tmp_path):
    s = Setup(ops, tmp_path, LANE, {ARCH: stub("ListTest")})
    code, why, sel = s.decide()
    assert code == 3 and "shared path(s) moved (%s" % ARCH[:60] in why and why.endswith("0 test classes, 0 frontend files")
    assert sel["gradle_tasks"] == [":architecture-tests:test"] and sel["test_filters"] == {} and not sel["tsc"]
    assert sel["compile"] == [":service:testClasses", ":architecture-tests:testClasses"]


def test_a_moved_allowlist_class_and_list_file_run_the_changed_tests_and_the_type_check(ops, tmp_path):
    s = Setup(ops, tmp_path, dict(LANE, **{SVC_TEST + "BarTest.java": stub("BarTest") + "//l\n"}),
              {WORKER_MAIN: "m\n", ANALYSIS: "m\n", "ui2/frontend/tests/Other.test.tsx": "m\n"})
    code, why, sel = s.decide()
    assert code == 3 and why.endswith("1 test classes, 1 frontend files")
    assert sel["test_filters"] == {":service:test": [FQN + "BarTest"]}
    assert sel["gradle_tasks"] == [":service:test", ":architecture-tests:test"]
    assert sel["tsc"] and sel["vitest_files"] == ["tests/Other.test.tsx"]


def test_the_same_file_on_both_sides_runs_the_tests_named_after_it(ops, tmp_path):
    body = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\n"
    files = {SVC_MAIN + "Foo.java": body, "ui2/frontend/src/modules/policy/Panel.tsx": body}
    s = Setup(ops, tmp_path, {k: body + "lane\n" for k in files}, {k: "main\n" + body for k in files}, extra=files)
    code, why, sel = s.decide()
    assert code == 3 and "2 file(s) changed by both sides" in why
    assert sel["test_filters"] == {":service:test": [FQN + "FooRouteTest", FQN + "FooTest"]}
    assert sel["vitest_files"] == ["tests/Panel.test.tsx"] and sel["tsc"]


@pytest.mark.parametrize("moved", [
    MIGRATION, "ui2/frontend/package.json", "ui2/frontend/package-lock.json", "ui2/service/gradle.lockfile",
    "ui2/settings-gradle.lockfile", "ui2/service/build.gradle.kts", "ui2/MODULE_MAP.yaml", "ui2/unknown/x.txt",
    "ui2/frontend/vite.config.ts", "requirements-dev.txt",
])
def test_a_moved_build_lock_migration_or_unmapped_path_keeps_the_full_run(ops, tmp_path, moved):
    body = (ROOT / "ui2/MODULE_MAP.yaml").read_text() + "# moved\n" if moved.endswith("MODULE_MAP.yaml") else "m\n"
    s = Setup(ops, tmp_path, LANE, {moved: body, ARCH: stub("ListTest")})
    code, why, _ = s.decide()
    assert code == 1 and "path moved (%s" % moved[:60] in why


def test_a_moved_check_manifest_a_truncated_list_and_another_open_point_keep_the_full_run(ops, tmp_path):
    s = Setup(ops, tmp_path / "a", LANE, {ARCH: stub("ListTest")})
    for overrides in (dict(changed_paths=5), dict(changed_files=[]), dict(base_sha="1" * 40), dict(complete=False),
                      dict(manifest_sha256="f" * 64), dict(exit_code=1)):
        s.item("lane-a", sorted(LANE), **overrides)
        assert s.decide()[0] == 1, overrides
    s.item("lane-a", sorted(LANE))
    s.item("lane-b", ["tools/b.py"], complete=False)          # one item with another open point: the batch runs in full
    assert s.decide()[0] == 1
    changed = Setup(ops, tmp_path / "b", LANE, {"tools/delivery/checks.yaml": "version: 2\nsteps: []\n"})
    tested = hashlib.sha256(b"version: 1\nsteps: []\n").hexdigest()      # the manifest the lane was checked with
    changed.item("lane-a", sorted(LANE), manifest_sha256=tested)
    assert changed.decide()[0] == 1


def test_nothing_moved_reuses_as_before_and_without_a_scope_there_is_no_partial(ops, tmp_path):
    s = Setup(ops, tmp_path / "a", LANE, {"docs/x.md": "d\n"})
    code, why, _ = s.decide()
    assert code == 0 and "pretest is a smoke" in why
    moved = Setup(ops, tmp_path / "b", LANE, {ARCH: stub("ListTest")})
    code, why, _ = moved.decide(scope=None)
    assert code == 1 and "shared or build path moved" in why


def test_a_batch_whose_items_change_the_same_file_runs_the_tests_named_after_it(ops, tmp_path):
    s = Setup(ops, tmp_path, {SVC_MAIN + "Foo.java": "lane\n"}, {"docs/x.md": "d\n"})
    s.item("lane-b", [SVC_MAIN + "Foo.java"])
    code, why, sel = s.decide()
    assert code == 3 and "lane-a" in why and "lane-b" in why
    assert sel["test_filters"] == {":service:test": [FQN + "FooRouteTest", FQN + "FooTest"]}


def test_too_many_classes_are_not_a_narrow_selection(tmp_path, monkeypatch):
    write(tmp_path, "ui2/settings.gradle.kts", 'include(\n "service",\n "architecture-tests",\n)\n')
    paths = {SVC_TEST + "T%dTest.java" % i for i in range(3)}
    for path in paths:
        write(tmp_path, path, stub(Path(path).stem))
    monkeypatch.setattr(pretest_partial, "MAX_TEST_CLASSES", 2)
    with pytest.raises(pretest_partial.NotPartial):
        pretest_partial.build(tmp_path, SCOPE, paths, set(), set(), pretest_scope)


def test_integration_changes_compile_and_a_project_change_runs_the_plan_reader(tmp_path):
    write(tmp_path, "ui2/settings.gradle.kts",
          'include(\n "service",\n "integration-tests",\n "architecture-tests",\n)\n')
    reader = pretest_partial.PROJECT_PLAN_READER[1]
    write(tmp_path, "ui2/service/src/test/java/%s.java" % reader.replace(".", "/"), stub("ProjectPlanReaderTest"))
    write(tmp_path, "ui2/integration-tests/src/test/java/com/securityexpert/XPostgresTest.java", stub("XPostgresTest"))
    write(tmp_path, SVC_TEST + "BaseTest.java", "abstract class BaseTest { @Test void works() {} }\n")
    sel = pretest_partial.build(tmp_path, {"scope": "full"}, {"project/backlog.json", SVC_TEST + "BaseTest.java"},
                                {"ui2/integration-tests/src/test/java/com/securityexpert/XPostgresTest.java",
                                 SVC_TEST + "GoneTest.java"}, set(), pretest_scope)
    assert sel["test_filters"] == {":service:test": [reader]}          # not the abstract base, not the deleted class
    assert sel["compile"] == [":service:testClasses", ":integration-tests:testClasses", ":architecture-tests:testClasses"]


# ---- the ship log and the carrier -------------------------------------------------------------------------------------

def test_shipq3_logs_partial_and_hands_the_selection_to_jt(ops, tmp_path):
    s = Setup(ops, tmp_path, LANE, {ARCH: stub("ListTest")})
    jt = ops.fake("jt-fake", 'printf "%s" "$2" > "$NEXUS_JT_SCOPE"; echo "java tests 4 failures 0"')
    seen, out = ops.tmp / "jt-scope", ops.tmp / "pretest.out"
    r = ops.source("shipq3.sh", "pretest_decide '%s' '%s' '%s' '%s'\npretest_execute '%s' 'old' '' '%s' && echo GREEN"
                   % (s.wt, s.items, s.main, json.dumps(SCOPE), s.wt, out),
                   extra_env={"NEXUS_JT": str(jt), "NEXUS_JT_SCOPE": str(seen)})
    first = r.stdout.splitlines()[0]
    assert first.startswith("PRETEST partial: lane-a: ") and first.endswith(", 0 test classes, 0 frontend files"), r.stdout
    assert "GREEN" in r.stdout and json.loads(seen.read_text())["scope"] == "partial"
    assert 'pretest_decide $W "$ITEMS" $M "$SCOPE" >> $OUT' in (OPS / "shipq3.sh").read_text()


SELECTION = {"scope": "partial", "compile": [":service:testClasses"],
             "gradle_tasks": [":service:test", ":architecture-tests:test"],
             "test_filters": {":service:test": [FQN + "FooTest", FQN + "BarTest"]}, "tsc": True, "frontend": True,
             "vitest_files": ["tests/Panel.test.tsx"]}


def test_the_partial_plan_reaches_the_runner_and_an_older_runner_gets_the_full_run(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(jt_hosta, "call", lambda wt, base, plan, timeout, script=None: calls.append(plan) or (3, {}, False))
    new = ROOT / "tools/delivery/hosta_test_run.py"
    old = tmp_path / "old.py"
    old.write_text("# a runner without the narrow flags\n")
    for script in (new, old):
        jt_hosta.run(tmp_path, SELECTION, "m", True, out=(tmp_path / "out").open("a"), script=script, governance=True)
    assert calls[0]["java"] == "scoped" and calls[0]["compile"] == [":service:testClasses"]
    assert calls[0]["test_classes"] == [":service:test=%sFooTest" % FQN, ":service:test=%sBarTest" % FQN]
    assert calls[0]["vitest"] and calls[0]["tsc"] and calls[0]["governance"]
    assert calls[-1]["java"] == "full" and "compile" not in calls[-1]


def narrow_scope():
    plan = jt_hosta.plan_for(SELECTION, False, governance=True)
    scope, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, plan["vitest"], tasks=plan["tasks"], tsc=True,
                                  governance=True, compile_tasks=plan["compile"], test_classes=plan["test_classes"],
                                  vitest_files=plan["vitest_files"])
    return scope


def test_the_narrow_scope_reaches_the_job_env_and_stays_in_one_java_pod():
    scope = narrow_scope()
    job = remote.render_job(template(), RUN_NAME, IMAGE, scope, 900)
    env = {e["name"]: e.get("value") for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["TEST_COMPILE_TASKS"] == ":service:testClasses" and env["TEST_VITEST_FILES"] == "tests/Panel.test.tsx"
    assert env["TEST_CLASS_FILTERS"] == ":service:test=%sFooTest :service:test=%sBarTest" % (FQN, FQN)
    plan = test_shards.plan(scope, ["service", "architecture-tests"], {}, 60, 3, test_shards.load_quota(),
                            test_shards.load_pod_max(), test_shards.load_template())
    java, = [s for s in plan["shards"] if s["java"] == "scoped"]
    assert java["tasks"] == scope["tasks"] and java["test_filters"] == scope["test_filters"]
    assert java["compile"] == scope["compile"]
    vitest, = [s for s in plan["shards"] if s["vitest"]]
    assert vitest["vitest_files"] == ["tests/Panel.test.tsx"]
    for shard in plan["shards"]:
        remote.validate_scope(shard)


def test_the_host_code_without_comment_lines_is_the_same_program_and_leaves_room_in_the_argument():
    source = (ROOT / "tools/delivery/hosta_test_run_remote.py").read_text()
    assert ast.dump(ast.parse(driver.host_code())) == ast.dump(ast.parse(source))
    command = driver.remote_command(RUN_NAME, "a" * 40, "b" * 40, 2640, driver.payload(narrow_scope()))
    assert len(command) < 118_000


@pytest.mark.parametrize("bad", [
    {"compile": [":service:test"]}, {"compile": []}, {"test_filters": {":cli:test": [FQN + "FooTest"]}},
    {"test_filters": {":service:test": ["x; id"]}}, {"test_filters": {":service:test": []}},
    {"vitest_files": ["tests/../x.test.ts"]}, {"vitest_files": ["--config=x.test.ts"]}, {"vitest": False},
])
def test_the_narrow_scope_is_a_closed_form(bad):
    with pytest.raises(ValueError):
        remote.validate_scope(dict(narrow_scope(), **bad))


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_the_pod_compiles_and_filters_only_the_named_task(pod):
    code, summary, stdout = run_pod(pod, TEST_INTEGRATION="0", TEST_COMPILE_TASKS=":worker:testClasses",
                                    TEST_CLASS_FILTERS=":worker:test=com.securityexpert.ui2.ATest")
    assert code == 0, stdout
    compiled, tested = Path(str(pod["calls"]) + ".args").read_text().splitlines()
    assert compiled.endswith("--continue :worker:testClasses")   # a call of its own: no order against the tests needed
    assert tested.endswith("--continue :worker:test --tests com.securityexpert.ui2.ATest") and "testClasses" not in tested


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_the_pod_never_passes_a_run_whose_compile_call_failed(pod):
    gradle = Path(pod["env"]["TEST_GRADLE_BIN"])
    other = gradle.parent / "gradle-compile-fails"
    other.write_text(gradle.read_text().replace("mode=${FAKE_GRADLE_MODE:-pass}",
                                                'case " $* " in *testClasses*) exit 1 ;; esac\nmode=${FAKE_GRADLE_MODE:-pass}'))
    other.chmod(0o755)
    code, summary, stdout = run_pod(pod, TEST_INTEGRATION="0", TEST_GRADLE_BIN=str(other),
                                    TEST_COMPILE_TASKS=":worker:testClasses")
    assert code == 1 and summary["status"] == "FAIL", stdout


@pytest.mark.parametrize("env", [
    dict(TEST_COMPILE_TASKS=":worker:clean"), dict(TEST_CLASS_FILTERS="--rerun-tasks"),
    dict(TEST_CLASS_FILTERS=":cli:test=com.securityexpert.ATest"), dict(TEST_VITEST_FILES="../x.test.ts"),
])
def test_the_pod_refuses_a_narrow_value_outside_the_closed_form(pod, env):
    code, summary, _ = run_pod(pod, **env)
    assert code == 2 and summary["reason"] == "bad_scope"


# ---- the replay of the ships that ran everything again -------------------------------------------------------------

REPLAY = json.loads((ROOT / "tools/tests/fixtures/pretest_partial_replay.json").read_text())["cases"]


@pytest.mark.parametrize("case", REPLAY, ids=[c["ship"] for c in REPLAY])
def test_replay_of_a_ship_that_ran_everything_again(case, tmp_path):
    expect = case["expect"]
    harness = pretest_reuse.load_harness()
    module_map = pretest_scope.load_module_map(ROOT)
    movement, whys = [], []
    for item in case["items"]:
        report = {"schema": harness.REPORT_SCHEMA, "exit_code": harness.EXIT_PASS, "manifest_sha256": "m",
                  "complete": True, "profile": "quick", "changed_files": item["changed_files"],
                  "changed_paths": len(item["changed_files"])}
        held = expect.get("why") == "held"
        if held:
            report.update(exit_code=harness.EXIT_HELD, checks=[{"id": "guarded_paths", "status": "held"},
                                                               {"id": "frontend_vitest", "status": "fail"}])
        others = [f for other in case["items"] if other is not item for f in other["changed_files"]]
        whys.append(pretest_reuse.reuse_without_exact_tree(
            tmp_path, report, "t", harness, "m", "main", item["main_changed"], others, module_map, held, movement))
    if expect["now"] == "full":
        assert not movement or len(movement) < len([w for w in whys if w])
        assert any(("HELD report has more open" if expect["why"] == "held" else "migration") in w for w in whys), whys
        return
    assert movement and len(movement) == len([w for w in whys if w]), whys

    modules = {task.split(":")[1] for task in case["gradle_tasks"]} | set(pretest_scope.modules_of(ROOT))
    write(tmp_path, "ui2/settings.gradle.kts", "include(%s)\n" % ", ".join('"%s"' % m for m in sorted(modules)))
    for task, names in expect["test_filters"].items():
        for name in names:
            write(tmp_path, "ui2/%s/src/test/java/%s.java" % (task.split(":")[1], name.replace(".", "/")),
                  stub(name.rsplit(".", 1)[1]))
    for name in expect["vitest_files"]:
        write(tmp_path, "ui2/frontend/" + name, "t\n")
    batch = {f for item in case["items"] for f in item["changed_files"]}
    main = {f for item in case["items"] for f in item["main_changed"]}
    both = {f for entry in movement for f in entry["both"]}
    scope = {"scope": expect["scope"], "gradle_tasks": case["gradle_tasks"], "compile_tasks": case["compile_tasks"]}
    sel = pretest_partial.build(tmp_path, scope, batch, main, both, pretest_scope)
    assert {k: sorted(v) for k, v in sel["test_filters"].items()} == \
        {k: sorted(v) for k, v in expect["test_filters"].items()}
    assert sel["vitest_files"] == expect["vitest_files"] and sel["tsc"] == expect["tsc"]
    assert sel["gradle_tasks"][-1] == ":architecture-tests:test"
    assert {":%s:testClasses" % t.split(":")[1] for t in case["gradle_tasks"]} <= set(sel["compile"])


def test_the_replay_runs_everything_only_for_a_migration_or_another_open_point():
    full = {c["ship"]: c["expect"]["why"] for c in REPLAY if c["expect"]["now"] == "full"}
    assert len(REPLAY) == 19 and full == {"D20261225-27": "held", "D20261225-28": "migration",
                                          "D20261225-29": "migration", "D20261225-30": "migration",
                                          "D20261225-31": "migration"}
