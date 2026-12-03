"""Culprit of a failed batch from the logs, never by re-shipping halves (PO 2026-12-02 10:05, lane G1616).

tools/testreport/failure_record.py (failures.json beside the ship log), tools/testreport/failure_blame.py (direct blame
and per-item isolation) and their wiring in tools/delivery/ops (ship-runner.sh, jt.sh, status.sh). Synthetic failure
records and batch diffs only; isolation runs through the NEXUS_ISOLATE_CMD seam, never HOST-A.
"""
import json
import os
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "testreport"))
import failure_blame as fb  # noqa: E402
import failure_record as fr  # noqa: E402
from delivery_ops_support import OPS, OpsEnv  # noqa: E402

TESTREPORT = HERE.parent / "testreport"


def item(name, *changed):
    return {"name": name, "branch": f"lane/q-{name}", "changed": list(changed)}


def java(cls, name="fails", module="service"):
    simple = cls.rsplit(".", 1)[-1]
    path = f"ui2/{module}/src/test/java/{cls.replace('.', '/')}.java"
    return {"kind": "java", "test_id": f"{simple}.{name}", "class": cls, "name": name, "module": module, "file": path}


class FakeTree:
    def __init__(self, files):
        self.blobs = files

    def files(self):
        return list(self.blobs)

    def read(self, path):
        return self.blobs.get(path, "")


# ---- failure_record.py: the structured record ------------------------------------------------------------------------

def junit(cls, test, message, stack):
    return (f'<testsuite name="{cls}" tests="2" failures="1"><testcase name="ok" classname="{cls}"/>'
            f'<testcase name="{test}" classname="{cls}"><failure message="{message}">{stack}</failure></testcase>'
            "</testsuite>")


def test_java_records_carry_class_module_test_file_and_a_clipped_message(tmp_path):
    ui2 = tmp_path / "ui2"
    src = ui2 / "service" / "src" / "test" / "java" / "a" / "b"
    src.mkdir(parents=True)
    (src / "FooServiceTest.java").write_text("class FooServiceTest {}\n")
    results = ui2 / "service" / "build" / "test-results" / "test"
    results.mkdir(parents=True)
    stack = "\n".join(["expected: 2 but was: 3"] + [f"\tat a.b.Frame{i}(Frame.java:{i})" for i in range(40)])
    (results / "TEST-a.b.FooServiceTest.xml").write_text(junit("a.b.FooServiceTest", "rejectsEmpty", "expected: 2", stack))
    [rec] = fr.java_records(str(ui2))
    assert rec["test_id"] == "FooServiceTest.rejectsEmpty" and rec["class"] == "a.b.FooServiceTest"
    assert rec["module"] == "service" and rec["file"] == "ui2/service/src/test/java/a/b/FooServiceTest.java"
    assert rec["message"].startswith("expected: 2") and rec["message"].endswith("more lines)")
    assert len(rec["message"].splitlines()) == 21


def test_the_record_drops_secret_lines_masks_real_looking_addresses_and_strips_worktree_prefixes():
    pw = "pass" + "word"
    addr = ".".join(["10", "20", "30", "40"])   # a non-documentation address, built at runtime
    text = (f"connect {addr} failed\n{pw}=x\nat /Users/x/Codo/nexus-q-20261202-1-G1-D1-a/ui2/Foo.java:3\n"
            "peer 192.0.2.7 ok")
    out = fr.clean(text)
    assert addr not in out and "<ip>" in out and pw not in out
    assert "ui2/Foo.java:3" in out and "nexus-q-" not in out and "192.0.2.7" in out


VITEST_LOG = """ RUN  v2.1.9 /x

 ❯ tests/ZoneMatrixStepTwo.test.tsx (3 tests | 1 failed) 812ms

⎯⎯⎯⎯⎯⎯⎯ Failed Tests 1 ⎯⎯⎯⎯⎯⎯⎯

 FAIL  tests/ZoneMatrixStepTwo.test.tsx > step two > lists the zones
AssertionError: expected 2 to be 3
 ❯ tests/ZoneMatrixStepTwo.test.tsx:41:7

⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯[1/1]⎯

 Test Files  1 failed | 9 passed (10)
"""


def test_vitest_records_name_the_file_and_title_with_the_first_lines():
    [rec] = fr.vitest_records(VITEST_LOG)
    assert rec["kind"] == "vitest" and rec["file"] == "ui2/frontend/tests/ZoneMatrixStepTwo.test.tsx"
    assert rec["test_id"] == "tests/ZoneMatrixStepTwo.test.tsx > step two > lists the zones"
    assert "expected 2 to be 3" in rec["message"]


def test_pretest_text_names_java_compile_vitest_and_tools_failures():
    out = "\n".join([
        "tools-FAIL", "java tests 812 failures 2",
        "FAIL COMPILE Execution failed for task ':worker:compileTestJava'",
        "FAIL FooServiceTest.rejectsEmpty | expected: 2 but was: 3",
        "FAIL BarTest.x | boom",
        " FAIL  tests/Overview.test.tsx > overview > renders",
        "vitest-FAIL (not on the flaky allowlist: tests/Overview.test.tsx)"])
    recs = fr.merge([], fr.pretest_text_records(out))
    kinds = [(r["kind"], r["test_id"]) for r in recs]
    assert ("compile", ":worker:compileTestJava") in kinds and ("java", "FooServiceTest.rejectsEmpty") in kinds
    assert ("java", "BarTest.x") in kinds and ("tools", "tools-check") in kinds
    assert ("vitest", "tests/Overview.test.tsx > overview > renders") in kinds


APP_TSX = '''const OverviewScreen = lazyNamed(() => import("./screens/OverviewScreen"), "OverviewScreen");
const ZoneMatrixScreen = lazyNamed(() => import("./screens/zonematrix/ZoneMatrixScreen"), "ZoneMatrixScreen");
const PRODUCT_SCREENS: Record<ScreenId, ComponentType> = {
  overview: OverviewScreen,
  zone_matrix: ZoneMatrixScreen,
};
'''
SPEC = '''import { test, expect } from "./fixtures";

test("overview loads", async ({ page }) => {
  await page.goto("/?screen=overview");
});

test("zone matrix evaluates a policy", async ({ page }) => {
  await visit(page, "screen=zone_matrix", "Zone matrix");
  await expect(page.getByText("Evaluate")).toBeVisible();
});
'''
SCREEN = 'import { StepTwo } from "./ZoneMatrixStepTwo";\nexport function ZoneMatrixScreen() { return null; }\n'
FRONT = {
    "ui2/frontend/src/App.tsx": APP_TSX,
    "ui2/frontend/src/screens/OverviewScreen.tsx": "export function OverviewScreen() {}\n",
    "ui2/frontend/src/screens/zonematrix/ZoneMatrixScreen.tsx": SCREEN,
    "ui2/frontend/src/screens/zonematrix/ZoneMatrixStepTwo.tsx": "export function StepTwo() {}\n",
    "ui2/frontend/e2e/screens.spec.ts": SPEC,
    "ui2/frontend/e2e/fixtures.ts": "export {}\n",
}


def test_a_preview_e2e_failure_gets_its_spec_screen_and_route_from_the_shipped_tree():
    [rec] = fr.preview_records("x\nPREVIEW E2E FAILED TEST: e2e/screens.spec.ts:7 zone matrix evaluates a policy\n")
    fr.enrich([rec], FakeTree(FRONT))
    assert rec["file"] == "ui2/frontend/e2e/screens.spec.ts" and rec["line"] == 7 and rec["phase"] == "preview"
    assert rec["screen"] == "zone_matrix" and rec["route"] == "/?screen=zone_matrix"
    assert rec["screen_code"] == "ui2/frontend/src/screens/zonematrix/ZoneMatrixScreen.tsx"
    [first] = fr.enrich(fr.preview_records("PREVIEW E2E FAILED TEST: e2e/screens.spec.ts:3 overview loads"), FakeTree(FRONT))
    assert first["screen"] == "overview" and first["route"] == "/?screen=overview"


def test_an_e2e_test_that_names_no_screen_keeps_the_screen_unknown():
    tree = FakeTree(dict(FRONT, **{"ui2/frontend/e2e/screens.spec.ts": 'test("login works", async () => {});\n'}))
    [rec] = fr.enrich(fr.preview_records("PREVIEW E2E FAILED TEST: e2e/screens.spec.ts:1 login works"), tree)
    assert "screen" not in rec and "screen_code" not in rec


def test_writers_merge_into_one_record_without_listing_a_test_twice(tmp_path):
    path = str(tmp_path / "ship-B1.failures.json")
    fr.update(path, [java("a.b.FooServiceTest", "rejectsEmpty")], "pretest")
    fr.update(path, fr.pretest_text_records("FAIL FooServiceTest.rejectsEmpty | expected 2"))
    fr.update(path, fr.preview_records("PREVIEW E2E FAILED TEST: e2e/screens.spec.ts:7 zone"), "preview")
    data = json.loads(Path(path).read_text())
    assert data["schema"] == 1 and [r["test_id"] for r in data["failures"]] == [
        "FooServiceTest.rejectsEmpty", "e2e/screens.spec.ts:7"]
    assert data["failures"][0]["message"] == "expected 2" and data["failures"][0]["phase"] == "pretest"
    assert not os.path.exists(path + ".lock")


# ---- failure_blame.py decide: direct blame --------------------------------------------------------------------------

def test_the_class_under_test_names_exactly_one_item():
    items = [item("lane-a", "ui2/service/src/main/java/a/b/FooService.java"),
             item("lane-b", "ui2/worker/src/main/java/c/Other.java"), item("lane-c", "docs/x.md")]
    d = fb.decide([java("a.b.FooServiceTest", "rejectsEmpty")], items)
    assert [(b["item"], b["test"]) for b in d["blame"]] == [("lane-a", "FooServiceTest.rejectsEmpty")]
    assert "FooService.java, the class under test" in d["blame"][0]["reason"]
    assert d["requeue"] == ["lane-b", "lane-c"] and d["isolate"] == [] and d["last_resort"] == []
    assert fb.render(d)[0].startswith("BLAME lane-a FooServiceTest.rejectsEmpty direct: changed FooService.java")


def test_a_direct_match_beats_a_package_match_of_another_item():
    items = [item("lane-a", "ui2/service/src/main/java/a/b/Helper.java"),
             item("lane-b", "ui2/service/src/test/java/a/b/FooServiceTest.java")]
    d = fb.decide([java("a.b.FooServiceTest")], items)
    assert [b["item"] for b in d["blame"]] == ["lane-b"] and d["requeue"] == ["lane-a"]


def test_two_items_in_the_strongest_tier_are_isolated_and_the_rest_requeued_at_once():
    items = [item("lane-a", "ui2/service/src/main/java/a/b/FooService.java"),
             item("lane-b", "ui2/service/src/test/java/a/b/FooServiceTest.java"), item("lane-c", "README.md")]
    d = fb.decide([java("a.b.FooServiceTest")], items)
    assert d["blame"] == [] and d["isolate"] == ["lane-a", "lane-b"] and d["requeue"] == ["lane-c"]
    assert [f["test_id"] for f in d["isolate_tests"]] == ["FooServiceTest.fails"]


def test_no_match_in_any_tier_isolates_every_item():
    items = [item("lane-a", "docs/a.md"), item("lane-b", "docs/b.md")]
    d = fb.decide([java("a.b.ScriptRunBrokerTest")], items)
    assert d["isolate"] == ["lane-a", "lane-b"] and d["blame"] == [] and d["requeue"] == []
    assert any("no item changed code it covers" in n for n in d["notes"])


def test_a_vitest_failure_is_blamed_through_the_files_the_test_imports():
    tree = FakeTree({"ui2/frontend/tests/StepTwo.test.tsx": 'import { StepTwo } from "../src/screens/zonematrix/ZoneMatrixStepTwo";\n',
                     "ui2/frontend/src/screens/zonematrix/ZoneMatrixStepTwo.tsx": "x"})
    rec = {"kind": "vitest", "test_id": "tests/StepTwo.test.tsx > lists", "file": "ui2/frontend/tests/StepTwo.test.tsx"}
    items = [item("lane-a", "ui2/frontend/src/screens/zonematrix/ZoneMatrixStepTwo.tsx"),
             item("lane-b", "ui2/frontend/src/screens/OverviewScreen.tsx")]
    d = fb.decide([rec], items, tree)
    assert [(b["item"], b["test"]) for b in d["blame"]] == [("lane-a", "tests/StepTwo.test.tsx")]
    assert "imported by StepTwo.test.tsx" in d["blame"][0]["reason"]


def test_an_e2e_failure_is_blamed_through_the_screen_its_route_renders():
    [rec] = fr.enrich(fr.preview_records("PREVIEW E2E FAILED TEST: e2e/screens.spec.ts:7 zone matrix evaluates a policy"),
                      FakeTree(FRONT))
    items = [item("lane-a", "ui2/frontend/src/screens/zonematrix/ZoneMatrixStepTwo.tsx"),
             item("lane-b", "ui2/frontend/src/screens/OverviewScreen.tsx")]
    d = fb.decide([rec], items, FakeTree(FRONT))
    assert [b["item"] for b in d["blame"]] == ["lane-a"] and d["requeue"] == ["lane-b"]
    assert "screen zone_matrix (route /?screen=zone_matrix)" in d["blame"][0]["reason"]


def test_an_e2e_failure_nobody_can_place_is_the_last_resort_while_no_spec_runner_exists(monkeypatch):
    monkeypatch.delenv("NEXUS_ISOLATE_E2E_CMD", raising=False)
    monkeypatch.delenv("NEXUS_ISOLATE_CMD", raising=False)
    rec = {"kind": "e2e", "test_id": "e2e/every-tab.spec.ts:9", "file": "ui2/frontend/e2e/every-tab.spec.ts"}
    items = [item("lane-a", "docs/a.md"), item("lane-b", "docs/b.md"), item("lane-c", "docs/c.md")]
    d = fb.decide([rec], items)
    assert d["last_resort"] == ["lane-a", "lane-b", "lane-c"] and d["isolate"] == []
    monkeypatch.setenv("NEXUS_ISOLATE_E2E_CMD", "true")
    assert fb.decide([rec], items)["isolate"] == ["lane-a", "lane-b", "lane-c"]


def test_the_module_map_tier_is_used_once_the_file_exists():
    tree = FakeTree({"MODULE_MAP.yaml": "modules:\n  policy:\n    paths: [ui2/service/src/main/java/p/, ui2/service/src/test/java/p/]\n"})
    rec = java("p.deep.PolicyTest")
    rec["file"] = "ui2/service/src/test/java/p/deep/PolicyTest.java"
    items = [item("lane-a", "ui2/service/src/main/java/p/other/Rules.java"), item("lane-b", "docs/b.md")]
    d = fb.decide([rec], items, tree, fb.load_module_map(tree))
    assert [b["item"] for b in d["blame"]] == ["lane-a"] and d["blame"][0]["reason"].startswith("module: ")
    assert fb.decide([rec], items, tree, [])["isolate"] == ["lane-a", "lane-b"]


def test_without_a_record_the_failure_text_still_names_files_and_a_single_item_is_its_own_culprit():
    items = [item("lane-a", "src/FooService.java"), item("lane-b", "src/Other.java")]
    d = fb.decide([], items, why="unit tests did not pass (FAIL src/FooService.java:3)")
    assert [b["item"] for b in d["blame"]] == ["lane-a"] and d["requeue"] == ["lane-b"]
    one = fb.decide([java("a.FooTest")], [item("lane-x", "docs/x.md")])
    assert one["blame"] == [{"item": "lane-x", "test": "FooTest.fails", "reason": "the only item of the batch"}]


# ---- git fixtures: a main, lane branches and the batch commit -------------------------------------------------------

@pytest.fixture
def ops(tmp_path):
    e = OpsEnv(tmp_path)
    e.git_repo(e.repo, {"README.md": "x\n", "ui2/service/src/main/java/a/b/FooService.java": "class FooService {}\n",
                        "ui2/service/src/test/java/a/b/FooServiceTest.java": "class FooServiceTest {}\n"})
    e.git(e.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    (e.state / "lane-common-rules.md").write_text("## Common rules\n")
    for sub in ("done", "failed", "held", "inflight"):
        (e.sq / sub).mkdir(exist_ok=True)
    return e


def lane(ops, name, files):
    ops.git(ops.repo, "checkout", "-q", "-b", f"lane/q-{name}", "main")
    for rel, text in files.items():
        (ops.repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (ops.repo / rel).write_text(text)
    ops.git(ops.repo, "add", "-A")
    ops.git(ops.repo, "commit", "-q", "-m", f"change {name}")
    ops.git(ops.repo, "checkout", "-q", "main")


def batch(ops, bid, names):
    """batch/<bid>: one commit on main holding every lane's change (as the ship runner builds it)."""
    ops.git(ops.repo, "checkout", "-q", "-b", f"batch/{bid}", "main")
    for n in names:
        ops.git(ops.repo, "checkout", f"lane/q-{n}", "--", ".")
    ops.git(ops.repo, "commit", "-q", "-m", f"batch {bid}")
    ops.git(ops.repo, "checkout", "-q", "main")


def inflight(ops, bid, names, why="FAILED batch/{b}: unit tests did not pass (java tests 10 failures 1)"):
    d = ops.sq / "inflight" / bid
    d.mkdir(parents=True)
    for i, n in enumerate(names):
        f = d / f"{n}.ship"
        f.write_text(f"branch=lane/q-{n}\nname={n}\ngroup=X1a\n")
        t = time.time() - 3600 + i
        os.utime(f, (t, t))
    (ops.logs / f"ship-{bid}.out").write_text(why.format(b=bid) + "\nDONE\n")


def record(ops, bid, failures):
    (ops.logs / f"ship-{bid}.failures.json").write_text(json.dumps({"schema": 1, "failures": failures}))


def test_decide_cli_reads_each_items_own_diff_from_git(ops, tmp_path):
    lane(ops, "lane-a", {"ui2/service/src/main/java/a/b/FooService.java": "class FooService { int x; }\n"})
    lane(ops, "lane-b", {"docs/note.md": "n\n"})
    rec = tmp_path / "f.json"
    fr.update(str(rec), [java("a.b.FooServiceTest", "rejectsEmpty")])
    r = ops.bash(f'python3 "{TESTREPORT}/failure_blame.py" decide --record "{rec}" --repo "{ops.repo}" --main main '
                 f'--item lane-a=lane/q-lane-a --item lane-b=lane/q-lane-b --plan-out "{tmp_path}/plan.json"')
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines()[:2] == [
        "BLAME lane-a FooServiceTest.rejectsEmpty direct: changed FooService.java, the class under test of "
        "FooServiceTest (ui2/service/src/main/java/a/b/FooService.java)", "REQUEUE lane-b"]
    assert json.loads((tmp_path / "plan.json").read_text())["branches"]["lane-a"] == "lane/q-lane-a"


# ---- failure_blame.py isolate: only the failing tests, on each item's own tree ---------------------------------------

def seam(ops):
    """The isolation command: fails when the tree it is given holds BROKEN (an item's own change), records its args."""
    log = ops.tmp / "seam.log"
    ops.fake("isolate-seam", f'echo "$(basename "$1") $2 $3" >> "{log}"\n[ -e "$1/BROKEN" ] && exit 1\nexit 0')
    return {"NEXUS_ISOLATE_CMD": str(ops.bin / "isolate-seam")}, log


def plan_file(ops, names, failures):
    path = ops.tmp / "plan.json"
    path.write_text(json.dumps({"isolate": names, "isolate_tests": failures,
                                "branches": {n: f"lane/q-{n}" for n in names}}))
    return path


def test_isolation_runs_only_the_failing_tests_and_names_the_item_whose_own_tree_fails(ops):
    lane(ops, "lane-a", {"BROKEN": "1\n"})
    lane(ops, "lane-b", {"docs/b.md": "b\n"})
    batch(ops, "B7", ["lane-a", "lane-b"])
    env, log = seam(ops)
    plan = plan_file(ops, ["lane-a", "lane-b"], [java("a.b.FooServiceTest", "rejectsEmpty"), java("a.b.FooServiceTest", "other")])
    r = ops.bash(f'python3 "{TESTREPORT}/failure_blame.py" isolate --plan "{plan}" --repo "{ops.repo}" --base batch/B7~1 '
                 f'--workdir "{ops.tmp}"', extra_env=env)
    lines = r.stdout.splitlines()
    assert "ITEM lane-a FAIL java service:a.b.FooServiceTest fails on the item's own tree" in lines
    assert "ITEM lane-b PASS the failing tests pass on the item's own tree" in lines
    assert any(ln.startswith("CULPRIT lane-a FooServiceTest.") for ln in lines) and lines[-1] == "DONE"
    calls = log.read_text().splitlines()
    assert len(calls) == 2 and all(c.endswith("java service:a.b.FooServiceTest") for c in calls)   # one run per item
    assert ops.git(ops.repo, "worktree", "list").count("\n") == 0                                    # trees removed


def test_isolation_where_every_item_passes_alone_is_flaky_or_interaction(ops):
    lane(ops, "lane-a", {"docs/a.md": "a\n"})
    lane(ops, "lane-b", {"docs/b.md": "b\n"})
    batch(ops, "B8", ["lane-a", "lane-b"])
    env, _ = seam(ops)
    plan = plan_file(ops, ["lane-a", "lane-b"], [{"kind": "vitest", "test_id": "tests/X.test.tsx > t",
                                                  "file": "ui2/frontend/tests/X.test.tsx"}])
    r = ops.bash(f'python3 "{TESTREPORT}/failure_blame.py" isolate --plan "{plan}" --repo "{ops.repo}" --base batch/B8~1 '
                 f'--workdir "{ops.tmp}"', extra_env=env)
    assert r.stdout.splitlines()[-2:] == ["FLAKY_OR_INTERACTION tests/X.test.tsx", "DONE"]


def test_an_e2e_spec_without_a_spec_runner_is_unsupported_not_a_pass(ops):
    lane(ops, "lane-a", {"docs/a.md": "a\n"})
    batch(ops, "B9", ["lane-a"])
    plan = plan_file(ops, ["lane-a"], [{"kind": "e2e", "test_id": "e2e/x.spec.ts:3", "file": "ui2/frontend/e2e/x.spec.ts"}])
    r = ops.bash(f'python3 "{TESTREPORT}/failure_blame.py" isolate --plan "{plan}" --repo "{ops.repo}" --base batch/B9~1 '
                 f'--workdir "{ops.tmp}"', extra_env={"NEXUS_ISOLATE_BACKEND": "local"})
    assert "ITEM lane-a UNSUPPORTED" in r.stdout and r.stdout.splitlines()[-2].startswith("UNSUPPORTED ")


# ---- ship-runner.sh: BLAME in the log, the rest re-queued, isolation instead of halves --------------------------------

def finish(ops, bid, env=None):
    r = ops.source("ship-runner.sh", f"finish_batch {bid}", extra_env=env)
    assert r.returncode == 0, r.stderr
    return r.stdout


def fields(path):
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)


def test_a_failed_batch_names_its_culprit_in_the_log_and_requeues_the_others_without_a_retry(ops):
    lane(ops, "lane-a", {"ui2/service/src/main/java/a/b/FooService.java": "class FooService { int y; }\n"})
    lane(ops, "lane-b", {"docs/b.md": "b\n"})
    lane(ops, "lane-c", {"docs/c.md": "c\n"})
    batch(ops, "B1", ["lane-a", "lane-b", "lane-c"])
    inflight(ops, "B1", ["lane-a", "lane-b", "lane-c"])
    record(ops, "B1", [java("a.b.FooServiceTest", "rejectsEmpty")])
    out = finish(ops, "B1")
    assert "BLAME lane-a FooServiceTest.rejectsEmpty direct: changed FooService.java" in out
    assert (ops.sq / "failed" / "lane-a.ship").exists()
    for n in ("lane-b", "lane-c"):
        f = fields(ops.sq / f"{n}.ship")
        assert "group" not in f and "retried" not in f
        assert f"REQUEUE {n}: not at fault for batch/B1" in out
    assert "bisected" not in out and "retrying" not in out
    brief = next(ops.lq.glob("*-fix-lane-a.brief")).read_text()
    assert "Recorded failures (logs/ship-B1.failures.json):" in brief and "FooServiceTest.rejectsEmpty" in brief


def test_the_pretest_log_alone_is_enough_to_name_the_culprit(ops):
    lane(ops, "lane-a", {"docs/a.md": "a\n"})
    lane(ops, "lane-b", {"ui2/service/src/main/java/a/b/FooService.java": "class FooService { int z; }\n"})
    batch(ops, "B2", ["lane-a", "lane-b"])
    inflight(ops, "B2", ["lane-a", "lane-b"])
    (ops.logs / "pretest-ship-B2.out").write_text("java tests 5 failures 1\nFAIL FooServiceTest.rejectsEmpty | expected 2\n")
    out = finish(ops, "B2")
    assert "BLAME lane-b FooServiceTest.rejectsEmpty" in out and (ops.sq / "failed" / "lane-b.ship").exists()
    data = json.loads((ops.logs / "ship-B2.failures.json").read_text())
    assert data["failures"][0]["file"] == "ui2/service/src/test/java/a/b/FooServiceTest.java"
    assert data["failures"][0]["class"] == "a.b.FooServiceTest" and data["failures"][0]["module"] == "service"


def wait_isolation(ops, bid, timeout=60):
    out = ops.logs / f"isolate-{bid}.out"
    end = time.time() + timeout
    while time.time() < end:
        if out.exists() and "DONE" in out.read_text():
            return out.read_text()
        time.sleep(0.5)
    raise AssertionError("isolation did not finish")


def test_an_ambiguous_failure_is_isolated_per_item_and_the_failing_tree_is_the_culprit(ops):
    lane(ops, "lane-a", {"docs/a.md": "a\n"})
    lane(ops, "lane-b", {"docs/b.md": "b\n", "BROKEN": "1\n"})
    lane(ops, "lane-c", {"docs/c.md": "c\n"})
    batch(ops, "B3", ["lane-a", "lane-b", "lane-c"])
    inflight(ops, "B3", ["lane-a", "lane-b", "lane-c"])
    record(ops, "B3", [java("a.b.ScriptRunBrokerTest")])
    env, log = seam(ops)
    out = finish(ops, "B3", env)
    assert "ISOLATE batch/B3: lane-a lane-b lane-c -- only the failing tests (ScriptRunBrokerTest.fails)" in out
    assert sorted(p.name for p in (ops.sq / "isolating" / "B3").glob("*.ship")) == ["lane-a.ship", "lane-b.ship", "lane-c.ship"]
    assert list(ops.sq.glob("*.ship")) == []          # candidates are not shipped while they are isolated
    wait_isolation(ops, "B3")
    out = ops.source("ship-runner.sh", "finish_isolation B3", extra_env=env).stdout
    assert "BLAME lane-b ScriptRunBrokerTest.fails java service:a.b.ScriptRunBrokerTest fails on the item's own tree" in out
    assert (ops.sq / "failed" / "lane-b.ship").exists() and not (ops.sq / "isolating" / "B3").exists()
    assert (ops.sq / "lane-a.ship").exists() and (ops.sq / "lane-c.ship").exists()
    assert "bisected" not in out and len(log.read_text().splitlines()) == 3


def test_every_item_passing_alone_requeues_all_and_records_the_failure_class_then_splits_on_a_repeat(ops):
    lane(ops, "lane-a", {"docs/a.md": "a\n"})
    lane(ops, "lane-b", {"docs/b.md": "b\n"})
    batch(ops, "B4", ["lane-a", "lane-b"])
    inflight(ops, "B4", ["lane-a", "lane-b"])
    record(ops, "B4", [java("a.b.ScriptRunBrokerTest")])
    env, _ = seam(ops)
    finish(ops, "B4", env)
    wait_isolation(ops, "B4")
    out = ops.source("ship-runner.sh", "finish_isolation B4", extra_env=env).stdout
    assert "FLAKY_OR_INTERACTION batch/B4: every candidate passes ScriptRunBrokerTest.fails alone" in out
    assert [fields(ops.sq / f"{n}.ship").get("interaction_suspect") for n in ("lane-a", "lane-b")] == ["B4", "B4"]
    assert "FLAKY_OR_INTERACTION batch/B4" in (ops.state / "failure-class-register.log").read_text()
    # The same items fail together again and again pass alone: an interaction -> halves, the last resort.
    batch(ops, "B5", ["lane-a", "lane-b"])
    for n in ("lane-a", "lane-b"):
        (ops.sq / "inflight" / "B5").mkdir(parents=True, exist_ok=True)
        (ops.sq / f"{n}.ship").rename(ops.sq / "inflight" / "B5" / f"{n}.ship")
    (ops.logs / "ship-B5.out").write_text("FAILED batch/B5: unit tests did not pass\nDONE\n")
    record(ops, "B5", [java("a.b.ScriptRunBrokerTest")])
    finish(ops, "B5", env)
    wait_isolation(ops, "B5")
    out = ops.source("ship-runner.sh", "finish_isolation B5", extra_env=env).stdout
    assert "split into halves (last resort)" in out
    assert [fields(ops.sq / f"{n}.ship")["group"] for n in ("lane-a", "lane-b")] == ["B5a", "B5b"]


def test_an_isolation_that_died_without_a_verdict_falls_back_to_the_last_resort(ops):
    d = ops.sq / "isolating" / "B6"
    d.mkdir(parents=True)
    for n in ("lane-a", "lane-b"):
        (d / f"{n}.ship").write_text(f"branch=lane/q-{n}\nname={n}\nretried=1\n")
    (d / "pid").write_text("999999\n")
    out = ops.source("ship-runner.sh", "finish_isolation B6").stdout
    assert "isolation of batch/B6 gave no verdict" in out and "split into halves" in out
    assert [fields(ops.sq / f"{n}.ship")["group"] for n in ("lane-a", "lane-b")] == ["B6a", "B6b"]


def test_an_isolation_still_running_is_left_alone(ops):
    d = ops.sq / "isolating" / "B7"
    d.mkdir(parents=True)
    (d / "lane-a.ship").write_text("branch=lane/q-lane-a\nname=lane-a\n")
    (d / "pid").write_text(f"{os.getpid()}\n")
    ops.source("ship-runner.sh", "finish_isolation B7")
    assert (d / "lane-a.ship").exists()


def test_the_ship_loop_finishes_isolations_and_creates_their_folder():
    text = (OPS / "ship-runner.sh").read_text()
    assert 'for d in "$SQ"/isolating/*/; do [ -d "$d" ] && finish_isolation' in text
    assert '"$SQ/isolating"' in text


# ---- jt.sh writes the record; status.sh prints the last BLAME lines --------------------------------------------------

def test_jt_writes_failing_java_tests_into_the_record_only_when_asked(ops, tmp_path):
    ui2 = tmp_path / "wt" / "ui2"
    results = ui2 / "worker" / "build" / "test-results" / "test"
    results.mkdir(parents=True)
    (results / "TEST-c.ReadTest.xml").write_text(junit("c.ReadTest", "reads", "boom", "boom"))
    rec = tmp_path / "ship-B1.failures.json"
    ops.source("jt.sh", f'jt_record java "{ui2}"')
    assert not rec.exists()
    r = ops.source("jt.sh", f'jt_record java "{ui2}"', extra_env={"NEXUS_FAILURES_JSON": str(rec)})
    assert r.returncode == 0
    [f] = json.loads(rec.read_text())["failures"]
    assert f["test_id"] == "ReadTest.reads" and f["module"] == "worker" and f["phase"] == "pretest"


def test_shipq3_points_the_pretest_and_the_preview_at_the_record_beside_the_ship_log():
    text = (OPS / "shipq3.sh").read_text()
    assert 'export NEXUS_FAILURES_JSON=$S/$LOG.failures.json; rm -f "$NEXUS_FAILURES_JSON"' in text
    orchestrate = (OPS.parent / "standalone_orchestrate.py").read_text()
    assert "_record_preview_failures(failed_tests, repo, commit)" in orchestrate


def test_status_prints_the_last_blame_lines(ops):
    (ops.logs / "ship-runner.log").write_text("\n".join([
        "2026-12-02 10:00:00 SHIPPING batch/D1: a b",
        "2026-12-02 10:40:00 BLAME lane-a FooServiceTest.rejectsEmpty direct: changed FooService.java",
        "2026-12-02 10:41:00 ISOLATE batch/D2: lane-b lane-c -- only the failing tests (X.y) run",
        "2026-12-02 10:50:00 FLAKY_OR_INTERACTION batch/D2: every candidate passes X.y alone"]) + "\n")
    out = ops.bash(f'bash "{OPS}/status.sh"').stdout
    tail = out.split("last blame:\n", 1)[1].splitlines()
    assert [ln.split(" ", 3)[2] for ln in tail] == ["BLAME", "ISOLATE", "FLAKY_OR_INTERACTION"]


def test_status_is_quiet_about_blame_when_nothing_was_blamed(ops):
    assert "last blame" not in ops.bash(f'bash "{OPS}/status.sh"').stdout


def test_many_items_isolated_concurrently_never_fail_to_add_a_worktree(ops):
    names = [f"lane-{c}" for c in "abcdef"]
    for n in names:
        lane(ops, n, {f"docs/{n}.md": f"{n}\n"})
    batch(ops, "B10", names)
    env, _ = seam(ops)
    plan = plan_file(ops, names, [java("a.b.FooServiceTest", "fails")])
    for _ in range(5):
        r = ops.bash(f'python3 "{TESTREPORT}/failure_blame.py" isolate --plan "{plan}" --repo "{ops.repo}" '
                     f'--base batch/B10~1 --workdir "{ops.tmp}"', extra_env=env)
        assert "worktree add failed" not in r.stdout + r.stderr
        assert all(f"ITEM {n} PASS" in r.stdout for n in names)
        assert ops.git(ops.repo, "worktree", "list").count("\n") == 0
