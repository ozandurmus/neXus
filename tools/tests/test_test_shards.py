"""Shard plan, quota arithmetic and result merging of a HOST-A ui2-test run (docs/design/TEST_SPEED_2026_12_02.md).

Offline: pure functions of tools/delivery/test_shards.py and hosta_test_run.py's shard driver with a fake session.
"""
import json
from pathlib import Path
import sys
import threading

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import hosta_test_run as driver  # noqa: E402
import hosta_test_run_remote as remote  # noqa: E402
import test_shards as shards  # noqa: E402

GI = 1024 ** 3


def template():
    return shards.load_template()


def quota():
    return shards.load_quota()


def pod_max():
    return shards.load_pod_max()


def scope(**over):
    s = {"java": "scoped", "tasks": [":service:test", ":worker:test"], "integration": False, "vitest": False}
    s.update(over)
    return s


# ------------------------------------------------------------------------------------------------ settings

def test_settings_have_defaults_and_refuse_bad_values():
    conf = shards.settings({})
    assert conf["shards"] == 3 and conf["vitest_pod"] is True and conf["default_s"] == 60
    assert conf["durations"] == shards.DURATIONS_FILE
    conf = shards.settings({"NEXUS_TEST_SHARDS": "1", "NEXUS_TEST_VITEST_POD": "0", "NEXUS_TEST_SHARD_DEFAULT_S": "5",
                            "NEXUS_TEST_SHARD_DURATIONS": "/x.json"})
    assert (conf["shards"], conf["vitest_pod"], conf["default_s"], conf["durations"]) == (1, False, 5, Path("/x.json"))
    for bad in ({"NEXUS_TEST_SHARDS": "0"}, {"NEXUS_TEST_SHARDS": "many"}, {"NEXUS_TEST_VITEST_POD": "2"},
                {"NEXUS_TEST_SHARD_DEFAULT_S": "-1"}):
        with pytest.raises(ValueError):
            shards.settings(bad)


def test_durations_file_is_measured_seconds_per_task_and_names_its_source():
    data = json.loads(shards.DURATIONS_FILE.read_text(encoding="utf-8"))
    assert data["source"] and "TEST_SPEED_2026_12_02" in data["source"]
    tasks = shards.load_durations(shards.DURATIONS_FILE)
    assert {":service:test", ":worker:test", ":integration-tests:test", "vitest"} <= set(tasks)
    for task in tasks:
        assert task == "vitest" or shards.TASK.fullmatch(task), task
    modules = {p.parent.name for p in (ROOT / "ui2").glob("*/build.gradle.kts")}
    assert {t.split(":")[1] for t in tasks if t != "vitest"} <= modules, "a task the repository no longer has"


def test_unreadable_durations_are_empty_not_an_error(tmp_path):
    assert shards.load_durations(tmp_path / "missing.json") == {}
    (tmp_path / "bad.json").write_text("{not json")
    assert shards.load_durations(tmp_path / "bad.json") == {}
    (tmp_path / "odd.json").write_text(json.dumps({"tasks": {":a:test": "x", ":b:test": -1, ":c:test": 7, ":d:test": True}}))
    assert shards.load_durations(tmp_path / "odd.json") == {":c:test": 7.0}


# ------------------------------------------------------------------------------------------------ quantities

@pytest.mark.parametrize("value,milli", [("8", 8000), ("500m", 500), ("0.5", 500), (4, 4000), ("100m", 100)])
def test_cpu_quantities(value, milli):
    assert shards.cpu_milli(value) == milli


@pytest.mark.parametrize("value,size", [("12Gi", 12 * GI), ("512Mi", 512 * 1024 ** 2), ("1Mi", 1024 ** 2),
                                        ("2G", 2 * 1000 ** 3), ("1024", 1024), ("45Gi", 45 * GI)])
def test_memory_quantities(value, size):
    assert shards.bytes_of(value) == size


# ------------------------------------------------------------------------------------------------ quota

def test_pod_usage_counts_every_container_and_drops_the_database_without_integration():
    with_db = shards.pod_usage(shards.pod_spec(template(), True))
    without_db = shards.pod_usage(shards.pod_spec(template(), False))
    # runner 8 CPU / 12 Gi; database sidecar 4 CPU / 2 Gi and the password init container 0.1 CPU / 64 Mi on top.
    assert without_db["limits.cpu"] == 8000 and without_db["limits.memory"] == 12 * GI
    assert with_db["limits.cpu"] == 12100 and with_db["limits.memory"] == 14 * GI + 64 * 1024 ** 2
    assert with_db["requests.cpu"] > without_db["requests.cpu"]


def test_the_six_pod_quota_fits_three_java_pods_beside_a_vitest_pod_for_a_pretest():
    # PO 2026-12-24: pods 6 (was 4), limits x 1.5; the seventh pod is refused by the pod count
    n, separate = shards.fit_shards(template(), quota(), pod_max(), 3, True, True)
    assert (n, separate) == (3, True)
    with_db = shards.pod_usage(shards.pod_spec(template(), True))
    without_db = shards.pod_usage(shards.pod_spec(template(), False))
    assert shards.fits([with_db, without_db, without_db, without_db], quota(), pod_max())
    rows = {r[0]: r for r in shards.quota_rows([with_db] + [without_db] * 6, quota(), pod_max())}
    assert not rows["pods"][3]


def test_a_lane_or_harness_run_is_planned_for_two_pods_a_pretest_for_the_whole_quota():
    lane = driver.shard_quota("lane", quota())
    assert lane["pods"] == "2" and lane["limits.memory"] == quota()["limits.memory"]
    assert driver.shard_quota("harness", quota())["pods"] == "2"
    assert driver.shard_quota("pretest", quota())["pods"] == "6"
    assert shards.fit_shards(template(), lane, pod_max(), 3, True, True) == (1, True)
    assert shards.fit_shards(template(), lane, pod_max(), 3, True, False) == (2, False)
    assert shards.fit_shards(template(), driver.shard_quota("pretest", quota()), pod_max(), 3, True, False) == (3, False)


def test_without_vitest_java_pods_fit_up_to_the_quota_and_never_more():
    assert shards.fit_shards(template(), quota(), pod_max(), 3, True, False) == (3, False)
    assert shards.fit_shards(template(), quota(), pod_max(), 12, True, False) == (6, False)
    assert shards.fit_shards(template(), quota(), pod_max(), 1, True, True) == (1, True)


def test_vitest_stays_beside_java_when_the_setting_says_so_or_nothing_else_fits():
    assert shards.fit_shards(template(), quota(), pod_max(), 3, True, True, vitest_pod=False) == (3, False)
    tight = dict(quota(), pods="1")
    assert shards.fit_shards(template(), tight, pod_max(), 3, True, True) == (1, False)
    assert shards.fit_shards(template(), dict(quota(), pods="0"), pod_max(), 3, True, True) == (0, False)


def test_a_pod_above_the_limit_range_pod_maximum_never_fits():
    small = {"cpu": "4", "memory": "15Gi", "ephemeral-storage": "10Gi"}
    assert shards.fit_shards(template(), quota(), small, 3, False, False) == (0, False)


@pytest.mark.parametrize("wanted", range(1, 13))
@pytest.mark.parametrize("integration", [True, False])
@pytest.mark.parametrize("vitest", [True, False])
def test_every_plan_fits_the_quota_and_the_pod_maximum(wanted, integration, vitest):
    s = scope(java="full", tasks=[], integration=integration, vitest=vitest)
    modules = [p.parent.name for p in (ROOT / "ui2").glob("*/build.gradle.kts")]
    result = shards.plan(s, modules, shards.load_durations(shards.DURATIONS_FILE), 60, wanted, quota(), pod_max(),
                         template())
    pods = [shards.pod_usage(shards.pod_spec(template(), shard["integration"])) for shard in result["shards"]]
    assert shards.fits(pods, quota(), pod_max()), result
    assert sum(shard["integration"] for shard in result["shards"]) == int(integration)
    assert sum(shard["vitest"] for shard in result["shards"]) == int(vitest)


# ------------------------------------------------------------------------------------------------ packing

def test_longest_first_packing_balances_and_is_deterministic():
    weights = {"a": 300, "b": 250, "c": 180, "d": 150, "e": 100, "f": 20, "g": 10}
    groups = shards.pack(weights, 2)
    assert groups == [["a", "d", "f", "g"], ["b", "c", "e"]]
    loads = [sum(weights[i] for i in g) for g in groups]
    assert max(loads) - min(loads) <= max(weights.values())
    assert shards.pack(weights, 2) == groups
    assert shards.pack({"x": 1}, 3) == [["x"]], "empty bins are dropped"
    assert shards.pack({"x": 5, "y": 5}, 2) == [["x"], ["y"]], "ties by name"
    with pytest.raises(ValueError):
        shards.pack(weights, 0)


def test_each_item_lands_in_exactly_one_bin():
    weights = {":m%d:test" % i: (i * 37) % 101 for i in range(30)}
    for bins in range(1, 6):
        groups = shards.pack(weights, bins)
        flat = [item for g in groups for item in g]
        assert sorted(flat) == sorted(weights) and len(groups) <= bins


# ------------------------------------------------------------------------------------------------ plan

DURATIONS = {":service:test": 280, ":worker:test": 210, ":packet-analysis:test": 250, ":sanitizer:test": 180,
             ":integration-tests:test": 320, ":cli:test": 5, "vitest": 200}


def run_plan(s, wanted=3, modules=(), vitest_pod=True, durations=DURATIONS):
    # the former three-pod quota: the packing numbers below were measured with it (the namespace has four pods since class 52)
    return shards.plan(s, list(modules), durations, 60, wanted, dict(quota(), pods="3"), pod_max(), template(), vitest_pod)


def test_plan_splits_java_and_integration_by_duration_and_gives_vitest_its_own_pod():
    s = scope(tasks=[":service:test", ":worker:test", ":packet-analysis:test", ":sanitizer:test", ":cli:test"],
              integration=True, vitest=True)
    result = run_plan(s)
    assert result["java_pods"] == 2 and result["vitest_pod"] is True and len(result["shards"]) == 3
    java = result["shards"][:2]
    # 320 integration | 280 service ... longest first onto the lighter pod
    assert java[0] == {"java": "scoped", "tasks": [":worker:test", ":sanitizer:test"], "integration": True,
                       "vitest": False}
    assert java[1] == {"java": "scoped", "tasks": [":service:test", ":packet-analysis:test", ":cli:test"],
                       "integration": False, "vitest": False}
    assert result["shards"][2] == {"java": "none", "tasks": [], "integration": False, "vitest": True}
    assert result["loads"] == [710.0, 535.0, 200.0]
    for shard in result["shards"]:
        remote.validate_scope(dict(shard))


def test_plan_of_a_full_run_lists_every_module_but_integration_tests_and_the_worker_aggregate():
    modules = ["service", "worker", "worker-core", "worker-backup", "worker-configuration", "worker-devices",
               "worker-policy", "worker-operations", "app", "integration-tests", "cli"]
    result = run_plan(scope(java="full", tasks=[]), wanted=2, modules=modules)
    tasks = sorted(t for shard in result["shards"] for t in shard["tasks"])
    assert ":worker:test" not in tasks
    assert tasks == sorted(":%s:test" % m for m in modules if m not in ("worker", "integration-tests"))
    assert not any(shard["integration"] for shard in result["shards"])
    with pytest.raises(ValueError):
        run_plan(scope(java="full", tasks=[]), modules=[])


def test_plan_keeps_one_job_when_there_is_nothing_to_split():
    one = scope(tasks=[":worker:test"])
    assert run_plan(one)["shards"] == [one]
    vitest_only = scope(java="none", tasks=[], vitest=True)
    assert run_plan(vitest_only)["shards"] == [vitest_only]
    both = scope(tasks=[":worker:test"], vitest=True)
    assert run_plan(both, wanted=1, vitest_pod=False)["shards"] == [both]


def test_one_java_pod_still_moves_vitest_to_its_own_pod():
    result = run_plan(scope(tasks=[":worker:test", ":service:test"], vitest=True), wanted=1)
    assert [s["vitest"] for s in result["shards"]] == [False, True]
    assert result["shards"][0]["tasks"] == [":worker:test", ":service:test"], "the caller's order inside a shard"


def test_vitest_joins_the_heaviest_java_pod_when_the_setting_keeps_it_beside_java():
    result = run_plan(scope(tasks=[":worker:test", ":service:test"], vitest=True), wanted=2, vitest_pod=False)
    assert len(result["shards"]) == 2 and result["shards"][0]["vitest"] and not result["shards"][1]["vitest"]


def test_unknown_tasks_weigh_the_default():
    result = run_plan(scope(tasks=[":a:test", ":b:test", ":c:test"]), wanted=3, durations={})
    assert result["loads"] == [60.0, 60.0, 60.0]


# ------------------------------------------------------------------------------------------------ merging

def phase(**over):
    p = dict(name="java", status="PASS", reason="none", exit_code=0, duration_s=12, tests=40, failures=0, errors=0,
             skipped=1, failed=[])
    p.update(over)
    return p


def summary(*phases_, status=None):
    worst = max((shards.RANK[p["status"]] for p in phases_), default=2)
    return {"status": status or ("PASS", "FAIL", "ERROR")[worst], "reason": "none", "phases": list(phases_)}


def test_merged_summary_sums_counts_keeps_the_longest_duration_and_the_worst_status():
    a = summary(phase(duration_s=100, tests=10))
    b = summary(phase(duration_s=300, tests=20, status="FAIL", exit_code=1, failures=1, failed=["BetaTest.breaks"]),
                phase(name="integration", tests=5, duration_s=50))
    c = summary(phase(name="vitest", tests=7, duration_s=90))
    merged = shards.merge_summaries([a, b, c])
    remote.validate_summary(merged)
    assert merged["status"] == "FAIL"
    assert [p["name"] for p in merged["phases"]] == ["java", "integration", "vitest"]
    java = merged["phases"][0]
    assert (java["tests"], java["failures"], java["duration_s"], java["exit_code"]) == (30, 1, 300, 1)
    assert java["failed"] == ["BetaTest.breaks"] and java["status"] == "FAIL" and java["skipped"] == 2


def test_merged_summary_caps_failed_names_and_passes_only_when_every_shard_passes():
    many = ["T%d.x" % i for i in range(30)]
    a = summary(phase(status="FAIL", exit_code=1, failures=30, failed=many))
    b = summary(phase(status="FAIL", exit_code=1, failures=30, failed=["U%d.x" % i for i in range(30)]))
    merged = shards.merge_summaries([a, b])
    assert len(merged["phases"][0]["failed"]) == 40 and merged["phases"][0]["failures"] == 60
    remote.validate_summary(merged)
    assert shards.merge_summaries([summary(phase()), summary(phase())])["status"] == "PASS"


def test_merged_summary_reports_a_stale_image_or_an_empty_error_shard():
    stale = {"status": "IMAGE_STALE", "reason": "dependency_files_changed", "phases": []}
    assert shards.merge_summaries([summary(phase()), stale]) == stale
    broken = {"status": "ERROR", "reason": "frontend_build", "phases": []}
    merged = shards.merge_summaries([summary(phase()), broken])
    assert merged == {"status": "ERROR", "reason": "frontend_build", "phases": []}
    remote.validate_summary(merged)


def result(status, reason="none", run="ui2-test-run-%012d" % 1, **extra):
    r = {"status": status, "reason": reason, "run": run, "commit": "a" * 40, "tree": "b" * 40}
    r.update(extra)
    return r


def test_merged_result_passes_only_when_every_shard_passes():
    rs = [result("PASS", summary=summary(phase()), queued_s=3, host_s=200),
          result("PASS", summary=summary(phase(name="vitest")), queued_s=9, host_s=150)]
    merged = driver.merge_results(rs, "a" * 40, "b" * 40)
    assert merged["status"] == "PASS" and merged["queued_s"] == 9 and merged["host_s"] == 200
    assert [p["name"] for p in merged["summary"]["phases"]] == ["java", "vitest"]
    assert driver.EXIT[merged["status"]] == 0


def test_a_failed_shard_fails_the_run_and_keeps_its_names():
    rs = [result("PASS", summary=summary(phase())),
          result("FAIL", summary=summary(phase(status="FAIL", exit_code=1, failures=1, failed=["BetaTest.breaks"])))]
    merged = driver.merge_results(rs, "a" * 40, "b" * 40)
    assert merged["status"] == "FAIL" and merged["summary"]["phases"][0]["failed"] == ["BetaTest.breaks"]


@pytest.mark.parametrize("others,expect", [
    ([result("ERROR", "image_pull")], ("ERROR", "image_pull")),
    ([result("TIMEOUT", "deadline")], ("TIMEOUT", "deadline")),
    ([result("NOT_CONFIGURED", "no_test_namespace"), result("ERROR", "image_pull")], ("NOT_CONFIGURED", "no_test_namespace")),
    ([result("IMAGE_STALE", "dependency_files_changed",
             summary={"status": "IMAGE_STALE", "reason": "dependency_files_changed", "phases": []})],
     ("IMAGE_STALE", "dependency_files_changed")),
    ([result("ERROR", "interrupted"), result("ERROR", "image_pull")], ("ERROR", "image_pull")),
    ([result("ERROR", "interrupted")], ("ERROR", "interrupted")),
])
def test_a_shard_without_a_verdict_decides_the_run_and_a_cancelled_one_never_hides_why(others, expect):
    rs = [result("FAIL", summary=summary(phase(status="FAIL", exit_code=1, failures=1, failed=["A.b"])))] + others
    merged = driver.merge_results(rs, "a" * 40, "b" * 40)
    assert (merged["status"], merged["reason"]) == expect
    assert "summary" not in merged or merged["summary"]["status"] == merged["status"]


# ------------------------------------------------------------------------------------------------ shard driver

def test_shards_run_side_by_side_and_a_stop_without_verdict_cancels_the_rest():
    started, release = [], threading.Event()

    def fake(repo, commit, tree, s, timeout_s, host, cancel=None, clock=None):
        started.append(s)
        if s["vitest"]:
            return result("ERROR", "image_pull")
        # the java shards wait for each other: only side-by-side runs get here, then for the cancel
        release.wait(5) if len(started) < 3 else release.set()
        assert cancel.wait(5), "the failed vitest shard cancels the others"
        return result("ERROR", "interrupted")
    plan_shards = [scope(tasks=[":a:test"]), scope(tasks=[":b:test"]), scope(java="none", tasks=[], vitest=True)]
    merged, reports = driver.run_shards(Path("."), "a" * 40, "b" * 40, plan_shards, 300, "h", runner=fake)
    assert len(started) == 3
    assert (merged["status"], merged["reason"]) == ("ERROR", "image_pull")
    assert [r["scope"] for r in reports] == plan_shards


def test_a_shard_that_raises_is_an_error_of_the_run():
    def fake(repo, commit, tree, s, timeout_s, host, cancel=None, clock=None):
        if s["tasks"] == [":a:test"]:
            raise ValueError("ref")
        return result("PASS", summary=summary(phase()))
    merged, _ = driver.run_shards(Path("."), "a" * 40, "b" * 40, [scope(tasks=[":a:test"]), scope(tasks=[":b:test"])],
                                  300, "h", runner=fake)
    assert (merged["status"], merged["reason"]) == ("ERROR", "runner")


def test_shard_plan_falls_back_to_one_job_when_the_settings_are_bad(tmp_path):
    s = scope()
    plan = driver.shard_plan(tmp_path, "a" * 40, s, env={"NEXUS_TEST_SHARDS": "zero"})
    assert plan["shards"] == [s] and plan["why"].startswith("one Job")


# ------------------------------------------------------------------------------------------------ integration parts

PKG = "com.securityexpert.nexus.ui2.integration."
CLASSES = [PKG + "Class%02dTest" % i for i in range(20)]
SECONDS = {name: 5 + (i * 13) % 40 for i, name in enumerate(CLASSES)}
UNSEEN = PKG + "BrandNewTest"


def parts_scope(**over):
    s = scope(tasks=[":worker:test"], integration=True, vitest=True)
    s.update(over)
    return s


def parts_run(s=None, pods="2", classes=CLASSES, seconds=SECONDS, parts=12, overhead=10.0, durations=DURATIONS):
    return shards.plan(s or parts_scope(), [], durations, 60, 3, dict(quota(), pods=pods), pod_max(), template(), True,
                       classes=classes, class_seconds=seconds, overhead_s=overhead, parts=parts)


def run_by(shard, candidate):
    """The classes a shard's integration phase runs out of `candidate`, as Gradle's include/exclude patterns decide."""
    part = shard.get("integration_part")
    if not shard["integration"]:
        return []
    named = set(part["classes"]) if part else set(candidate)
    return [c for c in candidate if (c in named) == (not part or part["mode"] == "include")]


@pytest.mark.parametrize("pods", ["2", "3", "6"])
def test_every_class_runs_in_exactly_one_part_and_an_unknown_one_still_runs(pods):
    result = parts_run(pods=pods)
    assert result["integration_parts"] >= 2 and len(result["shards"]) <= int(pods)
    everything = CLASSES + [UNSEEN]
    ran = [c for shard in result["shards"] for c in run_by(shard, everything)]
    assert sorted(ran) == sorted(everything), "each class once, none left out"
    modes = [s["integration_part"]["mode"] for s in result["shards"] if s["integration"]]
    assert modes.count("exclude") == 1, "one part takes whatever no other part names"
    assert sorted(t for s in result["shards"] for t in s["tasks"]) == [":worker:test"]
    assert sum(s["vitest"] for s in result["shards"]) == 1
    for shard in result["shards"]:
        remote.validate_scope(dict(shard))
        assert shard["integration"] == ("integration_part" in shard)
    pods_used = [shards.pod_usage(shards.pod_spec(template(), s["integration"])) for s in result["shards"]]
    assert shards.fits(pods_used, dict(quota(), pods=pods), pod_max())
    assert parts_run(pods=pods) == result, "the same tree gives the same split, so a passed part can be taken over"


def test_the_parts_balance_the_pods_and_an_unmeasured_class_weighs_the_median():
    weights = shards.part_weights(["a", "b", "c", "d"], {"a": 10, "b": 30, "c": 50}, 1200)
    assert weights["d"] == weights["b"] and sum(weights.values()) == pytest.approx(1200)
    assert shards.part_weights(["a", "b"], {}, 100) == {"a": 50, "b": 50}
    result = parts_run(s=scope(tasks=[], java="none", integration=True))
    assert result["integration_parts"] == 2
    assert max(result["loads"]) - min(result["loads"]) <= max(shards.part_weights(CLASSES, SECONDS, 320).values())


def test_one_pod_only_keeps_the_phase_whole():
    for plan in (parts_run(pods="1"), parts_run(parts=1), parts_run(classes=[]),
                 parts_run(s=parts_scope(integration_tests=[CLASSES[0]])), parts_run(classes=CLASSES[:1])):
        assert "integration_classes" not in plan
        assert [s["integration"] for s in plan["shards"]].count(True) == 1
        assert not any("integration_part" in s for s in plan["shards"])


def test_more_parts_than_pods_are_cut_to_the_pods():
    result = parts_run(pods="2", parts=12)
    assert result["integration_parts"] == 2 and len(result["shards"]) == 2
    assert parts_run(pods="6", parts=2)["integration_parts"] == 2


def test_a_part_scope_outside_the_closed_form_is_refused():
    good = {"mode": "include", "classes": CLASSES[:2]}
    base = scope(tasks=[], java="none", integration=True)
    remote.validate_scope(dict(base, integration_part=good))
    for bad in (dict(base, integration_part=dict(good, mode="only")), dict(base, integration_part=dict(good, classes=[])),
                dict(base, integration_part=dict(good, classes=["--rerun-tasks"])),
                dict(base, integration_part=dict(good, classes=CLASSES[:1] * 2)),
                dict(base, integration_part=good, integration_tests=CLASSES[:1]),
                dict(base, integration=False, vitest=True, integration_part=good)):
        with pytest.raises(ValueError):
            remote.validate_scope(bad)


def test_the_job_carries_the_part_to_the_pod():
    image = "registry.kube-system.svc.cluster.local/nexus-ui2-test-runner@sha256:" + "a" * 64
    for part in ({"mode": "exclude", "classes": CLASSES[:2]}, None):
        s = scope(tasks=[], java="none", integration=True, **({"integration_part": part} if part else {}))
        job = remote.render_job(template(), "ui2-test-run-" + "0" * 12, image, s, 900)
        env = {e["name"]: e.get("value") for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}
        assert env["TEST_INTEGRATION_PART_MODE"] == (part["mode"] if part else "")
        assert env["TEST_INTEGRATION_PART_CLASSES"] == (" ".join(part["classes"]) if part else "")


def timed(names, **over):
    p = phase(name="integration", skipped=0, tests=len(names), classes={n: 3 for n in names}, window_s=40, db_s=2)
    p.update(over)
    return p


def part_shard(names):
    return scope(tasks=[], java="none", integration=True, integration_part={"mode": "include", "classes": list(names)})


def fake_parts(outcomes, calls=None):
    def fake(repo, commit, tree, s, timeout_s, host, cancel=None, clock=None):
        names = s["integration_part"]["classes"]
        if calls is not None:
            calls.append(names[0])
        status, reported = outcomes[names[0]]
        over = {} if status == "PASS" else {"status": "FAIL", "exit_code": 1, "failures": 1, "failed": ["Class05Test.breaks"]}
        return result(status, summary=summary(timed(reported, **over)), run="ui2-test-run-%012d" % int(names[0][-6:-4]))
    return fake


def run_parts(outcomes, planned, tmp_path=None, calls=None):
    plan_shards = [part_shard(CLASSES[:5]), part_shard(CLASSES[5:10])]
    merged, reports = driver.run_shards(Path("."), "a" * 40, "b" * 40, plan_shards, 300, "h",
                                        runner=fake_parts(outcomes, calls),
                                        passed=driver.PassedShards(tmp_path / "passed.json", "b" * 40) if tmp_path else None)
    driver.verify_parts(merged, {"integration_classes": planned, "integration_parts": 2})
    return merged, reports


def test_a_split_phase_merges_into_one_that_names_every_class():
    merged, reports = run_parts({CLASSES[0]: ("PASS", CLASSES[:5]), CLASSES[5]: ("PASS", CLASSES[5:10])}, CLASSES[:10])
    assert merged["status"] == "PASS" and driver.EXIT[merged["status"]] == 0
    only, = merged["summary"]["phases"]
    assert only["tests"] == 10 and sorted(only["classes"]) == CLASSES[:10] and only["db_s"] == 4
    assert merged["integration_parts"] == {"parts": 2, "planned_classes": 10, "reported_classes": 10, "missing": []}
    remote.validate_summary(merged["summary"])
    assert [r["scope"]["integration_part"] for r in reports] == [{"mode": "include", "classes": 5}] * 2


def test_a_planned_class_without_a_report_is_an_error_never_a_pass():
    merged, _ = run_parts({CLASSES[0]: ("PASS", CLASSES[:5]), CLASSES[5]: ("PASS", CLASSES[5:9])}, CLASSES[:10])
    assert (merged["status"], merged["reason"]) == ("ERROR", "class_missing")
    assert merged["integration_parts"]["missing"] == [CLASSES[9]]
    remote.validate_summary(merged["summary"])
    assert merged["summary"]["phases"][0]["status"] == "ERROR"


def test_a_failed_part_is_named_and_the_passed_one_is_taken_over_by_the_next_try(tmp_path):
    calls = []
    failed = {CLASSES[0]: ("PASS", CLASSES[:5]), CLASSES[5]: ("FAIL", CLASSES[5:10])}
    merged, reports = run_parts(failed, CLASSES[:10], tmp_path, calls)
    assert merged["status"] == "FAIL" and merged["summary"]["phases"][0]["failed"] == ["Class05Test.breaks"]
    assert [r["status"] for r in reports] == ["PASS", "FAIL"]
    calls.clear()
    again, reports = run_parts({CLASSES[5]: ("PASS", CLASSES[5:10])}, CLASSES[:10], tmp_path, calls)
    assert calls == [CLASSES[5]], "only the failed part runs again"
    assert again["status"] == "PASS" and reports[0]["taken_over"] is True
    assert again["integration_parts"]["reported_classes"] == 10


def test_the_timing_keys_are_checked():
    for bad in (timed(CLASSES[:1], name="java"), timed(["not a class"]), timed(CLASSES[:1], db_s=-1),
                {k: v for k, v in timed(CLASSES[:1]).items() if k != "window_s"}):
        with pytest.raises(ValueError):
            remote.validate_summary(summary(bad))


def test_the_candidate_classes_are_those_whose_source_holds_a_test(tmp_path):
    import subprocess
    root = tmp_path / driver.INTEGRATION_SOURCES / "com" / "securityexpert" / "it"
    root.mkdir(parents=True)
    (root / "AlphaTest.java").write_text("class AlphaTest {\n    @Test\n    void a() {}\n}\n")
    (root / "BetaTest.java").write_text("class BetaTest {\n    @ParameterizedTest(name = \"x\")\n    void b() {}\n}\n")
    (root / "BaseTest.java").write_text("public abstract class BaseTest {\n    @Test\n    void c() {}\n}\n")
    (root / "Fixture.java").write_text("final class Fixture {\n    // @Test is only mentioned here\n}\n")

    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t" + "@" + "example.invalid",
                        *args], check=True, capture_output=True)
    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "x")
    assert driver.candidate_integration_classes(tmp_path, "HEAD") == ["com.securityexpert.it.AlphaTest",
                                                                      "com.securityexpert.it.BetaTest"]
    assert driver.candidate_integration_classes(tmp_path, "0" * 40) == []


def test_the_durations_of_the_parts_are_read_with_a_default(tmp_path):
    path = tmp_path / "d.json"
    path.write_text(json.dumps({"integration_classes": {"a.B": 3, "c.D": "x"}, "integration_overhead_s": 90}))
    assert shards.load_integration(path) == ({"a.B": 3.0}, 90.0)
    assert shards.load_integration(tmp_path / "none.json") == ({}, shards.DEFAULT_PART_OVERHEAD_S)
