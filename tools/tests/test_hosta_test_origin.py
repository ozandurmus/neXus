"""Origin label, ship pretest priority and lane pod reserve of the HOST-A test namespace (ship failure class 52, 2026-12-10).

Offline: the manifests are read, hosta_test_run_remote.py's job render and create gate run with kubectl replaced.
docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md, "Ship pretest priority and the lane pod reserve".
"""
import base64
import io
import json
from pathlib import Path
import subprocess
import sys
import time
import types

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import hosta_test_run as driver  # noqa: E402
import hosta_test_run_remote as remote  # noqa: E402

NS_DIR = ROOT / "deploy" / "ui2-test"
IMAGE = "registry.kube-system.svc.cluster.local/nexus-ui2-test-runner@sha256:" + "a" * 64
RUN_NAME = "ui2-test-run-0123456789ab"
SCOPE = {"java": "scoped", "tasks": [":worker:test"], "integration": False, "vitest": False}


def docs(path):
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]


def template():
    job, = [d for p in sorted(NS_DIR.glob("*.yaml")) for d in docs(p) if d["kind"] == "Job"]
    return job


def priority_classes():
    return {d["metadata"]["name"]: d for d in docs(NS_DIR / "01-priority-class.yaml") if d["kind"] == "PriorityClass"}


def render(origin=None):
    return remote.render_job(template(), RUN_NAME, IMAGE, SCOPE, 600) if origin is None else \
        remote.render_job(template(), RUN_NAME, IMAGE, SCOPE, 600, origin)


# ------------------------------------------------------------------------------------------------ manifests

def test_the_ship_class_sits_between_the_lane_class_and_every_production_class_and_never_preempts():
    classes = priority_classes()
    lane, ship = classes["ui2-test"], classes["ui2-test-ship"]
    production = [d for p in (ROOT / "deploy").rglob("*.yaml") if NS_DIR not in p.parents for d in docs(p)
                  if d.get("kind") == "PriorityClass"]
    assert production, "the production classes must be readable"
    assert lane["value"] < ship["value"] < min(d["value"] for d in production)
    assert ship["value"] < 0, "below the default of every other pod on HOST-A"
    assert ship["preemptionPolicy"] == "Never" and ship["globalDefault"] is False


def test_the_job_template_is_a_lane_job_at_the_lane_class():
    job = template()
    assert job["metadata"]["labels"][remote.ORIGIN_LABEL] == "lane"
    assert job["spec"]["template"]["metadata"]["labels"][remote.ORIGIN_LABEL] == "lane"
    assert job["spec"]["template"]["spec"]["priorityClassName"] == "ui2-test"


def test_the_pretest_class_is_the_one_the_render_names_and_the_default_deny_policy_is_untouched():
    assert set(remote.PRIORITY_CLASS.values()) <= set(priority_classes())
    policies = {d["metadata"]["name"]: d for p in NS_DIR.glob("*.yaml") for d in docs(p) if d["kind"] == "NetworkPolicy"}
    deny = policies["default-deny"]["spec"]
    assert deny["podSelector"] == {} and set(deny["policyTypes"]) == {"Ingress", "Egress"}
    assert set(policies) == {"default-deny", "test-egress"}


# ------------------------------------------------------------------------------------------------ render

@pytest.mark.parametrize("origin,expected", [(None, "lane"), ("lane", "lane"), ("harness", "harness"), ("pretest", "pretest")])
def test_every_job_and_its_pod_carry_the_origin_label(origin, expected):
    job = render(origin)
    assert job["metadata"]["labels"][remote.ORIGIN_LABEL] == expected
    assert job["spec"]["template"]["metadata"]["labels"][remote.ORIGIN_LABEL] == expected
    assert job["spec"]["template"]["metadata"]["labels"]["nexus-test-run"] == RUN_NAME


@pytest.mark.parametrize("origin,expected", [(None, "ui2-test"), ("lane", "ui2-test"), ("harness", "ui2-test"),
                                              ("pretest", "ui2-test-ship")])
def test_only_the_pretest_takes_the_higher_class(origin, expected):
    assert render(origin)["spec"]["template"]["spec"]["priorityClassName"] == expected


def test_the_render_changes_nothing_else_between_origins():
    lane, pretest = render("lane"), render("pretest")
    for job, origin in ((lane, "lane"), (pretest, "pretest")):
        job["metadata"]["labels"][remote.ORIGIN_LABEL] = job["spec"]["template"]["metadata"]["labels"][remote.ORIGIN_LABEL] = "x"
        job["spec"]["template"]["spec"]["priorityClassName"] = "x"
    assert lane == pretest


@pytest.mark.parametrize("origin", ["", "ship", "PRETEST", "lane,pretest", None])
def test_an_unknown_origin_is_refused(origin):
    with pytest.raises(ValueError):
        remote.render_job(template(), RUN_NAME, IMAGE, SCOPE, 600, origin)


def test_the_template_itself_is_never_changed_by_a_render():
    before = json.dumps(template(), sort_keys=True)
    render("pretest")
    assert json.dumps(template(), sort_keys=True) == before


# ------------------------------------------------------------------------------------------------ the caller

def test_the_origin_is_the_argument_then_the_environment_then_lane():
    assert driver.origin_of(None, {}) == "lane"
    assert driver.origin_of(None, {"NEXUS_TEST_ORIGIN": "harness"}) == "harness"
    assert driver.origin_of("pretest", {"NEXUS_TEST_ORIGIN": "harness"}) == "pretest"
    with pytest.raises(ValueError):
        driver.origin_of(None, {"NEXUS_TEST_ORIGIN": "ship"})


def test_the_payload_carries_the_origin_and_refuses_an_unknown_one():
    data = json.loads(base64.b64decode(driver.payload(SCOPE)))
    assert data["origin"] == "lane"
    assert json.loads(base64.b64decode(driver.payload(SCOPE, "pretest")))["origin"] == "pretest"
    with pytest.raises(ValueError):
        driver.payload(SCOPE, "ship")


def test_the_session_gets_the_origin_of_the_run_and_a_lane_run_keeps_the_former_call(monkeypatch):
    seen = []

    def fake_session(repo, commit, tree, scope, timeout_s, host, cancel=None, clock=None, origin="lane"):
        seen.append(origin)
        return {"status": "PASS", "reason": "none", "run": RUN_NAME}
    monkeypatch.setattr(driver, "session", fake_session)
    plan = {"shards": [SCOPE], "java_pods": 1, "vitest_pod": False, "why": "test"}
    for origin in ("lane", "harness", "pretest"):
        out = io.StringIO()
        assert driver.run(ROOT, "HEAD", SCOPE, 600, "h", out=out, plan=plan, origin=origin) == 0
        assert json.loads(out.getvalue())["origin"] == origin
    assert seen == ["lane", "harness", "pretest"]


def test_sharded_sessions_all_get_the_origin(monkeypatch):
    seen = []

    def fake(repo, commit, tree, scope, timeout_s, host, cancel=None, clock=None, origin="lane"):
        seen.append(origin)
        return {"status": "ERROR", "reason": "image_pull", "run": RUN_NAME}
    driver.run_shards(Path("."), "a" * 40, "b" * 40, [SCOPE, dict(SCOPE, tasks=[":b:test"])], 300, "h", runner=fake,
                      origin="pretest")
    assert seen == ["pretest", "pretest"]


# ------------------------------------------------------------------------------------------------ the lane pod reserve

def job(name, conditions=()):
    return {"metadata": {"name": name}, "status": {"conditions": [{"type": t, "status": s} for t, s in conditions]}}


def test_only_unfinished_jobs_count():
    jobs = [job("a"), job("b", [("Complete", "True")]), job("c", [("Failed", "True")]), job("d", [("Complete", "False")]),
            {"metadata": {"name": "e"}}]
    assert remote.count_unfinished(jobs) == 3
    assert remote.count_unfinished(jobs, own="a") == 2


def test_the_count_asks_for_every_test_job_that_is_not_a_pretest(monkeypatch):
    asked = []

    def kubectl(*args, **kwargs):
        asked.append(args)
        return json.dumps({"items": [job("a"), job("b", [("Complete", "True")]), job("c")]}).encode()
    monkeypatch.setattr(remote, "kubectl", kubectl)
    assert remote.lane_pods_in_use() == 2
    selector = asked[0][asked[0].index("-l") + 1]
    assert "nexus-test/origin!=pretest" in selector and "component=test-run" in selector


@pytest.mark.parametrize("failure", [RuntimeError("kubectl failed"), subprocess.TimeoutExpired("kubectl", 1), OSError()])
def test_a_count_that_cannot_be_read_does_not_hold_a_run_back(monkeypatch, failure):
    def kubectl(*args, **kwargs):
        raise failure
    monkeypatch.setattr(remote, "kubectl", kubectl)
    assert remote.lane_pods_in_use() == 0


def test_a_count_that_is_not_json_does_not_hold_a_run_back(monkeypatch):
    monkeypatch.setattr(remote, "kubectl", lambda *a, **k: b"not json")
    assert remote.lane_pods_in_use() == 0


def test_the_lane_pod_maximum_is_two_and_bounded(monkeypatch):
    monkeypatch.delenv("NEXUS_TEST_LANE_PODS", raising=False)
    assert remote.lane_pod_max() == 2 == remote.LANE_POD_MAX
    for value, expected in (("3", 3), ("0", 1), ("99", 8), ("many", 2)):
        monkeypatch.setenv("NEXUS_TEST_LANE_PODS", value)
        assert remote.lane_pod_max() == expected


class Gate:
    """kubectl create and the lane count, with the clock and the waiting replaced."""

    def __init__(self, monkeypatch, tmp_path, counts, refusals=0):
        self.counts, self.created, self.waits, self.refusals = list(counts), [], 0, refusals
        self.counted = 0
        self.now = 0.0
        monkeypatch.delenv("NEXUS_TEST_LANE_PODS", raising=False)
        monkeypatch.setattr(remote, "LANE_GATE_LOCK", tmp_path / "gate" / "lock")
        monkeypatch.setattr(remote, "lane_pods_in_use", self.count)
        monkeypatch.setattr(remote, "pretest_pods", lambda: 0)
        monkeypatch.setattr(remote, "host_has_room", lambda: False)
        monkeypatch.setattr(remote, "heartbeat", lambda: None)
        monkeypatch.setattr(remote, "wait", self.wait)
        monkeypatch.setattr(remote, "time", types.SimpleNamespace(
            monotonic=lambda: self.now, time=time.time, time_ns=time.time_ns))
        monkeypatch.setattr(remote, "subprocess", types.SimpleNamespace(run=self.run))

    def count(self):
        self.counted += 1
        return self.counts.pop(0) if len(self.counts) > 1 else self.counts[0]

    def wait(self, deadline, step):
        self.waits += 1
        self.now += 5

    def run(self, argv, input=None, capture_output=None, timeout=None):
        assert argv[:4] == ["kubectl", "-n", "ui2-test", "create"]
        if self.refusals:
            self.refusals -= 1
            return subprocess.CompletedProcess(argv, 1, b"", b'jobs.batch "x" is forbidden: exceeded quota: ui2-test')
        self.created.append(json.loads(input)["metadata"]["labels"][remote.ORIGIN_LABEL])
        return subprocess.CompletedProcess(argv, 0, b"", b"")


@pytest.mark.parametrize("origin", ["lane", "harness"])
def test_a_lane_or_harness_job_waits_while_two_lane_pods_are_in_use(monkeypatch, tmp_path, origin):
    gate = Gate(monkeypatch, tmp_path, [2, 2, 3, 1])
    assert remote.create_job(render(origin), 1000, {"poll": 5}) is True
    assert gate.created == [origin] and gate.waits == 3 and gate.counted == 4


def test_a_lane_job_that_never_gets_a_slot_ends_at_the_deadline_and_creates_nothing(monkeypatch, tmp_path):
    gate = Gate(monkeypatch, tmp_path, [2])
    assert remote.create_job(render("lane"), 20, {"poll": 5}) is False
    assert gate.created == [] and gate.waits >= 3


def test_a_pretest_job_is_never_held_back_by_the_lane_count(monkeypatch, tmp_path):
    gate = Gate(monkeypatch, tmp_path, [2])
    assert remote.create_job(render("pretest"), 1000, {"poll": 5}) is True
    assert gate.created == ["pretest"] and gate.counted == 0 and gate.waits == 0


@pytest.mark.parametrize("scope,short", [
    (SCOPE, True),
    ({"java": "none", "tasks": [], "integration": False, "vitest": False, "governance": True}, True),
    ({"java": "none", "tasks": [], "integration": True, "vitest": False, "integration_tests": ["com.x.ATest"]}, True),
    ({"java": "none", "tasks": [], "integration": True, "vitest": False}, False),
    (dict(SCOPE, vitest=True), False),
    (dict(SCOPE, java="full", tasks=[]), False),
    (dict(SCOPE, time_shift={"days": 30, "files": ["tests/a.test.ts"]}), False),
])
def test_a_short_run_has_no_full_phase(scope, short):
    assert remote.short_run(scope) is short


@pytest.mark.parametrize("used,short,pretest,room,free", [
    (1, False, 0, False, True), (1, False, None, False, True),    # the first two need no room, as before
    (1, False, 3, True, False), (1, False, 2, False, True),       # beside a pretest: four test pods together
    (2, False, 1, True, False), (2, True, None, True, False),     # no extra pod beside a pretest or an unreadable count
    (2, False, 0, True, True), (3, False, 0, True, True), (3, False, 0, False, False),
    (4, False, 0, True, False), (4, True, 0, True, True), (5, True, 0, True, False)])
def test_more_than_two_lane_pods_need_room_on_the_host_and_no_pretest(monkeypatch, tmp_path, used, short, pretest, room, free):
    monkeypatch.delenv("NEXUS_TEST_LANE_PODS", raising=False)
    monkeypatch.setattr(remote, "LANE_GATE_LOCK", tmp_path / "lock")
    monkeypatch.setattr(remote, "lane_pods_in_use", lambda: used)
    monkeypatch.setattr(remote, "pretest_pods", lambda: pretest)
    monkeypatch.setattr(remote, "host_has_room", lambda: room)
    assert remote.lane_slot_free(short) is free
    assert remote.room_marker().exists() is (free and used >= 2)


@pytest.mark.parametrize("load,available_gib,cores,room", [
    ("8.13", 38, 16, True), ("15.9", 20, 16, True), ("16.0", 38, 16, False), ("58.62", 38, 16, False), ("8.0", 19, 16, False),
    ("x", 38, 16, False)])
def test_room_is_less_load_than_cores_and_memory_kept_free_for_overwatch(monkeypatch, tmp_path, load, available_gib, cores, room):
    (tmp_path / "loadavg").write_text(load + " 9.0 9.0 2/2000 1\n")
    (tmp_path / "meminfo").write_text("MemTotal: 63741836 kB\nMemAvailable: %d kB\n" % (available_gib * 1024 * 1024))
    monkeypatch.setattr(remote, "PROC", tmp_path)
    monkeypatch.setattr(remote, "LANE_GATE_LOCK", tmp_path / "lock")
    monkeypatch.setattr(remote.os, "cpu_count", lambda: cores)
    assert remote.host_has_room() is room


def test_a_pod_just_added_or_an_unreadable_host_is_no_room(monkeypatch, tmp_path):
    monkeypatch.setattr(remote, "LANE_GATE_LOCK", tmp_path / "lock")
    monkeypatch.setattr(remote, "PROC", tmp_path / "missing")
    assert remote.host_has_room() is False
    (tmp_path / "loadavg").write_text("1.0 1 1 1/1 1\n")
    (tmp_path / "meminfo").write_text("MemAvailable: 41943040 kB\n")
    monkeypatch.setattr(remote, "PROC", tmp_path)
    monkeypatch.setattr(remote.os, "cpu_count", lambda: 16)
    assert remote.host_has_room() is True
    remote.room_marker().touch()
    assert remote.host_has_room() is False
    old = remote.time.time() - remote.ROOM_SPACING_S - 1
    remote.os.utime(remote.room_marker(), (old, old))
    assert remote.host_has_room() is True


def test_the_pretest_count_is_none_when_it_cannot_be_read(monkeypatch):
    monkeypatch.setattr(remote, "kubectl", lambda *a, **k: b"not json")
    assert remote.pretest_pods() is None
    asked = []
    monkeypatch.setattr(remote, "kubectl", lambda *a, **k: asked.append(a) or json.dumps(
        {"items": [job("a", [("Complete", "True")]), job("b")]}).encode())
    assert remote.pretest_pods() == 1
    assert "nexus-test/origin=pretest" in asked[0][asked[0].index("-l") + 1]


def test_a_test_pod_asks_for_little_cpu_so_overwatch_goes_first():
    spec = template()["spec"]["template"]["spec"]
    containers = {c["name"]: c["resources"]["requests"]["cpu"] for c in spec["containers"] + spec["initContainers"]}
    assert containers["runner"] == "250m" and "1" not in containers.values() and "500m" not in containers.values()


def test_waiting_runs_start_in_the_order_they_began_to_wait(monkeypatch, tmp_path):
    gate = Gate(monkeypatch, tmp_path, [0])
    older = remote.waiting_ticket("older")
    older.renew()
    assert remote.create_job(render("lane"), 20, {"poll": 5}) is False  # a pod is free, but not for the later run
    assert gate.created == [] and [t.name for t in older.path.parent.iterdir()] == [older.path.name]
    assert remote.create_job(render("pretest"), 1000, {"poll": 5}) is True  # a pretest is outside the order
    assert older.first() is True
    older.drop()
    assert remote.create_job(render("lane"), 20, {"poll": 5}) is True
    assert list(older.path.parent.iterdir()) == []


def test_a_ticket_whose_session_ended_holds_nobody_back(monkeypatch, tmp_path):
    gate = Gate(monkeypatch, tmp_path, [0])
    gone = remote.waiting_ticket("gone")
    gone.renew()
    old = time.time() - remote.TICKET_STALE_S - 1
    remote.os.utime(gone.path, (old, old))
    assert remote.create_job(render("harness"), 1000, {"poll": 5}) is True
    assert gate.waits == 0 and not gone.path.exists()


def test_a_short_run_passes_the_order_only_for_its_extra_place(monkeypatch, tmp_path):
    monkeypatch.delenv("NEXUS_TEST_LANE_PODS", raising=False)
    monkeypatch.setattr(remote, "LANE_GATE_LOCK", tmp_path / "lock")
    monkeypatch.setattr(remote, "pretest_pods", lambda: 0)
    monkeypatch.setattr(remote, "host_has_room", lambda: True)
    for used, short, free in ((0, True, False), (3, True, False), (4, True, True), (4, False, False)):
        monkeypatch.setattr(remote, "lane_pods_in_use", lambda: used)
        assert remote.lane_slot_free(short, first=False) is free


def test_the_quota_refusal_still_waits_for_every_origin(monkeypatch, tmp_path):
    for origin in ("lane", "pretest"):
        gate = Gate(monkeypatch, tmp_path, [0], refusals=2)
        assert remote.create_job(render(origin), 1000, {"poll": 5}) is True
        assert gate.created == [origin] and gate.waits == 2


def test_a_lane_job_without_the_label_is_gated_like_a_lane_job(monkeypatch, tmp_path):
    gate = Gate(monkeypatch, tmp_path, [2, 0])
    unlabelled = json.loads(json.dumps(template()))
    unlabelled["metadata"]["labels"].pop(remote.ORIGIN_LABEL)
    with pytest.raises(KeyError):  # the stub reads the label back; the gate itself ran first
        remote.create_job(unlabelled, 1000, {"poll": 5})
    assert gate.counted == 2


def test_the_gate_lock_is_taken_and_a_lock_that_cannot_be_made_does_not_stop_a_run(monkeypatch, tmp_path):
    gate = Gate(monkeypatch, tmp_path, [0])
    assert remote.create_job(render("lane"), 1000, {"poll": 5}) is True
    assert (tmp_path / "gate" / "lock").is_file()
    blocker = tmp_path / "file"
    blocker.write_text("")
    monkeypatch.setattr(remote, "LANE_GATE_LOCK", blocker / "lock")
    assert remote.create_job(render("lane"), 1000, {"poll": 5}) is True
    assert gate.created == ["lane", "lane"]


# ------------------------------------------------------------------------------------------------ class not yet applied

def test_a_pretest_job_keeps_the_lane_class_when_the_ship_class_is_not_on_the_cluster_yet(monkeypatch):
    asked = []

    def kubectl(*args, **kwargs):
        asked.append(args)
        raise RuntimeError("kubectl failed")
    monkeypatch.setattr(remote, "kubectl", kubectl)
    job = remote.settle_priority(render("pretest"), template())
    assert job["spec"]["template"]["spec"]["priorityClassName"] == "ui2-test"
    assert asked == [("get", "priorityclass", "ui2-test-ship", "-o", "name")]
    assert job["metadata"]["labels"][remote.ORIGIN_LABEL] == "pretest", "the label stays: the pods are still counted"


def test_a_pretest_job_keeps_the_ship_class_when_the_cluster_has_it_and_a_lane_job_asks_nothing(monkeypatch):
    asked = []
    monkeypatch.setattr(remote, "kubectl", lambda *a, **k: asked.append(a) or b"priorityclass/ui2-test-ship")
    assert remote.settle_priority(render("pretest"), template())["spec"]["template"]["spec"]["priorityClassName"] == "ui2-test-ship"
    asked.clear()
    assert remote.settle_priority(render("lane"), template())["spec"]["template"]["spec"]["priorityClassName"] == "ui2-test"
    assert asked == []
