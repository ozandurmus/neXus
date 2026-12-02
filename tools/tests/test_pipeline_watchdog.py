"""Pipeline watchdog: snapshot privacy, each rule on synthetic snapshots, dedup, silence, pull cursor."""
import importlib.util
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


wd = _load("hosta_pipeline_watchdog", "tools/delivery/hosta_pipeline_watchdog.py")
ps = _load("pipeline_state", "tools/delivery/ops/pipeline_state.py")
NOW = 1_800_000_000
CFG = dict(wd.SETTINGS)


def snap(**kw):
    s = {"schema": 1, "generated_at": NOW - 60, "inflight": [], "lanes_running": 2, "runnable_count": 1,
         "switches": [], "recent_failures": []}
    s.update(kw)
    return s


def codes(snapshot, state=None):
    return [(a["code"], a["subject"]) for a in wd.evaluate(snapshot, NOW, {} if state is None else state, CFG)]


def test_watchdog_state_stale_and_missing():
    assert codes(snap(generated_at=NOW - 16 * 60)) == [("STATE_STALE", "snapshot")]
    assert codes(None) == [("STATE_STALE", "snapshot")]
    assert codes(snap(generated_at=NOW - 14 * 60)) == []


def test_watchdog_batch_rules():
    done = {"batch": "B1", "started_at": NOW - 3600, "done": True, "done_at": NOW - 11 * 60}
    fresh = {"batch": "B2", "started_at": NOW - 3600, "done": True, "done_at": NOW - 5 * 60}
    long_ = {"batch": "B3", "started_at": NOW - 91 * 60, "done": False, "done_at": 0}
    ok = {"batch": "B4", "started_at": NOW - 80 * 60, "done": False, "done_at": 0}
    assert codes(snap(inflight=[done, fresh, long_, ok])) == [("BATCH_DONE_NOT_BOOKED", "B1"), ("BATCH_INFLIGHT_LONG", "B3")]


def test_watchdog_lanes_idle_needs_duration_and_free_capacity():
    st = {}
    idle = snap(lanes_running=0, runnable_count=0)
    assert codes(idle, st) == []                      # first sight starts the clock
    assert st["idle_since"] == NOW
    st["idle_since"] = NOW - 16 * 60
    assert codes(idle, st) == [("LANES_IDLE", "lanes")]
    paused = snap(lanes_running=0, runnable_count=0, switches=[{"name": "PAUSED", "scope": "lane-queue"}])
    st2 = {"idle_since": NOW - 3600}
    assert codes(paused, st2) == [] and "idle_since" not in st2
    st3 = {"idle_since": NOW - 3600}
    assert codes(snap(lanes_running=1, runnable_count=0), st3) == [] and "idle_since" not in st3


def test_watchdog_switch_expired():
    sw = [{"name": "PAUSED", "scope": "ship-queue", "expires_at": NOW - 60},
          {"name": "PO_HOLD", "scope": "lane-queue", "expires_at": NOW + 600},
          {"name": "PAUSED", "scope": "lane-queue", "expires_at": 0}]
    assert codes(snap(switches=sw)) == [("SWITCH_EXPIRED", "ship-queue/PAUSED")]


def test_watchdog_repeated_failure():
    f = lambda at, cls, b: {"at": NOW - at, "class": cls, "batch": b}  # noqa: E731
    two = [f(3600, "github", "B1"), f(600, "github", "B2"), f(600, "network", "B3")]
    assert codes(snap(recent_failures=two)) == [("REPEATED_FAILURE", "github")]
    old = [f(4 * 3600, "github", "B1"), f(600, "github", "B2")]
    assert codes(snap(recent_failures=old)) == []
    assert codes(snap(recent_failures=[f(60, "github", "B1"), f(30, "github", "B1")])) == []   # one batch twice


def test_watchdog_dedup_window_and_file(tmp_path):
    base = tmp_path / "ps"
    base.mkdir()
    (base / "state.json").write_text(json.dumps(snap(generated_at=NOW - 3600)))
    calls = []
    mailer = lambda cfg, a: calls.append(a) or "skipped: test"  # noqa: E731
    assert len(wd.run(base, NOW, mailer)) == 1
    assert wd.run(base, NOW + 30 * 60, mailer) == []            # inside 60 min
    assert len(wd.run(base, NOW + 61 * 60, mailer)) == 1        # window over
    lines = (base / "alerts.jsonl").read_text().splitlines()
    assert len(lines) == 2 and json.loads(lines[0])["code"] == "STATE_STALE" and len(calls) == 2


def test_watchdog_silence_and_mail_skip_reason(tmp_path):
    base = tmp_path / "ps"
    base.mkdir()
    (base / "state.json").write_text(json.dumps(snap(generated_at=NOW - 3600)))
    (base / "silence").write_text(f"STATE_STALE until={NOW + 100}\n")
    assert wd.run(base, NOW) == []
    got = wd.run(base, NOW + 200)
    assert got[0]["mail"].startswith("skipped: no mail relay configured")


def build(tmp_path):
    st = tmp_path / "state"
    for d in ("ship-queue/inflight/B20261202-1", "ship-queue/done", "ship-queue/held", "ship-queue/failed", "lane-queue/started", "logs"):
        (st / d).mkdir(parents=True)
    (st / "ship-queue/inflight/B20261202-1/lane-a.ship").write_text("name=lane-a\nbranch=secret-host.example.com/x\nbatch_start_at=2026-12-02T10:00:00+0000\n")
    (st / "logs/ship-B20261202-1.out").write_text("x\nDONE\n")
    (st / "ship-queue/done/lane-d.ship").write_text("name=lane-d\n")
    (st / "ship-queue/q1.ship").write_text("name=q1\n")
    (st / "lane-queue/ok.brief").write_text("b")
    (st / "lane-queue/waits.brief").write_text("b")
    (st / "lane-queue/waits.meta").write_text("after=lane-unshipped\n")
    (st / "lane-queue/after-done.brief").write_text("b")
    (st / "lane-queue/after-done.meta").write_text("after=lane-d\n")
    (st / "lane-queue/started/run1.brief").write_text("b")
    (st / "lane-queue/PO_HOLD").write_text("owner=po until=2026-12-03T00:00:00+0000 host 10.1.2.3 admin@corp.example\n")
    (st / "logs/ship-runner.log").write_text(
        "2026-12-02 10:00:00 FAILED batch/B7: HTTP 502 Bad Gateway from api.github.com\n"
        "2026-12-02 10:01:00 something else\n")
    return st


def test_pipeline_state_snapshot_content(tmp_path):
    st = build(tmp_path)
    now = int(ps._parse_when("2026-12-02 11:00:00"))
    s = ps.build_snapshot(st, now)
    ps.validate_snapshot(s)
    assert s["queue_depth"] == 1 and s["lanes_running"] == 1
    assert sorted(s["runnable_briefs"]) == ["after-done", "ok"] and s["runnable_count"] == 2
    b = s["inflight"][0]
    assert b["batch"] == "B20261202-1" and b["done"] is True and b["items"] == ["lane-a"] and b["started_at"] == 1796205600
    assert s["last_shipped_at"] > 0
    assert s["recent_failures"][0]["class"] == "github"
    sw = s["switches"][0]
    assert sw["name"] == "PO_HOLD" and sw["expires_at"] > 0


def test_pipeline_state_snapshot_never_contains_forbidden_content(tmp_path):
    st = build(tmp_path)
    text = json.dumps(ps.build_snapshot(st, int(ps._parse_when("2026-12-02 11:00:00"))))
    for forbidden in ("secret-host", "example.com", "10.1.2.3", "admin@", "branch", "/tmp", str(tmp_path)):
        assert forbidden not in text
    # a key outside the allowlist is rejected
    bad = {"schema": 1, "hostname": "x"}
    try:
        ps.validate_snapshot(bad)
        raise AssertionError("validate_snapshot accepted a forbidden key")
    except ValueError:
        pass
    # nested too
    try:
        ps.validate_snapshot({"inflight": [{"batch": "b", "ip": "x"}]})
        raise AssertionError("nested forbidden key accepted")
    except ValueError:
        pass


def test_pipeline_state_cli_writes_file_without_host(tmp_path):
    st = build(tmp_path)
    env = {**os.environ, "HOME": str(tmp_path / "h"), "NEXUS_HOST": ""}
    r = subprocess.run(["python3", str(ROOT / "tools/delivery/ops/pipeline_state.py"), "--state", str(st), "--push"],
                       env=env, capture_output=True, timeout=30)
    assert r.returncode == 0
    ps.validate_snapshot(json.loads((st / "pipeline-state.json").read_text()))


def test_watchdog_pull_cursor_prints_only_new(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    alerts = tmp_path / "alerts.jsonl"
    alerts.write_text(json.dumps({"at": 100, "code": "LANES_IDLE", "subject": "lanes", "detail": "d1"}) + "\n")
    (bindir / "ssh").write_text(f"#!/bin/bash\ncat {alerts}\n")
    (bindir / "ssh").chmod(0o755)
    state = tmp_path / "state"
    state.mkdir()
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "NEXUS_HOST": "fake", "NEXUS_OPS_STATE": str(state),
           "HOME": str(tmp_path)}
    run = lambda: subprocess.run(["bash", str(ROOT / "tools/delivery/ops/watchdog_pull.sh")], env=env,  # noqa: E731
                                 capture_output=True, text=True, timeout=30).stdout
    assert run().strip() == "WATCHDOG: LANES_IDLE lanes -- d1"
    assert run() == ""
    alerts.write_text(alerts.read_text() + json.dumps({"at": 200, "code": "STATE_STALE", "subject": "snapshot", "detail": "d2"}) + "\n")
    assert run().strip() == "WATCHDOG: STATE_STALE snapshot -- d2"


def test_watchdog_pull_quiet_without_host(tmp_path):
    env = {**os.environ, "HOME": str(tmp_path), "NEXUS_OPS_STATE": str(tmp_path)}
    env.pop("NEXUS_HOST", None)
    r = subprocess.run(["bash", str(ROOT / "tools/delivery/ops/watchdog_pull.sh")], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and r.stdout == ""
