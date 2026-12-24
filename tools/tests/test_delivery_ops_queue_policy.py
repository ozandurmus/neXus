"""PO_DECISION_RECORD_2026_12_02_DELIVERY_SPEED.md in the runners (lane G1581): rollout-only ship windows, the pre-merge
pregate off the ship path (test_security_pregate.py), the WIP limit, bisect by halves, express ships, class 4 duplicates,
class 5 early conflicts, class 6 (no inherited approvals), stage timestamps and their metrics, single-tree reuse."""
import datetime as dt
import importlib.util
import os
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OPS, ROOT, OpsEnv  # noqa: E402

sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import standalone_orchestrate as so  # noqa: E402

STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4}")
IST = dt.timezone(dt.timedelta(hours=3))


def load_metrics(state: Path):
    spec = importlib.util.spec_from_file_location("daily_metrics_under_test", OPS / "daily-metrics.py")
    module = importlib.util.module_from_spec(spec)
    old = os.environ.get("NEXUS_OPS_STATE")
    os.environ["NEXUS_OPS_STATE"] = str(state)
    try:
        spec.loader.exec_module(module)
    finally:
        if old is None:
            os.environ.pop("NEXUS_OPS_STATE", None)
        else:
            os.environ["NEXUS_OPS_STATE"] = old
    return module


@pytest.fixture
def ops(tmp_path):
    e = OpsEnv(tmp_path)
    e.git_repo(e.repo, {"README.md": "x\n", "a/one.txt": "1\n", "docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md": "i\n"})
    e.git(e.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    (e.state / "lane-common-rules.md").write_text("## Common rules\n")
    for sub in ("done", "failed", "held", "inflight"):
        (e.sq / sub).mkdir(exist_ok=True)
    return e


def branch(ops, name, files, base="main"):
    ops.git(ops.repo, "checkout", "-q", "-b", name, base)
    for rel, text in files.items():
        (ops.repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (ops.repo / rel).write_text(text)
    ops.git(ops.repo, "add", "-A"); ops.git(ops.repo, "commit", "-q", "-m", "change " + name)
    ops.git(ops.repo, "checkout", "-q", "main")


def entry(ops, name, extra="", where=None, age=0, br=None):
    d = where or ops.sq
    d.mkdir(parents=True, exist_ok=True)
    f = d / f"{name}.ship"
    f.write_text(f"branch={br or 'lane/q-' + name}\nname={name}\n{extra}")
    if age:
        t = time.time() - age
        os.utime(f, (t, t))
    return f


def fields(path):
    out = {}
    for line in path.read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


# ---- decision (2): only the rollout waits, for a slot at each job window start ------------------------------------

def settings(**env):
    base = {"NEXUS_SHIP_WINDOWS": "1", "NEXUS_NIGHTLY_E2E_HOLD": "off"}   # the nightly e2e hold has its own tests
    base.update(env)
    return so._rollout_window_settings(base)


@pytest.mark.parametrize("hhmm,held", [
    ("11:52", False), ("11:53", True), ("11:59", True), ("12:02", True), ("12:03", False), ("12:30", False),
    ("01:55", True), ("23:53", True), ("23:52", False), ("17:40", False), ("05:30", False),
])
def test_the_deploy_start_is_held_only_for_the_slot_shifted_by_the_rollout_lead(hhmm, held):
    h, m = map(int, hhmm.split(":"))
    now = dt.datetime(2026, 12, 2, h, m, 30, tzinfo=IST)
    wait, window = so.rollout_hold_seconds(now, settings())
    assert (wait > 0) is held
    if held:
        assert 0 < wait <= 10 * 60 and re.fullmatch(r"\d\d:\d\d", window)


def test_windows_slot_and_lead_are_settings_not_constants():
    s = settings(NEXUS_SHIP_WINDOW_STARTS="03:30, 15", NEXUS_ROLLOUT_SLOT_MIN="5", NEXUS_ROLLOUT_LEAD_MIN="0")
    assert s["starts"] == [210, 900] and s["slot"] == 5 and s["lead"] == 0
    assert so.rollout_hold_seconds(dt.datetime(2026, 12, 2, 3, 32, tzinfo=IST), s)[1] == "03:30"
    assert so.rollout_hold_seconds(dt.datetime(2026, 12, 2, 3, 36, tzinfo=IST), s) == (0.0, "")
    assert so.rollout_hold_seconds(dt.datetime(2026, 12, 2, 12, 0, tzinfo=IST), s) == (0.0, "")
    assert so.rollout_hold_seconds(dt.datetime(2026, 12, 2, 15, 1, tzinfo=IST), s)[1] == "15:00"


def test_the_hold_is_off_unless_the_runner_turns_it_on():
    noon = dt.datetime(2026, 12, 2, 12, 0, tzinfo=IST)
    assert so.rollout_hold_seconds(noon, so._rollout_window_settings({})) == (0.0, "")
    assert so.rollout_hold_seconds(noon, settings(NEXUS_SHIP_WINDOWS="0")) == (0.0, "")
    assert so.rollout_hold_seconds(noon, settings())[0] > 0


def test_the_slot_wait_sleeps_until_the_slot_ends_and_never_longer(capsys):
    clock = [dt.datetime(2026, 12, 2, 5, 58, 0, tzinfo=IST)]
    slept = []

    def sleep(s):
        slept.append(s)
        clock[0] += dt.timedelta(seconds=s)
    waited = so._rollout_slot_wait(now=lambda: clock[0], sleep=sleep, env={"NEXUS_SHIP_WINDOWS": "1", "NEXUS_NIGHTLY_E2E_HOLD": "off"})
    # 05:58 is inside 06:00's slot shifted by the 7-minute lead (05:53-06:03): it waits until 06:03.
    assert waited == pytest.approx(5 * 60) and all(s <= 60 for s in slept)
    assert so.rollout_hold_seconds(clock[0], settings())[0] == 0
    assert '"rollout_hold": "06:00"' in capsys.readouterr().out


# ---- review 2026-12-02 item 6: the rollout never lands inside the nightly ui2-e2e run --------------------------------

@pytest.mark.parametrize("hhmm,held", [
    ("01:40", False), ("01:47", False), ("01:48", True), ("01:55", True), ("02:05", True), ("02:12", True),
    ("02:13", False), ("02:30", False), ("13:50", False),
])
def test_the_rollout_is_held_around_the_nightly_e2e_by_default(hhmm, held):
    h, m = map(int, hhmm.split(":"))
    now = dt.datetime(2026, 12, 2, h, m, 0, tzinfo=IST)
    s = so._rollout_window_settings({"NEXUS_SHIP_WINDOWS": "1"})
    assert s["e2e_holds"] == [(115, 25)]
    wait, window = so.rollout_hold_seconds(now, s)
    assert (wait > 0) is held
    if held:
        # The deploy start waits until its rollout (start + 7 min lead) lands at or after 02:20: start 02:13.
        assert now + dt.timedelta(seconds=wait) == dt.datetime(2026, 12, 2, 2, 13, tzinfo=IST)
        assert window == "nightly-e2e 01:55"


def test_the_nightly_e2e_hold_is_a_setting_and_can_be_turned_off():
    at_0150 = dt.datetime(2026, 12, 2, 1, 50, tzinfo=IST)
    assert so.rollout_hold_seconds(at_0150, settings(NEXUS_NIGHTLY_E2E_HOLD="off")) == (0.0, "")
    s = settings(NEXUS_NIGHTLY_E2E_HOLD="03:00-03:30, 23:50-00:10", NEXUS_ROLLOUT_LEAD_MIN="0", NEXUS_SHIP_WINDOW_STARTS="12:00")
    assert s["e2e_holds"] == [(180, 30), (1430, 20)]
    assert so.rollout_hold_seconds(dt.datetime(2026, 12, 2, 3, 10, tzinfo=IST), s) == (20 * 60.0, "nightly-e2e 03:00")
    assert so.rollout_hold_seconds(dt.datetime(2026, 12, 2, 0, 5, tzinfo=IST), s)[0] == 5 * 60.0   # wraps midnight
    assert so.rollout_hold_seconds(at_0150, s) == (0.0, "")
    # Off unless the runner turns the windows on, like the slots.
    assert so.rollout_hold_seconds(dt.datetime(2026, 12, 2, 2, 0, tzinfo=IST), so._rollout_window_settings({})) == (0.0, "")


def test_the_slot_wait_covers_the_whole_nightly_e2e_hold():
    clock = [dt.datetime(2026, 12, 2, 1, 50, 0, tzinfo=IST)]

    def sleep(s):
        clock[0] += dt.timedelta(seconds=s)
    waited = so._rollout_slot_wait(now=lambda: clock[0], sleep=sleep, env={"NEXUS_SHIP_WINDOWS": "1"})
    assert waited == pytest.approx(23 * 60) and clock[0] == dt.datetime(2026, 12, 2, 2, 13, tzinfo=IST)


def test_shipq3_exports_the_nightly_e2e_hold_and_keeps_the_premerge_pregate_on():
    src = (OPS / "shipq3.sh").read_text()
    assert "ops_setting nightly_e2e_hold '01:55-02:20'" in src
    assert "ops_setting security_pregate_premerge 1" in src
    assert "20261202-0547-G1599-D47-ops-harness-one-gate-list-and-class-checks" in src


def test_the_merge_never_holds_and_shipq3_exports_the_rollout_settings():
    src = (OPS / "shipq3.sh").read_text()
    assert "hold()" not in src and "trial()" not in src and "ship-queue/WINDOW_TRIAL" not in src
    assert "else echo PASS > $VERDICT; fi" in src
    for key in ("ship_windows", "ship_window_starts", "ship_window_tz", "rollout_slot_min", "rollout_lead_min"):
        assert f"ops_setting {key}" in src
    orch = (ROOT / "tools" / "delivery" / "standalone_orchestrate.py").read_text()
    i = orch.index("    _rollout_slot_wait()\n")
    assert orch.index("merge = _merge_pull_request(url, head=ship_commit)") < i < orch.index("    deploy_started = time.monotonic()")
    assert "in_hold" not in (OPS / "ship-runner.sh").read_text()


# ---- settings helper -------------------------------------------------------------------------------------------------

def test_ops_setting_reads_the_environment_then_the_file_then_the_default(ops):
    (ops.state / "delivery-settings.conf").write_text("rollout_slot_min=12\nwip_floor=4\nwip_floor=5\n")
    out = ops.source("ops_lib.sh", 'ops_setting rollout_slot_min 10; ops_setting wip_floor 3; ops_setting conflict_scan_min 10',
                     extra_env={"NEXUS_ROLLOUT_SLOT_MIN": "8"}).stdout.split()
    assert out == ["8", "5", "10"]


def test_stamp_entry_keeps_the_entry_mtime(ops):
    f = entry(ops, "lane-a", age=3600)
    before = os.path.getmtime(f)
    ops.source("ops_lib.sh", f'stamp_entry "{f}" batch_start_at')
    assert os.path.getmtime(f) == before and STAMP.fullmatch(fields(f)["batch_start_at"])


# ---- decision (4): WIP limit ----------------------------------------------------------------------------------------

def test_wip_limit_prefers_the_setting_then_the_measured_value_never_below_the_floor(ops):
    run = lambda **env: ops.source("ops_lib.sh", "wip_limit", extra_env=env).stdout.strip()  # noqa: E731
    # No measured value yet: wip_default (10, the former NEXUS_SHIP_QUEUE_CAP code default), never the floor.
    assert run() == "10 default"
    assert run(NEXUS_WIP_DEFAULT="6") == "6 default" and run(NEXUS_WIP_DEFAULT="1") == "3 default"
    (ops.sq / "WIP_LIMIT").write_text("7\nhow\n")
    assert run() == "7 measured"
    (ops.sq / "WIP_LIMIT").write_text("1\nhow\n")
    assert run() == "3 measured"
    assert run(NEXUS_WIP_FLOOR="2") == "2 measured"
    assert run(NEXUS_WIP_LIMIT="9") == "9 setting"


def refill(ops, queued, wip="4", planner=False):
    for i in range(queued):
        entry(ops, f"q{i}")
    if planner:
        (ops.lq / "NO_REFILL").touch()
    (ops.sq / "WIP_LIMIT").write_text(wip + "\nhow\n")
    for kind in ("p1", "debt", "backlog", "review"):
        (ops.state / f"refill-{kind}.template").write_text("Write 3 to 6 lane briefs\n")
    r = ops.source("lane-runner.sh", "maybe_refill")
    assert r.returncode == 0, r.stderr
    return r.stdout, sorted(p.name for p in ops.lq.glob("*refill*.brief"))


@pytest.mark.parametrize("planner", [False, True])
def test_refill_and_planner_stop_while_the_ship_queue_is_over_the_wip_limit(ops, planner):
    out, briefs = refill(ops, 5, planner=planner)
    assert briefs == [] and "WIP LIMIT: ship queue 5 > 4 (measured)" in out


@pytest.mark.parametrize("planner", [False, True])
def test_refill_and_planner_run_at_or_below_the_wip_limit(ops, planner):
    out, briefs = refill(ops, 4, planner=planner)
    assert len(briefs) == 1 and ("planner" in out) is planner


def test_the_fixed_ship_queue_cap_is_gone(ops):
    src = (OPS / "lane-runner.sh").read_text()
    assert "NEXUS_SHIP_QUEUE_CAP:-" not in src and "wip_blocked \"$sq\"" in src and "wip_refresh" in src


# ---- policy 6: stage timestamps and their metrics -------------------------------------------------------------------

def shipped(ops, name, q, h, b, live, r=None, retried_b=None):
    f = ops.sq / "done" / f"{name}.ship"
    stamps = [("queued_at", q), ("harness_done_at", h)] + ([("review_done_at", r)] if r else []) + [("batch_start_at", b)]
    stamps += [("batch_start_at", retried_b)] if retried_b else []
    stamps += [("live_at", live)]
    f.write_text(f"name={name}\n" + "".join(f"{k}={v.strftime('%Y-%m-%dT%H:%M:%S%z')}\n" for k, v in stamps))


def at(h, m=0, day=2):
    return dt.datetime(2026, 12, day, h, m, tzinfo=IST)


def test_daily_metrics_reports_stage_medians_and_p75(ops):
    shipped(ops, "a", at(8), at(8, 20), at(9), at(9, 40), r=at(8, 30))
    shipped(ops, "b", at(8), at(8, 10), at(10), at(10, 30))
    shipped(ops, "c", at(8), at(8, 30), at(11), at(11, 50), retried_b=at(11, 20))
    m = load_metrics(ops.state)
    st = m.stage_metrics("2026-12-02", ops.sq)
    assert st["harness"] == (3, 20.0, 25.0)
    assert st["review"] == (1, 10.0, 10.0)
    assert st["queue_wait"][:2] == (3, 110.0)          # 30, 110, 150 minutes from ready to the first batch start
    assert st["batch"][:2] == (3, 30.0)                # 40, 30, 30: a retried item counts from its last batch start
    assert st["total"] == (3, 150.0, 190.0)
    assert m.stage_metrics("2026-12-01", ops.sq) == {}
    out = ops.bash(f'python3 -I "{OPS / "daily-metrics.py"}" 2026-12-02').stdout
    assert "| harness | 3 / 20.0 / 25.0 |" in out and "| total | 3 / 150.0 / 190.0 |" in out


def test_an_item_over_the_lead_time_target_gets_one_alert_with_its_stages(ops, monkeypatch):
    shipped(ops, "slow-lane", at(9), at(9, 30), at(9, 34), at(9, 56))
    shipped(ops, "fast-lane", at(9), at(9, 10), at(9, 11), at(9, 25))
    shipped(ops, "no-start", at(9), at(9, 30), at(9, 34), at(9, 56))
    def local(when):
        return when.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    (ops.state / "logs").mkdir(exist_ok=True)
    (ops.state / "logs" / "lane-runner.log").write_text(
        f"{local(at(8))} started L1 #1 slow-lane (claude sonnet)\n{local(at(8, 30))} started L1 #1 slow-lane (claude sonnet)\n"
        f"{local(at(8, 45))} started L2 #2 fast-lane (claude sonnet)\n{local(at(8))} started L3 #3 no-start-2 (claude sonnet)\n")
    entries = " ".join(f'"{ops.sq / "done" / n}.ship"' for n in ("slow-lane", "fast-lane", "no-start"))
    cmd = f'python3 -I "{OPS / "daily-metrics.py"}" --slow {entries}'
    assert ops.bash(cmd).stdout.splitlines() == [
        "ALERT SLOW slow-lane: 116 min from start to live, target 45 (lane 60, check 30, queue 4, ship 22)"]
    assert len(ops.bash(cmd, extra_env={"NEXUS_LEAD_TIME_TARGET_MIN": "20"}).stdout.splitlines()) == 2
    assert '--slow "${ok[@]}"' in (OPS / "ship-runner.sh").read_text()


def test_capacity_counts_overlapping_batches_once_and_sets_the_wip_limit(ops, monkeypatch):
    monkeypatch.setenv("NEXUS_WIP_MIN_STAMPED_ITEMS", "3")
    # Three items live within 2 h of ship work (two pipelined batches overlap): 1.5 items per hour -> N = 3 for 2 h.
    shipped(ops, "a", at(8), at(8, 10), at(9), at(10))
    shipped(ops, "b", at(8), at(8, 10), at(9, 30), at(10, 30))
    shipped(ops, "c", at(8), at(8, 10), at(10, 30), at(11))
    m = load_metrics(ops.state)
    cap, items, hours = m.ship_capacity(at(12), ops.sq)
    assert items == 3 and hours == pytest.approx(2.0) and cap == pytest.approx(1.5)
    assert m.wip_limit((cap, items, hours), 2.0, 3) == 3
    assert m.wip_limit((6.0, 12, 2.0), 2.0, 3) == 12
    assert m.wip_limit(None, 2.0, 3) == 3
    assert m.write_wip_limit(now=at(12), sq=ops.sq) == 3
    lines = (ops.sq / "WIP_LIMIT").read_text().splitlines()
    assert lines[0] == "3" and "capacity_items_per_hour=1.50" in lines[1] and "floor=3" in lines[1]


def test_day_one_without_stamps_never_writes_the_floor(ops):
    # Review 2026-12-02 item 3: the first daily run finds no stamped item; the limit stays the default, not the floor.
    r = ops.bash(f'python3 -I "{OPS / "daily-metrics.py"}" --write-wip-limit', extra_env={"NEXUS_WIP_FLOOR": "4"})
    assert r.returncode == 0, r.stderr
    assert not (ops.sq / "WIP_LIMIT").exists() and "WIP_LIMIT kept (0 of 20" in r.stdout
    assert ops.source("ops_lib.sh", "wip_limit").stdout.strip() == "10 default"


def test_fewer_than_20_stamped_items_keep_the_previous_limit(ops, monkeypatch):
    (ops.sq / "WIP_LIMIT").write_text("8\nprevious\n")
    for i in range(19):
        shipped(ops, f"s{i}", at(8), at(8, 10), at(9), at(9, 30))
    m = load_metrics(ops.state)
    monkeypatch.delenv("NEXUS_WIP_MIN_STAMPED_ITEMS", raising=False)
    assert m.stamped_items(ops.sq) == 19 and m.write_wip_limit(now=at(12), sq=ops.sq) is None
    assert (ops.sq / "WIP_LIMIT").read_text() == "8\nprevious\n"
    shipped(ops, "s19", at(8), at(8, 10), at(9), at(9, 30))
    assert m.write_wip_limit(now=at(12), sq=ops.sq) is not None
    assert (ops.sq / "WIP_LIMIT").read_text().splitlines()[1].startswith("capacity_items_per_hour=")


def test_a_day_with_nothing_live_keeps_the_previous_limit(ops, monkeypatch):
    monkeypatch.setenv("NEXUS_WIP_MIN_STAMPED_ITEMS", "1")
    (ops.sq / "WIP_LIMIT").write_text("8\nprevious\n")
    shipped(ops, "old", at(8, day=1), at(8, 10, day=1), at(9, day=1), at(9, 30, day=1))
    m = load_metrics(ops.state)
    assert m.write_wip_limit(now=at(12, day=3), sq=ops.sq) is None and (ops.sq / "WIP_LIMIT").read_text() == "8\nprevious\n"


# ---- finish_batch: live_at, bisect by halves, blame first -----------------------------------------------------------

def inflight(ops, batch, names, out_lines):
    d = ops.sq / "inflight" / batch
    d.mkdir(parents=True)
    for i, n in enumerate(names):
        f = d / f"{n}.ship"
        f.write_text(f"branch=lane/q-{n}\nname={n}\nretried=1\n")
        t = time.time() - 3600 + i
        os.utime(f, (t, t))
    (ops.logs / f"ship-{batch}.out").write_text("\n".join(out_lines) + "\nDONE\n")


def test_a_shipped_batch_stamps_live_at(ops):
    inflight(ops, "B1", ["lane-a"], ["SHIPPED batch/B1 12:00"])
    ops.source("ship-runner.sh", "finish_batch B1")
    assert STAMP.fullmatch(fields(ops.sq / "done" / "lane-a.ship")["live_at"])


def test_a_failed_batch_nobody_is_blamed_for_is_bisected_into_two_groups_not_singles(ops):
    names = ["lane-a", "lane-b", "lane-c", "lane-d", "lane-e"]
    inflight(ops, "B2", names, ["FAILED batch/B2: unit tests did not pass (FAIL SomethingElseTest)"])
    out = ops.source("ship-runner.sh", "finish_batch B2").stdout
    groups = {n: fields(ops.sq / f"{n}.ship").get("group") for n in names}
    assert groups == {"lane-a": "B2a", "lane-b": "B2a", "lane-c": "B2a", "lane-d": "B2b", "lane-e": "B2b"}
    assert not any("single" in fields(ops.sq / f"{n}.ship") for n in names)
    assert "batch bisected: 3 + 2" in out and "one by one" not in out


def test_a_failed_group_is_bisected_again_with_its_old_group_replaced(ops):
    inflight(ops, "B3", ["lane-a", "lane-b"], ["FAILED batch/B3: unit tests did not pass (FAIL X)"])
    for n in ("lane-a", "lane-b"):
        (ops.sq / "inflight" / "B3" / f"{n}.ship").open("a").write("group=B1a\n")
    ops.source("ship-runner.sh", "finish_batch B3")
    assert [fields(ops.sq / f"{n}.ship")["group"] for n in ("lane-a", "lane-b")] == ["B3a", "B3b"]
    assert all((ops.sq / f"{n}.ship").read_text().count("group=") == 1 for n in ("lane-a", "lane-b"))


def test_blame_by_file_comes_before_bisect(ops):
    branch(ops, "lane/q-lane-a", {"src/FooService.java": "a\n"})
    branch(ops, "lane/q-lane-b", {"src/Other.java": "b\n"})
    inflight(ops, "B4", ["lane-a", "lane-b"], ["FAILED batch/B4: unit tests did not pass (FAIL src/FooService.java:3)"])
    for n in ("lane-a", "lane-b"):
        (ops.sq / "inflight" / "B4" / f"{n}.ship").open("a").write("group=B1a\n")
    out = ops.source("ship-runner.sh", "finish_batch B4").stdout
    assert "blame: lane-a" in out and (ops.sq / "failed" / "lane-a.ship").exists()
    assert "group" not in fields(ops.sq / "lane-b.ship")


# ---- selection: express, groups, prio ------------------------------------------------------------------------------

def select(ops, *entries, batch=3):
    paths = " ".join(f'"{e}"' for e in entries)
    r = ops.source("ship-runner.sh", f'BATCH={batch}; select_batch {paths}; echo "MODE=$SEL_MODE"; '
                                     'for f in "${SEL[@]}"; do echo "SEL=$(basename "$f" .ship)"; done')
    assert r.returncode == 0, r.stderr
    return re.search(r"MODE=(\w+)", r.stdout).group(1), re.findall(r"SEL=(\S+)", r.stdout)


def test_a_frontend_only_item_ships_alone_ahead_of_the_batch(ops):
    branch(ops, "lane/q-be", {"ui2/service/src/main/java/A.java": "class A {}\n"})
    branch(ops, "lane/q-fe", {"ui2/frontend/src/screen.tsx": "export const x = 1;\n", "docs/notes.md": "n\n"})
    be, fe = entry(ops, "be", age=600), entry(ops, "fe", age=60)
    assert select(ops, be, fe) == ("express", ["fe"])
    assert (ops.state / ".express-cache").is_dir()


def test_a_prio_item_still_leads_an_express_item(ops):
    branch(ops, "lane/q-be", {"ui2/service/src/main/java/A.java": "class A {}\n"})
    branch(ops, "lane/q-fe", {"ui2/frontend/src/screen.tsx": "export const x = 1;\n"})
    be, fe = entry(ops, "be", "prio=1\n"), entry(ops, "fe")
    assert select(ops, be, fe) == ("batch", ["be", "fe"])


def test_frontend_build_config_is_not_express(ops):
    branch(ops, "lane/q-cfg", {"ui2/frontend/package.json": "{}\n"})
    branch(ops, "lane/q-be", {"ui2/service/src/main/java/A.java": "class A {}\n"})
    # The build file is an unmapped (shared) path, so module affinity batching (test_module_affinity.py) ships it apart from
    # the service lane; what this test pins is that it is a plain batch, never an express ship.
    assert select(ops, entry(ops, "cfg")) == ("batch", ["cfg"])
    assert select(ops, entry(ops, "be"), entry(ops, "cfg")) == ("batch", ["be"])


def test_a_bisected_group_ships_whole_and_grouped_items_never_join_other_batches(ops):
    for n in ("g1", "g2", "x", "g3"):
        branch(ops, f"lane/q-{n}", {f"src/{n}.java": n})
    g1, g2, x, g3 = entry(ops, "g1", "group=B9a\n"), entry(ops, "g2", "group=B9b\n"), entry(ops, "x"), entry(ops, "g3", "group=B9a\n")
    assert select(ops, g1, g2, x, g3, batch=5) == ("group", ["g1", "g3"])
    assert select(ops, x, g2, batch=5) == ("batch", ["x"])


def test_review_pending_and_main_red_items_are_not_selected(ops):
    for n in ("a", "b"):
        branch(ops, f"lane/q-{n}", {f"src/{n}.java": n})
    a, b = entry(ops, "a", "review=pending\n"), entry(ops, "b")
    assert select(ops, a, b) == ("batch", ["b"])
    (ops.sq / "MAIN_RED").touch()
    assert select(ops, a, b) == ("batch", [])


# ---- class 4: duplicates -------------------------------------------------------------------------------------------

def test_an_item_contained_in_a_later_item_is_superseded(ops):
    branch(ops, "lane/q-20261201-1000-G1356-D1-p1-old", {"src/x.java": "1\n"})
    branch(ops, "lane/q-20261201-1100-G1365-D2-p1-new", {"src/y.java": "2\n"}, base="lane/q-20261201-1000-G1356-D1-p1-old")
    old, new = entry(ops, "20261201-1000-G1356-D1-p1-old"), entry(ops, "20261201-1100-G1365-D2-p1-new")
    out = ops.source("ship-runner.sh", "supersede_duplicates").stdout
    assert not old.exists() and (ops.sq / "superseded" / old.name).exists() and new.exists()
    assert "SUPERSEDED 20261201-1000-G1356-D1-p1-old by 20261201-1100-G1365-D2-p1-new" in out


def test_an_item_contained_in_an_in_flight_item_is_superseded(ops):
    branch(ops, "lane/q-a", {"src/x.java": "1\n"})
    branch(ops, "lane/q-b", {"src/y.java": "2\n"}, base="lane/q-a")
    a = entry(ops, "a")
    entry(ops, "b", where=ops.sq / "inflight" / "B1")
    ops.source("ship-runner.sh", "supersede_duplicates")
    assert (ops.sq / "superseded" / "a.ship").exists()


def test_an_older_item_with_the_same_backlog_id_is_superseded_unless_the_later_one_follows_it(ops):
    branch(ops, "lane/q-20261201-1000-G10-D1-p1-a", {"src/a.java": "a\n"})
    branch(ops, "lane/q-20261201-1100-G11-D2-p1-b", {"src/b.java": "b\n"})
    older = entry(ops, "20261201-1000-G10-D1-p1-a", "backlog_id=BL-7\n")
    entry(ops, "20261201-1100-G11-D2-p1-b", "backlog_id=BL-7\n")
    (ops.lq / "done" / "20261201-1100-G11-D2-p1-b.meta").write_text("after=20261201-1000-G10-D1-p1-a\n")
    ops.source("ship-runner.sh", "supersede_duplicates")
    assert older.exists()   # a follow-up (after=) is not a replacement
    (ops.lq / "done" / "20261201-1100-G11-D2-p1-b.meta").write_text("backlog_id=BL-7\n")
    out = ops.source("ship-runner.sh", "supersede_duplicates").stdout
    assert not older.exists() and "same backlog id BL-7" in out


def test_the_backlog_id_may_come_from_the_lane_meta_and_unrelated_items_stay(ops):
    branch(ops, "lane/q-20261201-1000-G10-D1-p1-a", {"src/a.java": "a\n"})
    branch(ops, "lane/q-20261201-1100-G11-D2-p1-b", {"src/b.java": "b\n"})
    branch(ops, "lane/q-20261201-1200-G12-D3-p1-c", {"src/c.java": "c\n"})
    a = entry(ops, "20261201-1000-G10-D1-p1-a")
    (ops.lq / "done" / "20261201-1000-G10-D1-p1-a.meta").write_text("backlog_id=BL-8\n")
    entry(ops, "20261201-1100-G11-D2-p1-b", "backlog_id=BL-8\n")
    c = entry(ops, "20261201-1200-G12-D3-p1-c", "backlog_id=BL-9\n")
    ops.source("ship-runner.sh", "supersede_duplicates")
    assert not a.exists() and c.exists() and len(list(ops.sq.glob("*.ship"))) == 2


# ---- class 5: early conflicts ---------------------------------------------------------------------------------------

def move_main(ops, files):
    for rel, text in files.items():
        (ops.repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (ops.repo / rel).write_text(text)
    ops.git(ops.repo, "add", "-A"); ops.git(ops.repo, "commit", "-q", "-m", "main moved")


def scan(ops):
    # The scan fetches origin/main; the fake git remote here is the checkout itself.
    ops.git(ops.repo, "remote", "add", "origin", str(ops.repo))
    r = ops.source("ship-runner.sh", "scan_conflicts")
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_a_real_conflict_with_main_moves_the_item_to_reland_and_queues_its_port_at_once(ops):
    branch(ops, "lane/q-20261201-1000-G10-D1-p1-a", {"a/one.txt": "lane\n"})
    branch(ops, "lane/q-20261201-1000-G11-D1-p1-b", {"a/two.txt": "b\n"})
    move_main(ops, {"a/one.txt": "main\n"})
    a = entry(ops, "20261201-1000-G10-D1-p1-a")
    b = entry(ops, "20261201-1000-G11-D1-p1-b")
    out = scan(ops)
    assert not a.exists() and (ops.sq / "reland" / a.name).exists() and b.exists()
    assert "EARLY CONFLICT 20261201-1000-G10-D1-p1-a with main: a/one.txt" in out
    ports = list(ops.lq.glob("*-port-20261201-1000-G10-D1-p1-a.brief"))
    assert len(ports) == 1 and "carry lane" in ports[0].read_text()


def test_a_conflict_only_in_runner_merged_files_is_not_an_early_conflict(ops):
    gen = "docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md"
    branch(ops, "lane/q-a", {gen: "lane\n"})
    move_main(ops, {gen: "main\n"})
    a = entry(ops, "a")
    out = scan(ops)
    assert a.exists() and "EARLY CONFLICT" not in out and list(ops.lq.glob("*.brief")) == []


def test_the_conflict_scan_runs_at_most_every_conflict_scan_min(ops):
    branch(ops, "lane/q-a", {"a/one.txt": "lane\n"})
    (ops.state / ".conflict-scan").touch()
    move_main(ops, {"a/one.txt": "main\n"})
    a = entry(ops, "a")
    scan(ops)
    assert a.exists()


def test_an_item_under_review_is_left_for_the_next_scan(ops):
    branch(ops, "lane/q-a", {"a/one.txt": "lane\n"})
    move_main(ops, {"a/one.txt": "main\n"})
    a = entry(ops, "a", "review=pending\n")
    scan(ops)
    assert a.exists()


# ---- policy 6 stamps in the loop, policy 7 exact tree, status ------------------------------------------------------

def test_stamp_stages_adds_queued_at_and_review_done_at_without_moving_the_entry(ops):
    a = entry(ops, "a", "reviewed=sonnet\n", age=7200)
    b = entry(ops, "b", "review=pending\nqueued_at=2026-12-02T08:00:00+0300\n", age=3600)
    before = os.path.getmtime(a)
    ops.source("ship-runner.sh", "stamp_stages")
    fa, fb = fields(a), fields(b)
    assert STAMP.fullmatch(fa["queued_at"]) and STAMP.fullmatch(fa["review_done_at"]) and os.path.getmtime(a) == before
    assert "review_done_at" not in fb and b.read_text().count("queued_at=") == 1


def test_the_ship_loop_runs_the_policy_hooks_and_stamps_batch_start(ops):
    src = (OPS / "ship-runner.sh").read_text()
    loop = src[src.index("ship_main() {"):]
    assert loop.index("stamp_stages") < loop.index('[ -e "$SQ/PAUSED" ]') < loop.index("supersede_duplicates") < loop.index("scan_conflicts")
    assert 'stamp_entry "$f" batch_start_at; mv "$f" "$SQ/inflight/$ID/"' in loop
    assert "EXACT TREE batch/$ID" in loop and "select_batch" in loop


def test_harness_tree_reads_the_report_tree(ops):
    report = ops.tmp / "r.json"
    report.write_text('{"tree_id": "' + "a" * 40 + '"}')
    f = entry(ops, "a", f"harness_report={report}\n")
    assert ops.source("ship-runner.sh", f'harness_tree "{f}"').stdout.strip() == "a" * 40
    g = entry(ops, "b", "harness_report=/nonexistent.json\n")
    assert ops.source("ship-runner.sh", f'harness_tree "{g}"').stdout.strip() == ""


def test_status_shows_the_wip_limit_and_the_superseded_and_reland_folders(ops):
    for i in range(4):
        entry(ops, f"q{i}")
    entry(ops, "old", where=ops.sq / "superseded")
    entry(ops, "clash", where=ops.sq / "reland")
    out = ops.bash(f'bash "{OPS}/status.sh"', extra_env={"NEXUS_WIP_LIMIT": "3"}).stdout
    assert "WIP limit 3 (setting): ship queue 4 -> refill stopped" in out
    assert re.search(r"^ship superseded 1: old \(", out, re.M) and re.search(r"^ship reland .* 1: clash \(", out, re.M)


# ---- review 2026-12-02 item 2: a deploy-gate failure after the merge is a code failure -----------------------------

GATE_FAIL = ('{"passed": false, "scan_errors": 0, "blocking": 2, "counts": {}}')


def gate_failed_batch(ops, batch, names, log_lines, why="FAILED batch/{b}: deploy failed (rc=1); see last_deploy.log"):
    inflight(ops, batch, names, [why.format(b=batch)])
    (ops.logs / f"ship-{batch}.log").write_text("\n".join(log_lines) + "\n")


def test_a_deploy_gate_failure_after_the_merge_fails_the_items_sets_main_red_and_queues_a_mainfix_lane(ops):
    gate_failed_batch(ops, "B7", ["lane-a", "lane-b"], ['{"merged": "' + "c" * 40 + '"}', GATE_FAIL])
    out = ops.source("ship-runner.sh", "finish_batch B7").stdout
    for n in ("lane-a", "lane-b"):
        f = ops.sq / "failed" / f"{n}.ship"
        assert f.exists() and STAMP.fullmatch(fields(f)["deploy_gate_failed_at"])
        assert not (ops.sq / f"{n}.ship").exists() and not (ops.sq / "done" / f"{n}.ship").exists()
    assert (ops.sq / "MAIN_RED").read_text().startswith("cccccccc: deploy-security-gate batch/B7")
    assert not (ops.sq / "PAUSED").exists() and "ALERT DEPLOY GATE FAILED after merge of batch/B7" in out
    briefs = list(ops.lq.glob("*-fix-secgate-B7.brief"))
    assert len(briefs) == 1 and "deploy-time security gate blocked" in briefs[0].read_text()
    assert '"blocking": 2' in briefs[0].read_text()
    meta = briefs[0].with_suffix(".meta").read_text()
    assert "base=origin/main" in meta and "mainfix=1" in meta and "allow_paths" not in meta


def test_a_security_gate_failure_line_after_the_merge_is_not_infrastructure(ops):
    gate_failed_batch(ops, "B8", ["lane-a"], ['{"merged": "' + "d" * 40 + '"}'],
                      why="FAILED batch/{b}: security gate success missing; ship stopped before configuration sync")
    ops.source("ship-runner.sh", "infra=1; finish_batch B8; echo INFRA=$infra")
    assert (ops.sq / "failed" / "lane-a.ship").exists() and (ops.sq / "MAIN_RED").exists()


def test_the_automatic_revert_may_ship_while_main_is_red(ops):
    gate_failed_batch(ops, "B9", ["lane-a"], ['{"merged": "' + "e" * 40 + '"}', GATE_FAIL])
    revert = ops.sq / "000-fix-revert-ship-B9.ship"
    revert.write_text("branch=revert/ship-B9\nname=fix-revert-ship-B9\nallow_paths=1\nsingle=1\ndeferred=1\n")
    ops.source("ship-runner.sh", "finish_batch B9")
    assert fields(revert)["mainfix"] == "1"
    assert ops.source("ship-runner.sh", f'eligible "{revert}" && echo ELIGIBLE').stdout.strip() == "ELIGIBLE"


def test_a_security_gate_failure_before_any_merge_stays_infrastructure(ops):
    gate_failed_batch(ops, "B10", ["lane-a"], ["no merge line"], why="FAILED batch/{b}: security gate unavailable")
    ops.source("ship-runner.sh", "finish_batch B10")
    assert (ops.sq / "lane-a.ship").exists() and not (ops.sq / "MAIN_RED").exists()


def test_an_item_that_failed_the_deploy_gate_never_reaches_done_through_the_already_on_main_path():
    src = (OPS / "ship-runner.sh").read_text()
    loop = src[src.index("ship_main() {"):]
    guard = loop.index("grep -q '^deploy_gate_failed_at=' \"$f\"")
    assert guard < loop.index('log "nothing to ship for $n (already on main)"')


def test_the_batch_behind_a_post_merge_failure_is_not_merged_and_stays_queued(ops):
    out = ops.logs / "ship-B11.out"
    out.write_text("FAILED batch/B11: deploy failed\nDONE\n")
    (ops.logs / "ship-B11.log").write_text('{"merged": "' + "f" * 40 + '"}\n')
    r = ops.source("shipq3.sh", f'prev_failed_after_merge "{out}" && echo BLOCK')
    assert r.stdout.strip() == "BLOCK"
    (ops.logs / "ship-B11.log").write_text("not merged\n")
    assert ops.source("shipq3.sh", f'prev_failed_after_merge "{out}" || echo FREE').stdout.strip() == "FREE"
    inflight(ops, "B12", ["lane-c"], ["FAILED batch/B12: pretest verdict FAIL previous ship failed after its merge; not merged on top of it"])
    r = ops.source("ship-runner.sh", "infra=0; finish_batch B12; echo INFRA=$infra")
    assert (ops.sq / "lane-c.ship").exists() and "INFRA=0" in r.stdout and not list(ops.lq.glob("*.brief"))


def test_main_green_keeps_a_deploy_gate_main_red_on_the_same_commit(ops):
    src = (OPS / "main-green.sh").read_text()
    assert 'grep -q "^${sha:0:8}: deploy-security-gate" "$SQ/MAIN_RED"' in src
    green = src.index('log "GREEN ${sha:0:8} (checks); MAIN_RED kept')
    assert green < src.index('rm -f "$SQ/MAIN_RED"')


def test_a_mainfix_lane_meta_travels_to_its_ship_entry():
    src = (OPS / "harness-gate.sh").read_text()
    assert "grep -E '^(title|review_returned|backlog_id|mainfix)=' \"$meta\"" in src


# ---- review 2026-12-02 item 7: after= on a reland/ or contained item follows the lane that carries it -----------------

def after_state(ops, dep):
    r = ops.source("lane-runner.sh", f'after_state "{dep}"; after_shipped "{dep}" && echo SHIPPED || echo WAITING')
    assert r.returncode == 0, r.stderr
    return r.stdout.split()


def test_an_early_conflict_records_its_port_lane_and_dependents_follow_it(ops):
    branch(ops, "lane/q-20261201-1000-G10-D1-p1-a", {"a/one.txt": "lane\n"})
    move_main(ops, {"a/one.txt": "main\n"})
    entry(ops, "20261201-1000-G10-D1-p1-a")
    scan(ops)
    port = fields(ops.sq / "reland" / "20261201-1000-G10-D1-p1-a.ship")["relanded_as"]
    assert (ops.lq / f"{port}.brief").exists()
    assert after_state(ops, "20261201-1000-G10-D1-p1-a") == ["pending", "WAITING"]
    entry(ops, port, where=ops.sq / "done")
    assert after_state(ops, "20261201-1000-G10-D1-p1-a") == ["shipped", "SHIPPED"]


def test_a_reland_item_without_a_port_lane_is_blocked_not_unknown(ops):
    entry(ops, "clash", where=ops.sq / "reland")
    assert after_state(ops, "clash")[0] == "reland"


def test_a_brief_after_a_reland_item_raises_no_after_blocked_while_the_port_runs(ops):
    entry(ops, "clash", "relanded_as=port-clash\n", where=ops.sq / "reland")
    (ops.lq / "port-clash.brief").write_text("b\n")
    (ops.lq / "dep.brief").write_text("b\n")
    (ops.lq / "dep.meta").write_text("after=clash\n")
    r = ops.source("lane-runner.sh", f'after_waits "{ops.lq / "dep.brief"}" && echo WAITS')
    assert "WAITS" in r.stdout and "AFTER-BLOCKED" not in r.stdout


def test_a_contained_item_records_its_container_and_dependents_follow_it(ops):
    branch(ops, "lane/q-a", {"src/x.java": "1\n"})
    branch(ops, "lane/q-b", {"src/y.java": "2\n"}, base="lane/q-a")
    entry(ops, "a"); entry(ops, "b")
    ops.source("ship-runner.sh", "supersede_duplicates")
    f = fields(ops.sq / "superseded" / "a.ship")
    assert f["superseded_by"] == "b" and f["superseded_kind"] == "containment"
    (ops.lq / "dep.brief").write_text("b\n")
    (ops.lq / "dep.meta").write_text("after=a\n")
    r = ops.source("lane-runner.sh", f'after_waits "{ops.lq / "dep.brief"}" && echo WAITS')
    assert "WAITS" in r.stdout and "AFTER-BLOCKED" not in r.stdout
    (ops.sq / "b.ship").rename(ops.sq / "done" / "b.ship")
    assert after_state(ops, "a") == ["shipped", "SHIPPED"]


def test_a_backlog_superseded_item_still_raises_after_blocked(ops):
    entry(ops, "old", "superseded_by=new\nsuperseded_kind=backlog\n", where=ops.sq / "superseded")
    (ops.lq / "dep.brief").write_text("b\n")
    (ops.lq / "dep.meta").write_text("after=old\n")
    r = ops.source("lane-runner.sh", f'after_waits "{ops.lq / "dep.brief"}" && echo WAITS')
    assert "WAITS" in r.stdout and "ALERT AFTER-BLOCKED dep old dependency-in-ship-queue-superseded" in r.stdout


# ---- review 2026-12-02 item 8: the express cache is swept ------------------------------------------------------------

def test_express_cache_entries_older_than_two_days_are_removed(ops):
    cache = ops.state / ".express-cache"
    cache.mkdir()
    old, new = cache / ("a" * 40), cache / ("b" * 40)
    old.write_text("frontend\n"); new.write_text("other\n")
    t = time.time() - 3 * 86400
    os.utime(old, (t, t))
    r = ops.source("ship-runner.sh", "sweep_lane_wts")
    assert r.returncode == 0, r.stderr
    assert not old.exists() and new.exists()
