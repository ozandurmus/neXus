"""PO decision record 2026-11-24 D2/D3 in the versioned runners (tools/delivery/ops): the P1 planner condition, the
harness gate's exit-code mapping (stub lane_harness.py), the repair turn and its second chance, the event waiter's IDLE
rule, and the ship pretest reusing a harness PASS for the exact shipped tree."""
import json
import os
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OPS, OpsEnv  # noqa: E402

LANE = "20261125-0900-G600-D20-p1-sample"

STUB_HARNESS = r'''#!/usr/bin/env python3
"""Stub lane_harness.py: records its argv, pops its exit code from rc_seq, writes a report naming failed checks."""
import json, os, sys
state = os.environ["STUB_DIR"]
args = sys.argv[1:]
with open(os.path.join(state, "calls"), "a") as f:
    f.write(" ".join(args) + "\n")
seq_file = os.path.join(state, "rc_seq")
codes = open(seq_file).read().split()
rc = int(codes.pop(0)) if codes else 0
open(seq_file, "w").write(" ".join(codes))
report = args[args.index("--report") + 1]
cut = os.path.join(state, "cut_once")   # the test server is lost while this run is going on
if os.path.exists(cut):
    os.remove(cut)
    open(os.path.join(os.environ["OPS_TMP"], "server"), "w").write("down\n")
checks_file = os.path.join(state, "checks.json")
if rc == 10 and os.path.exists(checks_file):
    checks = json.load(open(checks_file))
elif rc == 10:
    checks = [{"id": "java_scoped", "status": "fail", "detail": "FooTest.bar failed"}]
else:
    checks = []
body = {"exit_code": rc, "checks": checks}
extra_file = os.path.join(state, "report_extra.json")
if os.path.exists(extra_file):
    body.update(json.load(open(extra_file)))
json.dump(body, open(report, "w"))
print("stub exit", rc)
sys.exit(rc)
'''


@pytest.fixture
def ops(tmp_path):
    e = OpsEnv(tmp_path)
    e.git_repo(e.repo)
    (e.state / "lane-common-rules.md").write_text("## Common rules\n")
    for sub in ("hold",):
        (e.lq / sub).mkdir(exist_ok=True)
    stub_dir = tmp_path / "stub"
    stub_dir.mkdir()
    (stub_dir / "rc_seq").write_text("0")
    stub = stub_dir / "lane_harness.py"
    stub.write_text(STUB_HARNESS)
    e.env.update({"NEXUS_LANE_HARNESS": str(stub), "STUB_DIR": str(stub_dir), "NEXUS_HARNESS_LOCK_WAIT_S": "0.2"})
    e.stub_dir = stub_dir
    return e


def set_codes(ops, *codes):
    (ops.stub_dir / "rc_seq").write_text(" ".join(str(c) for c in codes))


def harness_calls(ops):
    f = ops.stub_dir / "calls"
    return f.read_text().splitlines() if f.exists() else []


def done_lane(ops, name=LANE, meta="base=origin/main\n", checks_yaml=None):
    """A lane that finished exit 0: brief and meta in done/, its worktree under the Codo dir."""
    (ops.lq / "done" / f"{name}.brief").write_text("# Task: sample\n")
    (ops.lq / "done" / f"{name}.meta").write_text(meta)
    wt = ops.codo / f"nexus-q-{name}" / "tools" / "delivery"
    wt.mkdir(parents=True, exist_ok=True)
    if checks_yaml is not None:
        (wt / "checks.yaml").write_text(checks_yaml)


def gate(ops, name=LANE):
    r = ops.bash(f'bash "{OPS / "harness-gate.sh"}" "{name}"')
    assert r.returncode == 0, r.stderr
    return (ops.logs / "lane-runner.log").read_text() if (ops.logs / "lane-runner.log").exists() else ""


def fields(path):
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)


# ---- harness gate: typed exit code -> ship entry / repair / held ---------------------------------------------------

def test_pass_writes_a_ship_entry_bound_to_the_report(ops):
    done_lane(ops, meta="base=origin/main\nallow_paths=1\ntitle=T\nreview_returned=1\n")
    log = gate(ops)
    entry = fields(ops.sq / f"{LANE}.ship")
    assert entry["branch"] == f"lane/q-{LANE}" and entry["name"] == LANE and entry["harness"] == "PASS"
    assert entry["harness_report"] == str(ops.logs / f"harness-{LANE}.json")
    # A returned review travels with the entry; the person's path approval never does (class 6, PO decision record
    # 2026-12-02): only the orchestrator writes allow_paths/approved/prio on a ship record.
    assert entry["title"] == "T" and entry["review_returned"] == "1"
    assert "allow_paths" not in entry and "approved" not in entry and "prio" not in entry
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4}", entry["queued_at"])
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4}", entry["harness_done_at"])
    assert f"HARNESS PASS {LANE}" in log and "ship-queued" in log
    call = harness_calls(ops)[0]
    assert "--keep-going" in call and "--allow-paths" in call and "--fetch" in call and f"--lane-name {LANE}" in call
    assert "--integration auto" in call   # no checks.yaml naming hosta_test_run.py
    assert not (ops.state / ".harness-lock").exists()


def test_integration_goes_to_hosta_when_the_lanes_manifest_uses_the_hosta_runner(ops):
    done_lane(ops, checks_yaml="steps:\n  - id: integration\n    cmd: python3 tools/delivery/hosta_test_run.py\n")
    gate(ops)
    assert "--integration hosta" in harness_calls(ops)[0] and "--allow-paths" not in harness_calls(ops)[0]


def test_the_whole_test_load_goes_to_hosta_when_the_lanes_manifest_knows_the_carrier(ops):
    done_lane(ops, checks_yaml='hosta_carrier_cmd: ["{python}", "tools/delivery/hosta_test_run.py"]\n'
                               "steps:\n  - id: integration\n    cmd: python3 tools/delivery/hosta_test_run.py\n")
    gate(ops)
    assert "--carrier hosta" in harness_calls(ops)[0] and "--integration hosta" in harness_calls(ops)[0]


def test_the_carrier_off_switch_keeps_java_and_vitest_on_the_mac(ops):
    done_lane(ops, checks_yaml='hosta_carrier_cmd: ["{python}", "tools/delivery/hosta_test_run.py"]\n'
                               "steps:\n  - id: integration\n    cmd: python3 tools/delivery/hosta_test_run.py\n")
    (ops.state / "GATE_CARRIER_OFF").write_text("HOST-A vitest difference\n")
    gate(ops)
    # G1611: the harness's own default carrier is HOST-A now, so the off switch says `mac` out loud
    assert "--carrier mac" in harness_calls(ops)[0] and "--carrier hosta" not in harness_calls(ops)[0]
    assert "--integration hosta" in harness_calls(ops)[0]


def test_the_quick_switch_runs_the_quick_profile(ops):
    done_lane(ops)
    (ops.state / "GATE_QUICK").write_text("full gate slowed delivery\n")
    gate(ops)
    assert "--profile quick" in harness_calls(ops)[0]


def test_an_older_base_without_the_carrier_keeps_the_mac_run(ops):
    done_lane(ops)
    gate(ops)
    assert "--carrier" not in harness_calls(ops)[0]


@pytest.mark.parametrize("code,tag", [(12, "CONFLICT"), (7, "ERROR")])
def test_conflict_and_unexpected_exits_are_queued_so_the_ship_path_still_gates_them(ops, code, tag):
    done_lane(ops)
    set_codes(ops, code)
    gate(ops)
    assert fields(ops.sq / f"{LANE}.ship")["harness"] == tag


def test_harness_error_50_is_retried_once_then_queued_as_error(ops):
    done_lane(ops)
    set_codes(ops, 50, 50)
    log = gate(ops)
    assert len(harness_calls(ops)) == 2 and "retrying once" in log
    assert fields(ops.sq / f"{LANE}.ship")["harness"] == "ERROR"


def test_harness_error_50_then_pass_ships_as_pass(ops):
    done_lane(ops)
    set_codes(ops, 50, 0)
    gate(ops)
    assert fields(ops.sq / f"{LANE}.ship")["harness"] == "PASS"


def test_held_for_po_goes_to_held(ops):
    done_lane(ops)
    set_codes(ops, 20)
    log = gate(ops)
    assert fields(ops.sq / "held" / f"{LANE}.ship")["harness"] == "HELD" and not (ops.sq / f"{LANE}.ship").exists()
    assert f"HARNESS HELD {LANE}" in log


CHECKER_STUB = """#!/usr/bin/env python3
import sys
print(open(sys.argv[0] + ".verdict").read().strip())
sys.exit(0 if open(sys.argv[0] + ".verdict").read().startswith("RELEASE") else 1)
"""


def stub_checker(ops, verdict):
    path = ops.stub_dir / "guarded_auto_release.py"
    path.write_text(CHECKER_STUB)
    (ops.stub_dir / "guarded_auto_release.py.verdict").write_text(verdict + "\n")
    ops.env["NEXUS_GUARDED_AUTO_RELEASE"] = str(path)


def test_a_guarded_only_hold_that_passes_the_checker_is_auto_released_to_the_ship_queue(ops):
    done_lane(ops, meta="base=origin/main\ntitle=T\n")
    set_codes(ops, 20)
    stub_checker(ops, "RELEASE rules:r1-report,r2-registry-additions,r3-untouched,r4-migrations,r5-tools guarded:3")
    log = gate(ops)
    entry = fields(ops.sq / f"{LANE}.ship")
    assert not (ops.sq / "held" / f"{LANE}.ship").exists()
    assert entry["harness"] == "HELD" and entry["allow_paths"] == "1" and entry["title"] == "T"
    assert entry["approved"] == "auto-guarded-release 2026-12-06 rules:r1-report,r2-registry-additions,r3-untouched,r4-migrations,r5-tools"
    assert entry["harness_report"] == str(ops.logs / f"harness-{LANE}.json")
    assert f"HARNESS AUTO-RELEASED {LANE} (guarded paths: 3)" in log


def test_a_checker_hold_keeps_the_lane_held_and_logs_the_reasons(ops):
    done_lane(ops)
    set_codes(ops, 20)
    stub_checker(ops, "HOLD r2: x adds a viewer/aiview token; r4: migration V9 not above origin/main's V10")
    log = gate(ops)
    entry = fields(ops.sq / "held" / f"{LANE}.ship")
    assert entry["harness"] == "HELD" and "allow_paths" not in entry and "approved" not in entry
    assert not (ops.sq / f"{LANE}.ship").exists()
    assert f"HARNESS HELD {LANE}" in log and "auto-release: HOLD r2: x adds a viewer/aiview token" in log
    assert "AUTO-RELEASED" not in log


@pytest.mark.parametrize("verdict", ["", "garbage", "RELEASE", "release rules:x"])
def test_only_a_well_formed_release_line_releases(ops, verdict):
    done_lane(ops)
    set_codes(ops, 20)
    stub_checker(ops, verdict)
    gate(ops)
    assert (ops.sq / "held" / f"{LANE}.ship").exists() and not (ops.sq / f"{LANE}.ship").exists()


def test_a_missing_checker_holds(ops):
    done_lane(ops)
    set_codes(ops, 20)
    ops.env["NEXUS_GUARDED_AUTO_RELEASE"] = str(ops.stub_dir / "nowhere.py")
    ops.env["NEXUS_OPS_DIR"] = str(ops.tmp / "empty-ops")   # no ../guarded_auto_release.py beside the scripts
    (ops.tmp / "empty-ops").mkdir()
    for f in OPS.iterdir():
        if f.suffix in (".sh", ".py"):
            (ops.tmp / "empty-ops" / f.name).write_text(f.read_text())
    ops.env["NEXUS_OPS_REPO"] = str(ops.tmp / "no-ship-checkout")
    log = gate(ops)
    assert (ops.sq / "held" / f"{LANE}.ship").exists() and "checker not found" in log


def test_an_infrastructure_hold_is_never_released(ops):
    done_lane(ops)
    set_codes(ops, 20)
    (ops.stub_dir / "report_extra.json").write_text(json.dumps({"infra_alert": "infra died twice"}))
    stub_checker(ops, "RELEASE rules:r1 guarded:1")
    log = gate(ops)
    assert (ops.sq / "held" / f"{LANE}.ship").exists() and "ALERT HARNESS INFRA" in log


def test_the_real_checker_releases_a_real_guarded_only_lane_end_to_end(ops):
    done_lane(ops)
    wt = ops.codo / f"nexus-q-{LANE}"
    mig = "ui2/service/src/main/resources/db/migration"
    ops.git_repo(wt, {"README.md": "x\n", f"{mig}/V1__a.sql": "select 1;\n"})
    ops.git(wt, "update-ref", "refs/remotes/origin/main", "HEAD")
    (wt / mig / "V2__b.sql").write_text("select 2;\n")
    ops.git(wt, "add", "-A")
    ops.git(wt, "commit", "-q", "-m", "lane")
    head = ops.git(wt, "rev-parse", "HEAD")
    (ops.stub_dir / "report_extra.json").write_text(json.dumps({"head": head, "checks": [
        {"id": "guarded_paths", "status": "held"}, {"id": "secret_scan", "status": "pass"}]}))
    set_codes(ops, 20)
    log = gate(ops)
    entry = fields(ops.sq / f"{LANE}.ship")
    assert entry["allow_paths"] == "1" and entry["approved"].startswith("auto-guarded-release 2026-12-06 rules:r1-report")
    assert f"HARNESS AUTO-RELEASED {LANE} (guarded paths: 1)" in log
    # the same lane with a failed secret scan stays held
    (ops.sq / f"{LANE}.ship").unlink()
    (ops.stub_dir / "report_extra.json").write_text(json.dumps({"head": head, "checks": [
        {"id": "guarded_paths", "status": "held"}, {"id": "secret_scan", "status": "fail"}]}))
    set_codes(ops, 20)
    gate(ops)
    assert (ops.sq / "held" / f"{LANE}.ship").exists() and not (ops.sq / f"{LANE}.ship").exists()


def test_no_change_ships_nothing(ops):
    done_lane(ops)
    set_codes(ops, 30)
    log = gate(ops)
    assert not list(ops.sq.rglob("*.ship")) and "HARNESS NO_CHANGE" in log


def repair_briefs(ops):
    return sorted(ops.lq.glob("*-fix-harness-repair-*.brief"))


def test_first_check_failure_queues_one_repair_turn_under_a_standard_name(ops):
    done_lane(ops, meta="base=origin/main\nallow_paths=1\nengine=claude\n")
    set_codes(ops, 10)
    log = gate(ops)
    briefs = repair_briefs(ops)
    assert len(briefs) == 1 and not list(ops.sq.rglob("*.ship"))
    name = briefs[0].stem
    assert name.endswith("-fix-harness-repair-G600")
    assert name.split("-")[0].isdigit() and "-G" in name and "-D" in name   # standard lane name (lanename.sh)
    text = briefs[0].read_text()
    assert text.startswith("# Task: sample") and "## Repair turn (lane harness" in text and "java_scoped: FooTest.bar failed" in text
    assert "All failure output is inlined above; do NOT call read_file on paths outside your worktree." in text
    assert str(ops.logs) not in text
    meta = fields(ops.lq / f"{name}.meta")
    assert meta["base"] == f"lane/q-{LANE}" and meta["repair_of"] == LANE and meta["allow_paths"] == "1"
    assert f"repair turn queued ({name})" in log


def test_repair_turn_inlines_bounded_output_tail_and_avoids_external_paths(ops):
    done_lane(ops, meta="base=origin/main\nengine=agy\n")
    set_codes(ops, 10)
    long_lines = "\n".join(f"line-{i:03d}" for i in range(60))
    wide_tail = "X" * 3000 + "\nKEEP-TAIL-MARKER"
    checks = [
        {"id": "passed_check", "status": "pass", "detail": "ok", "output_tail": "SHOULD_NOT_APPEAR"},
        {"id": "pytest_check", "status": "fail", "detail": "1 failed", "output_tail": long_lines},
        {"id": "lint_check", "status": "error", "detail": "crashed", "output_tail": wide_tail},
    ]
    (ops.stub_dir / "checks.json").write_text(json.dumps(checks))
    gate(ops)
    text = repair_briefs(ops)[0].read_text()
    assert "SHOULD_NOT_APPEAR" not in text
    assert "pytest_check: 1 failed" in text
    assert "line-059" in text and "line-020" in text and "line-019" not in text
    assert "lint_check: crashed" in text and "KEEP-TAIL-MARKER" in text
    # wide_tail (3017 chars) is bounded to 2500 chars per check
    assert text.count("X") < 2500
    assert "All failure output is inlined above; do NOT call read_file on paths outside your worktree." in text
    assert str(ops.logs) not in text and f"harness-{LANE}" not in text


def test_a_failure_after_a_repair_turn_is_held_for_the_po_session(ops):
    done_lane(ops, meta=f"base=lane/q-x\nrepair_of=x\n")
    set_codes(ops, 10)
    log = gate(ops)
    assert fields(ops.sq / "held" / f"{LANE}.ship")["harness"] == "FAIL" and repair_briefs(ops) == []
    assert "after repair turn" in log and "held for PO session" in log


def test_gate_runs_are_serialized_by_a_lock(ops):
    done_lane(ops)
    lock = ops.state / ".harness-lock"
    lock.mkdir()
    import subprocess
    env = dict(ops.env)
    proc = subprocess.Popen(["bash", str(OPS / "harness-gate.sh"), LANE], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(1.0)
    assert harness_calls(ops) == [] and proc.poll() is None   # waits behind the running gate
    lock.rmdir()
    proc.wait(timeout=30)
    assert len(harness_calls(ops)) == 1 and not lock.exists()


CARRIER_YAML = ('hosta_carrier_cmd: ["{python}", "tools/delivery/hosta_test_run.py"]\n'
                "steps:\n  - id: integration\n    cmd: python3 tools/delivery/hosta_test_run.py\n")


def test_a_hosta_carried_gate_does_not_wait_behind_the_local_lock(ops):
    done_lane(ops, checks_yaml=CARRIER_YAML)
    lock = ops.state / ".harness-lock"
    lock.mkdir()
    gate(ops)     # finishes although a Mac-side run holds the local slot
    assert len(harness_calls(ops)) == 1 and "--carrier hosta" in harness_calls(ops)[0]
    assert lock.exists() and not any(ops.state.glob(".harness-lock.hosta.*"))


def test_hosta_carried_gates_wait_when_all_hosta_slots_are_taken(ops):
    done_lane(ops, checks_yaml=CARRIER_YAML)
    slots = [ops.state / f".harness-lock.hosta.{i}" for i in (1, 2, 3)]
    for slot in slots:
        slot.mkdir()
    import subprocess
    proc = subprocess.Popen(["bash", str(OPS / "harness-gate.sh"), LANE], env=dict(ops.env), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    time.sleep(1.0)
    assert harness_calls(ops) == [] and proc.poll() is None
    slots[1].rmdir()
    proc.wait(timeout=30)
    assert len(harness_calls(ops)) == 1 and not slots[1].exists() and slots[0].exists() and slots[2].exists()


def test_a_lock_older_than_40_minutes_is_taken_over(ops):
    done_lane(ops)
    lock = ops.state / ".harness-lock"
    lock.mkdir()
    old = time.time() - 2500
    os.utime(lock, (old, old))
    gate(ops)
    assert len(harness_calls(ops)) == 1


# ---- lane-runner: exit 0 -> gate; a repair turn that changed nothing -> second chance on the original ---------------

def run_finish(ops, name):
    # The gate runs synchronously here so the whole flow can be checked in one go.
    r = ops.source("lane-runner.sh", f'start_harness_gate() {{ bash "$OPS_DIR/harness-gate.sh" "$1"; }}\n'
                                     f'finish_lane "$Q/started/{name}.brief"')
    assert r.returncode == 0, r.stderr
    return r.stdout


def start_repair_lane(ops, exit_line):
    """Move the queued repair brief to started/ (as start_next_lane does) with an engine log ending in `exit_line`."""
    brief = repair_briefs(ops)[0]
    name = brief.stem
    meta = ops.lq / f"{name}.meta"
    brief.rename(ops.lq / "started" / brief.name)
    meta.rename(ops.lq / "started" / meta.name)
    (ops.logs / f"q-{name}.nohup").write_text(f"work\n{exit_line}\n")
    past = time.time() - 600
    os.utime(ops.lq / "started" / brief.name, (past, past))
    (ops.codo / f"nexus-q-{name}" / "tools" / "delivery").mkdir(parents=True, exist_ok=True)
    return name


def test_repair_turn_that_changes_nothing_reruns_the_gate_once_on_the_original_then_holds(ops):
    ops.write_lane(LANE, "[argon] exit=0 head=abc x")
    (ops.codo / f"nexus-q-{LANE}" / "tools" / "delivery").mkdir(parents=True)
    set_codes(ops, 10, 10)
    run_finish(ops, LANE)
    assert len(repair_briefs(ops)) == 1                 # first failure: one repair turn
    rname = start_repair_lane(ops, "[lane] no commit made\n[argon] exit=3 head=abc x")
    out = run_finish(ops, rname)
    assert "second chance" in out
    assert fields(ops.lq / "done" / f"{LANE}.meta")["repair_of"] == LANE
    assert len(harness_calls(ops)) == 2 and all(f"--lane-name {LANE}" in c for c in harness_calls(ops))
    # Second failure on the original: held for the PO session, no further repair turn.
    assert fields(ops.sq / "held" / f"{LANE}.ship")["harness"] == "FAIL"
    assert repair_briefs(ops) == []


def test_second_chance_pass_ships_the_original(ops):
    ops.write_lane(LANE, "[argon] exit=0 head=abc x")
    (ops.codo / f"nexus-q-{LANE}" / "tools" / "delivery").mkdir(parents=True)
    set_codes(ops, 10, 0)
    run_finish(ops, LANE)
    rname = start_repair_lane(ops, "[argon] exit=3 head=abc x")
    run_finish(ops, rname)
    assert fields(ops.sq / f"{LANE}.ship")["harness"] == "PASS"


def test_repair_turn_that_commits_is_gated_itself_and_held_on_a_second_failure(ops):
    ops.write_lane(LANE, "[argon] exit=0 head=abc x")
    (ops.codo / f"nexus-q-{LANE}" / "tools" / "delivery").mkdir(parents=True)
    set_codes(ops, 10, 10)
    run_finish(ops, LANE)
    rname = start_repair_lane(ops, "[argon] exit=0 head=def x")
    run_finish(ops, rname)
    assert fields(ops.sq / "held" / f"{rname}.ship")["branch"] == f"lane/q-{rname}"
    assert repair_briefs(ops) == [] and not (ops.sq / "held" / f"{LANE}.ship").exists()


def test_a_plain_no_change_lane_triggers_no_gate(ops):
    ops.write_lane(LANE, "[argon] exit=3 head=abc x")
    out = run_finish(ops, LANE)
    assert harness_calls(ops) == [] and "second chance" not in out


# ---- planner (D2) ---------------------------------------------------------------------------------------------------

def planner_env(ops, template="Group A.\nWrite 3 to 6 lane briefs for group A into the queue.\n"):
    for kind in ("p1", "debt", "backlog", "review"):
        (ops.state / f"refill-{kind}.template").write_text(template if kind == "p1" else f"{kind} template\n")


def refill(ops, hour="10", no_refill=True, queued=0, running=0, last_age=None, prev_kind=None):
    if no_refill:
        (ops.lq / "NO_REFILL").touch()
    for i in range(queued):
        (ops.lq / f"20261125-0800-G{i}-D{i}-x{i}.brief").write_text("b\n")
    for i in range(running):
        (ops.lq / "started" / f"20261125-0700-G9{i}-D9{i}-r{i}.brief").write_text("b\n")
    if last_age is not None:
        f = ops.lq / ".last-refill"
        f.touch()
        os.utime(f, (time.time() - last_age, time.time() - last_age))
    if prev_kind:
        (ops.lq / ".last-refill-kind").write_text(prev_kind + "\n")
    r = ops.source("lane-runner.sh", f'lane_hour() {{ echo {hour}; }}\nmaybe_refill')
    assert r.returncode == 0, r.stderr
    return sorted(ops.lq.glob("*-refill-*.brief"))


def test_planner_fires_when_no_brief_waits_and_a_slot_is_free(ops):
    planner_env(ops)
    briefs = refill(ops, running=2)
    assert len(briefs) == 1 and briefs[0].stem.endswith("-refill-p1")
    text = briefs[0].read_text()
    assert "Write exactly 3 lane briefs (lane cap 3, PO 2026-11-24)" in text and "3 to 6" not in text
    meta = fields(briefs[0].with_suffix(".meta"))
    assert meta["ship"] == "no" and meta["claude_model"] == "sonnet" and meta["effort"] == "high"
    assert meta["adddir"] == str(ops.state)


def test_planner_does_not_fire_when_every_slot_is_busy(ops):
    planner_env(ops)
    assert refill(ops, running=3) == []


def test_planner_does_not_fire_off_hours_while_a_brief_waits(ops):
    planner_env(ops)
    assert refill(ops, hour="10", queued=1) == []


@pytest.mark.parametrize("hour", ["08", "16"])
def test_planner_fires_at_08_and_16_when_fewer_than_2_wait(ops, hour):
    planner_env(ops)
    briefs = refill(ops, hour=hour, queued=1, running=3, last_age=3 * 3600, prev_kind="p1")
    assert len(briefs) == 1 and briefs[0].stem.endswith("-refill-p1")   # planner forces p1 over the rotation


def test_planner_at_08_waits_2_hours_after_the_last_refill(ops):
    planner_env(ops)
    assert refill(ops, hour="08", queued=1, last_age=3600) == []


def test_planner_at_08_does_not_fire_with_2_briefs_waiting(ops):
    planner_env(ops)
    assert refill(ops, hour="08", queued=2, last_age=3 * 3600) == []


def test_planner_never_stacks_on_a_queued_or_running_refill(ops):
    planner_env(ops)
    (ops.lq / "started" / "20261125-0700-G1-D1-refill-p1.brief").write_text("b\n")
    assert refill(ops, running=0) == []


def test_planner_respects_the_5_minute_spacing_and_the_ship_backlog(ops):
    planner_env(ops)
    assert refill(ops, last_age=60) == []
    # No measured WIP limit yet: wip_default 10 (review 2026-12-02); refill stops above it.
    for i in range(11):
        (ops.sq / f"x{i}.ship").write_text("b\n")
    assert refill(ops, last_age=3600) == []


def test_planner_appends_the_cap_when_the_template_wording_changed(ops):
    planner_env(ops, template="Write some lane briefs.\n")
    text = refill(ops)[0].read_text()
    assert "Write exactly 3 lane briefs (lane cap 3, PO 2026-11-24)" in text


def test_without_no_refill_the_rotation_runs_and_the_brief_is_unchanged(ops):
    planner_env(ops)
    briefs = refill(ops, no_refill=False, queued=2, prev_kind="p1")
    assert len(briefs) == 1 and briefs[0].stem.endswith("-refill-debt")
    assert briefs[0].read_text() == "debt template\n"


def test_planner_due_is_false_without_no_refill(ops):
    r = ops.source("lane-runner.sh", 'planner_due 0 0 && echo DUE || echo NOT')
    assert r.stdout.strip() == "NOT"


# ---- event waiter IDLE rule ------------------------------------------------------------------------------------------

def waiter(ops, body, **env):
    return ops.source("ayyas-waiter.sh", body, extra_env={k: str(v) for k, v in env.items()})


def test_idle_counter_grows_only_with_no_lane_and_no_brief(ops):
    r = waiter(ops, 'lanes_running() { echo 0; }\nidle_next 570; idle_next 0', NEXUS_WAITER_TICK=30)
    assert r.stdout.split() == ["600", "30"]
    (ops.lq / "x.brief").write_text("b\n")
    assert waiter(ops, 'lanes_running() { echo 0; }\nidle_next 570').stdout.strip() == "0"
    (ops.lq / "x.brief").unlink()
    assert waiter(ops, 'lanes_running() { echo 1; }\nidle_next 570').stdout.strip() == "0"


def test_idle_event_after_10_minutes(ops):
    assert waiter(ops, 'idle_event 570').stdout.strip() == ""
    assert waiter(ops, 'idle_event 600').stdout.startswith("IDLE: no lane running and no brief waiting for 10 min")


def test_waiter_returns_an_idle_event(ops):
    wc = ops.fake("watch-check-fake", "echo WATCH-OK")
    r = waiter(ops, 'lanes_running() { echo 0; }\nwaiter_main 30', NEXUS_WAITER_TICK=1, NEXUS_WAITER_IDLE_S=2,
               NEXUS_WATCH_CHECK=wc)
    assert "EVENT:" in r.stdout and "IDLE:" in r.stdout and "WATCH-OK" in r.stdout


def test_waiter_without_idle_capacity_times_out_quietly(ops):
    (ops.lq / "x.brief").write_text("b\n")
    wc = ops.fake("watch-check-fake", "echo WATCH-OK")
    r = waiter(ops, 'lanes_running() { echo 0; }\nwaiter_main 2', NEXUS_WAITER_TICK=1, NEXUS_WAITER_IDLE_S=1,
               NEXUS_WATCH_CHECK=wc)
    assert "EVENT:" not in r.stdout and "WATCH-OK" in r.stdout


def test_waiter_wakes_on_a_new_ship_failure_not_an_old_one(ops):
    (ops.logs / "ship-runner.log").write_text("2026-11-25 old FAILED batch/X\n")
    wc = ops.fake("watch-check-fake", "echo WATCH-OK")
    script = ('lanes_running() { echo 1; }\n( sleep 1; echo "2026-11-25 12:00 HELD lane-y" >> "$L/ship-runner.log" ) &\n'
              'waiter_main 10')
    r = waiter(ops, script, NEXUS_WAITER_TICK=1, NEXUS_WATCH_CHECK=wc)
    assert "HELD lane-y" in r.stdout and "old FAILED" not in r.stdout


def test_lanes_running_counts_the_engine_wrappers_the_runner_starts(ops):
    ops.fake("ps", "\n".join([
        'echo "COMMAND"',
        'echo "/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python /x/argon_task_neon.py --worktree a"',
        'echo "/bin/bash /x/claude_task.sh /wt brief sonnet"',
        'echo "/bin/bash /x/qwen_task.sh /wt brief"',
        'echo "grep -E argon_task"',
        'echo "/usr/bin/vim /x/claude_task.sh"',
    ]))
    assert waiter(ops, "lanes_running").stdout.strip() == "3"


# ---- ship pretest reuse (PO 2026-11-25 option A) --------------------------------------------------------------------

REPORT_SCHEMA = "lane-harness-report/1"


@pytest.fixture
def shipped(ops, tmp_path):
    """A pretest worktree (the tree being shipped) with a check manifest, and a batch items dir."""
    wt = ops.git_repo(tmp_path / "pretest-wt", {"tools/delivery/checks.yaml": "version: 1\nsteps: []\n", "a.txt": "a\n"})
    items = tmp_path / "inflight" / "B1"
    items.mkdir(parents=True)
    return wt, items


def tree_of(ops, wt):
    return ops.git(wt, "rev-parse", "HEAD^{tree}")


def manifest_sha(wt):
    import hashlib
    return hashlib.sha256((wt / "tools/delivery/checks.yaml").read_bytes()).hexdigest()


def add_item(ops, items, name, wt, harness="PASS", tree=None, **report_overrides):
    report = items.parent / f"harness-{name}.json"
    data = {"schema": REPORT_SCHEMA, "exit_code": 0, "result": "PASS", "tree_id": tree or tree_of(ops, wt),
            "manifest_sha256": manifest_sha(wt), "complete": True, "profile": "lane", "checks": []}
    data.update(report_overrides)
    report.write_text(json.dumps(data))
    (items / f"{name}.ship").write_text(f"branch=lane/q-{name}\nname={name}\nharness={harness}\nharness_report={report}\n")
    return report


def reuse(ops, wt, items):
    r = ops.bash(f'python3 "{OPS / "pretest_reuse.py"}" --worktree "{wt}" --items "{items}"')
    return r.returncode, r.stdout.strip()


def test_a_single_item_pass_for_the_exact_tree_is_reused(ops, shipped):
    wt, items = shipped
    add_item(ops, items, "lane-a", wt)
    rc, why = reuse(ops, wt, items)
    assert rc == 0 and "lane-a" in why and tree_of(ops, wt)[:12] in why


@pytest.mark.parametrize("change", [
    {"harness": "ERROR"}, {"harness": "CONFLICT"}, {"tree": "0" * 40}, {"exit_code": 10}, {"complete": False},
    {"profile": "smoke"}, {"schema": "other/1"}, {"manifest_sha256": "f" * 64},
])
def test_anything_short_of_a_complete_pass_for_this_tree_runs_the_pretest(ops, shipped, change):
    wt, items = shipped
    add_item(ops, items, "lane-a", wt, **change)
    rc, why = reuse(ops, wt, items)
    assert rc == 1 and why


def test_a_multi_item_batch_needs_every_report_to_cover_the_shipped_tree(ops, shipped):
    wt, items = shipped
    add_item(ops, items, "lane-a", wt)
    add_item(ops, items, "lane-b", wt, tree="1" * 40)   # lane-b's report is for its own lane tree, not the batch tree
    rc, why = reuse(ops, wt, items)
    assert rc == 1 and "lane-b" in why


def test_missing_report_entry_or_items_runs_the_pretest(ops, shipped, tmp_path):
    wt, items = shipped
    assert reuse(ops, wt, items)[0] == 1                       # no items
    assert reuse(ops, wt, tmp_path / "nope")[0] == 1           # no items dir
    (items / "lane-a.ship").write_text("branch=lane/q-a\nname=lane-a\n")   # no harness fields (revert, older lane)
    assert reuse(ops, wt, items)[0] == 1
    (items / "lane-a.ship").write_text(f"name=lane-a\nharness=PASS\nharness_report={tmp_path / 'missing.json'}\n")
    assert reuse(ops, wt, items)[0] == 1


@pytest.mark.parametrize("smoke,green", [("echo smoke-ran", True), ("echo smoke-ran; exit 4", False)])
def test_shipq3_skips_jt_and_runs_only_the_smoke_when_the_harness_pass_covers_the_tree(ops, shipped, smoke, green):
    # Single-tree reuse (PO decision record 2026-12-02 policy 7): the pretest of an exactly harness-tested tree is a smoke.
    wt, items = shipped
    add_item(ops, items, "lane-a", wt)
    jt = ops.fake("jt-fake", 'echo called >> "$NEXUS_JT_CALLED"; echo "java tests 1 failures 0"')
    called = ops.tmp / "jt-called"
    out = ops.tmp / "pretest.out"
    r = ops.source("shipq3.sh", f'pretest_decide "{wt}" "{items}"\npretest_execute "{wt}" "" "" "{out}" && echo GREEN',
                   extra_env={"NEXUS_JT": str(jt), "NEXUS_JT_CALLED": str(called), "NEXUS_PRETEST_SMOKE": smoke})
    assert r.stdout.startswith("PRETEST reused harness report: lone item lane-a") and ("GREEN" in r.stdout) is green
    text = out.read_text()
    assert not called.exists() and text.startswith("PRETEST smoke (harness report reused:") and "smoke-ran" in text
    assert ("smoke-ok" in text) is green and ("tools-FAIL smoke" in text) is not green


def test_shipq3_runs_jt_when_the_reports_do_not_cover_the_tree(ops, shipped):
    wt, items = shipped
    add_item(ops, items, "lane-a", wt, tree="0" * 40)
    called = ops.tmp / "jt-called"
    out = ops.tmp / "pretest.out"
    for body, green in (('echo "java tests 3 failures 0"; echo tools-ok', True), ('echo "java tests 3 failures 1"', False),
                        ('echo "java tests 3 failures 0"; echo vitest-FAIL', False), ('echo crashed', False)):
        jt = ops.fake("jt-fake", 'echo called >> "$NEXUS_JT_CALLED"\n' + body)
        r = ops.source("shipq3.sh", f'pretest_decide "{wt}" "{items}"\npretest_execute "{wt}" "" "" "{out}" && echo GREEN',
                       extra_env={"NEXUS_JT": str(jt), "NEXUS_JT_CALLED": str(called)})
        assert r.stdout.startswith("PRETEST ran:") and ("GREEN" in r.stdout) is green
    assert called.read_text().count("called") == 4


def test_shipq3_without_batch_items_runs_the_pretest(ops, shipped):
    wt, _ = shipped
    r = ops.source("shipq3.sh", f'pretest_decide "{wt}" ""; echo "$PRETEST_PATH"')
    assert r.stdout.splitlines() == ["PRETEST ran: no batch items given", "ran"]


def test_ship_runner_hands_the_batch_items_to_shipq3():
    text = (OPS / "ship-runner.sh").read_text()
    assert 'NEXUS_SHIP_ITEMS="$SQ/inflight/$ID"' in text
    shipq3 = (OPS / "shipq3.sh").read_text()
    assert "pretest_decide $W \"$ITEMS\" $M \"$SCOPE\" >> $OUT" in shipq3 and "NEXUS_PRETEST_FULL" in shipq3


# ---- class 21/22 (G1611): infrastructure holds and never-reused ERROR reports ----------------------------------------------

def git_lane(ops, **kw):
    """done_lane with a real git worktree, so the gate can compare a report's head with the lane's own."""
    wt = ops.codo / f"nexus-q-{LANE}"
    ops.git_repo(wt)
    done_lane(ops, **kw)
    return wt


def old_report(ops, **fields_):
    (ops.logs / f"harness-{LANE}.json").write_text(json.dumps(fields_))


def test_a_harness_error_report_is_deleted_and_never_reused(ops):
    wt = git_lane(ops)
    head = ops.git(wt, "rev-parse", "HEAD")
    old_report(ops, exit_code=50, result="HARNESS_ERROR", head=head)       # same head, but it is an ERROR
    gate(ops)
    assert harness_calls(ops) and "--reuse-report" not in harness_calls(ops)[0]
    assert fields(ops.sq / f"{LANE}.ship")["harness"] == "PASS"
    assert json.loads((ops.logs / f"harness-{LANE}.json").read_text())["exit_code"] == 0   # the new run's own report


def test_a_report_older_than_the_lane_head_is_deleted_and_the_harness_re_run(ops):
    wt = git_lane(ops)
    old_report(ops, exit_code=0, result="PASS", head="0" * 40)
    gate(ops)
    assert "--reuse-report" not in harness_calls(ops)[0]
    assert json.loads((ops.logs / f"harness-{LANE}.json").read_text()).get("head") != "0" * 40


def test_only_a_report_for_this_very_head_is_offered_for_reuse(ops):
    wt = git_lane(ops)
    old_report(ops, exit_code=0, result="PASS", head=ops.git(wt, "rev-parse", "HEAD"))
    gate(ops)
    assert f"--reuse-report {ops.logs}/harness-{LANE}.json" in harness_calls(ops)[0]


def test_an_error_report_left_by_a_crashed_run_is_not_bound_to_the_ship_entry_as_a_pass(ops):
    git_lane(ops)
    set_codes(ops, 50, 50)
    gate(ops)
    assert len(harness_calls(ops)) == 2 and fields(ops.sq / f"{LANE}.ship")["harness"] == "ERROR"


def test_two_infrastructure_deaths_hold_the_lane_with_an_alert_naming_the_carrier(ops):
    done_lane(ops)
    (ops.stub_dir / "report_extra.json").write_text(json.dumps(
        {"infra_alert": "ALERT infra: java_scoped died of infrastructure twice in a row (...); carrier=hosta; held"}))
    set_codes(ops, 20)
    log = gate(ops)
    assert fields(ops.sq / "held" / f"{LANE}.ship")["harness"] == "HELD" and not (ops.sq / f"{LANE}.ship").exists()
    assert f"ALERT HARNESS INFRA {LANE}" in log and "carrier=hosta" in log
    assert not [p for p in ops.lq.glob("*harness-repair*")]      # an infrastructure hold is never a repair turn


def test_a_hosta_carried_gate_takes_a_hosta_slot_and_the_off_switch_takes_the_mac_slot(ops):
    carrier = 'hosta_carrier_cmd: ["{python}", "tools/delivery/hosta_test_run.py"]\n'
    done_lane(ops, checks_yaml=carrier)
    r = ops.source("harness-gate.sh", f'gate_lock "{ops.codo}/nexus-q-{LANE}"; ls -d "$GATE_LOCK"* | xargs -n1 basename; gate_unlock')
    assert ".harness-lock.hosta.1" in r.stdout
    (ops.state / "GATE_CARRIER_OFF").write_text("x\n")
    r = ops.source("harness-gate.sh", f'gate_lock "{ops.codo}/nexus-q-{LANE}"; ls -d "$GATE_LOCK"* | xargs -n1 basename; gate_unlock')
    assert r.stdout.split() == [".harness-lock"]


def test_approved_held_report_is_reused_when_allow_paths_is_set(ops, shipped):
    wt, items = shipped
    checks = [
        {"id": "guarded_paths", "status": "held"},
        {"id": "java_scoped", "status": "pass"},
    ]
    report = add_item(ops, items, "lane-h", wt, harness="HELD", exit_code=20, complete=False, checks=checks)
    assert reuse(ops, wt, items)[0] == 1
    ship_file = items / "lane-h.ship"
    ship_file.write_text(ship_file.read_text() + "allow_paths=1\n")
    rc, why = reuse(ops, wt, items)
    assert rc == 0 and "lane-h" in why
    bad = json.loads(report.read_text())
    bad["checks"].append({"id": "java_scoped", "status": "fail"})
    report.write_text(json.dumps(bad))
    assert reuse(ops, wt, items)[0] == 1


def test_gate_tier_b_skips_b_review_unless_enabled(ops):
    ops.write_lane(LANE, "done")
    (ops.sq / f"{LANE}.ship").write_text(f"branch=lane/q-{LANE}\nname={LANE}\n")
    r = ops.source("harness-gate.sh", f'gate_tier_b "{LANE}" && echo RAN || echo SKIPPED')
    assert r.stdout.strip() == "SKIPPED"
    assert "review=pending" not in (ops.sq / f"{LANE}.ship").read_text()


def test_shipq3_auto_renumbers_stale_migrations_above_main(ops, tmp_path):
    wt = ops.git_repo(tmp_path / "mig-wt", {
        "ui2/service/src/main/resources/db/migration/V299__existing.sql": "SELECT 1;\n",
    })
    ops.git(wt, "branch", "-M", "main")
    ops.git(wt, "checkout", "-q", "-b", "feature")
    (wt / "ui2/service/src/main/resources/db/migration/V294__sample.sql").write_text("CREATE TABLE sample();\n")
    test_file = wt / "ui2/service/src/test/java/SampleMigrationTest.java"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text('class SampleMigrationTest { String v = "V294"; String f = "V294__sample.sql"; }\n')
    ops.git(wt, "add", ".")
    ops.git(wt, "commit", "-q", "-m", "add stale V294 migration")
    r = ops.source("shipq3.sh", f'renumber_stale_migrations "{wt}" "main"')
    assert r.returncode == 0 and "V294->V300" in r.stdout
    assert (wt / "ui2/service/src/main/resources/db/migration/V300__sample.sql").is_file()
    assert not (wt / "ui2/service/src/main/resources/db/migration/V294__sample.sql").exists()
    text = test_file.read_text()
    assert '"V300"' in text and '"V300__sample.sql"' in text
    assert ops.git(wt, "status", "--porcelain") == ""


def test_a_failed_check_beside_a_guarded_path_gets_the_repair_turn_and_names_both(ops):
    done_lane(ops)
    (ops.stub_dir / "report_extra.json").write_text(json.dumps({"checks": [
        {"id": "guarded_paths", "status": "held", "detail": "tier C: 1 guarded path(s) need a person: scripts/tool.py"},
        {"id": "java_scoped", "status": "fail", "detail": "2 failed tests"}]}))
    set_codes(ops, 10)
    log = gate(ops)
    assert len(repair_briefs(ops)) == 1 and not (ops.sq / "held" / f"{LANE}.ship").exists()
    assert "java_scoped" in log and "also held: tier C" in log


# ---- class 9: a gate waits while the test server cannot be reached; a run cut off from it runs again ------------------

def gate_with_server(ops, prelude, extra=""):
    """gate_main with the fake server; it answers again once the fake clock reaches 1200."""
    back = ('sleep() { tick "${1%.*}"; [ -e "$STUB_DIR/calls" ] && wc -l < "$STUB_DIR/calls" >> "$OPS_TMP/calls-while-waiting";\n'
            '  [ "$(cat "$OPS_TMP/clock")" -ge 1200 ] && echo up > "$OPS_TMP/server"; return 0; }\n')
    r = ops.source("harness-gate.sh", f'set -u\n{prelude}{back}{extra}gate_main "{LANE}"')   # set -u: as the script runs
    assert r.returncode == 0, r.stderr
    return (ops.logs / "lane-runner.log").read_text()


def waits(log):
    return [line.split(" ", 2)[2] for line in log.splitlines() if " WAIT " in line]


def test_a_gate_starts_nothing_while_the_server_is_down_and_goes_on_by_itself(ops):
    done_lane(ops, checks_yaml=CARRIER_YAML)
    prelude = ops.test_server()
    (ops.tmp / "server").write_text("down\n")
    log = gate_with_server(ops, prelude)
    assert not (ops.tmp / "calls-while-waiting").exists() and len(harness_calls(ops)) == 1
    start, end = waits(log)
    assert start.startswith("WAIT test server unreachable since ") and end == f"{start} ended: reachable again"
    assert "ALERT" not in log and "test-server.invalid" not in log
    assert fields(ops.sq / f"{LANE}.ship")["harness"] == "PASS" and not list((ops.sq / "held").glob("*"))
    assert not list(ops.state.glob(".harness-lock*")) and not (ops.sq / "PAUSED").exists()
    assert all("ConnectTimeout=10" in c and "BatchMode=yes" in c for c in ops.ssh_calls())


@pytest.mark.parametrize("code", [10, 20, 50])
def test_a_run_that_lost_the_server_is_run_again_without_a_repair_turn_or_a_held_record(ops, code):
    done_lane(ops, checks_yaml=CARRIER_YAML)
    prelude = ops.test_server()
    set_codes(ops, code, 0)
    (ops.stub_dir / "report_extra.json").write_text(json.dumps({"infra_alert": "ALERT infra: synthetic"} if code == 20 else {}))
    (ops.stub_dir / "cut_once").write_text("x")
    log = gate_with_server(ops, prelude)
    assert len(harness_calls(ops)) == 2 and "--reuse-report" not in harness_calls(ops)[1]
    assert fields(ops.sq / f"{LANE}.ship")["harness"] == "PASS" and not list((ops.sq / "held").glob("*"))
    assert repair_briefs(ops) == [] and "ALERT" not in log and log.count("HARNESS INFRA") == 1 and len(waits(log)) == 2


def test_a_cut_connection_with_the_server_back_at_once_runs_again_only_once(ops):
    done_lane(ops, checks_yaml=CARRIER_YAML)
    prelude = ops.test_server()
    set_codes(ops, 20, 20)
    (ops.stub_dir / "report_extra.json").write_text(json.dumps(
        {"infra_alert": "ALERT infra: HOST-A unreachable or its runner failed (exit 2, ERROR/no_host_result)"}))
    log = gate_with_server(ops, prelude)
    assert len(harness_calls(ops)) == 2 and (ops.sq / "held" / f"{LANE}.ship").exists()
    assert "ALERT HARNESS INFRA" in log and waits(log) == []


def test_a_guarded_path_hold_stays_a_verdict_when_the_server_goes_away_afterwards(ops):
    done_lane(ops, checks_yaml=CARRIER_YAML)
    prelude = ops.test_server()
    set_codes(ops, 20)
    (ops.stub_dir / "cut_once").write_text("x")
    gate_with_server(ops, prelude)
    assert len(harness_calls(ops)) == 1 and (ops.sq / "held" / f"{LANE}.ship").exists()


def test_a_lane_without_a_remote_part_does_not_ask_for_the_server(ops):
    done_lane(ops)
    prelude = ops.test_server()
    (ops.tmp / "server").write_text("down\n")
    log = gate_with_server(ops, prelude)
    assert ops.ssh_calls() == [] and waits(log) == [] and fields(ops.sq / f"{LANE}.ship")["harness"] == "PASS"
