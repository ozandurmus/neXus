"""G3062: a rollout that includes `change` waits while a rule change job is in a run (module_deploy.wait_for_rule_jobs),
and the wait's lines reach the ship log and the ship runner's log."""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/delivery"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import module_deploy as deploy  # noqa: E402
import release_snapshot as snapshot  # noqa: E402
from delivery_ops_support import OpsEnv  # noqa: E402

IMAGE = "registry.example.invalid/main@sha256:" + "c" * 64


def run_wait(monkeypatch, capsys, answers):
    """Each query takes the next answer (the last one repeats); a fake clock advances with every sleep."""
    seen, now = [], [0.0]

    def query(sql):
        seen.append(sql)
        answer = answers[min(len(seen), len(answers)) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer

    def sleep(seconds):
        assert seconds == 30
        now[0] += seconds

    monkeypatch.setattr(deploy, "query", query)
    deploy.wait_for_rule_jobs(sleep=sleep, clock=lambda: now[0])
    return capsys.readouterr().out.splitlines(), seen


def test_no_job_in_a_run_says_nothing(monkeypatch, capsys):
    lines, seen = run_wait(monkeypatch, capsys, ["0"])
    assert lines == [] and len(seen) == 1


def test_waits_with_one_line_at_the_start_and_one_at_the_end(monkeypatch, capsys):
    lines, seen = run_wait(monkeypatch, capsys, ["2", "1", "1", "0"])
    assert len(seen) == 4
    assert lines == ["Module waiting for rule change: 2 job(s) in a run; rollout held, at most 45 min",
                     "WAIT rule-change: ended after 90 s; rollout goes on"]


def test_after_45_minutes_it_goes_on_with_an_alert(monkeypatch, capsys):
    lines, seen = run_wait(monkeypatch, capsys, ["1"])
    assert len(seen) == 91 and len(lines) == 2
    assert lines[1] == "ALERT rule-change: 1 job(s) still in a run after 45 min; rollout goes on"


@pytest.mark.parametrize("answers", [[deploy.Blocked("unavailable")], ["not a count"], ["1", deploy.Blocked("gone")]])
def test_an_unreadable_answer_never_blocks_the_rollout(monkeypatch, capsys, answers):
    lines, _ = run_wait(monkeypatch, capsys, answers)
    assert lines[-1] == "ALERT rule-change: job state unreadable; rollout goes on without waiting"
    assert sum(line.startswith("ALERT") for line in lines) == 1


def test_the_query_is_a_count_of_running_jobs_and_in_run_waits_only():
    sql = deploy.RULE_JOB_IN_RUN_SQL
    assert sql.startswith("select count(*) from rule_change_job where ") and ";" not in sql
    java = (ROOT / "ui2/platform-core/src/main/java/com/securityexpert/nexus/ui2/platform/rulechange/"
            "RuleChangeTransitions.java").read_text()
    in_run = re.findall(r'public static final String WAITING_FOR_\w+ = "(\w+)";', java)
    assert in_run == ["WAITING_FOR_VALIDATION_ANSWER"]
    assert re.findall(r"'([A-Z_]+)'", sql) == ["RUNNING", "WAITING_FOR_PERSON", *in_run]


@pytest.mark.parametrize("targets,extra,waits", [("service change", [], 1), ("service worker", [], 0),
                                                 ("change", ["--rollback"], 0)])
def test_only_a_forward_rollout_of_change_waits_and_before_any_replacement(monkeypatch, tmp_path, targets, extra, waits):
    events = []
    monkeypatch.setattr(deploy, "wait_for_rule_jobs", lambda: events.append("wait"))
    monkeypatch.setattr(deploy, "replace", lambda target, *a, **kw: events.append(target))
    monkeypatch.setattr(deploy, "rollback_targets", lambda manifest, chosen: chosen)
    monkeypatch.setattr(deploy, "rollback_image", lambda manifest, target: IMAGE)
    monkeypatch.setattr(snapshot, "load_snapshot", lambda directory: {"runtime": {"compatible_runtime": True}})
    argv = ["module_deploy.py", "--snapshot", str(tmp_path / "snap"), "--targets", targets, "--image", IMAGE]
    monkeypatch.setattr(sys, "argv", argv + extra)
    deploy.main()
    assert events.count("wait") == waits
    assert events[:waits] == ["wait"] * waits and len(events) == waits + len(targets.split())


def test_the_lines_are_forwarded_by_the_deploy_script_and_the_ship():
    pattern = "Module waiting for rule change|WAIT rule-change|ALERT rule-change"
    assert pattern in (ROOT / "tools/delivery/hosta_deploy.sh").read_text()
    assert '"Module waiting for rule change", "WAIT rule-change", "ALERT rule-change"' in (
        ROOT / "tools/delivery/standalone_orchestrate.py").read_text()


def test_the_ship_runner_logs_the_hold_and_the_alert(tmp_path):
    ops = OpsEnv(tmp_path)
    ops.git_repo(ops.repo)
    (ops.state / "lane-common-rules.md").write_text("## Common rules\n")
    for sub in ("done", "failed", "held", "inflight"):
        (ops.sq / sub).mkdir(exist_ok=True)
    item = ops.sq / "inflight" / "R1"
    item.mkdir()
    name = "20261230-1200-G7-D3-p1-sample"
    (item / f"{name}.ship").write_text(f"branch=lane/q-{name}\nname={name}\n")
    (ops.logs / "ship-R1.out").write_text("SHIPPED batch/R1 12:00\nDONE\n")
    (ops.logs / "ship-R1.log").write_text(
        "Module waiting for rule change: 1 job(s) in a run; rollout held, at most 45 min\n"
        "ALERT rule-change: 1 job(s) still in a run after 45 min; rollout goes on\n")
    result = ops.source("ship-runner.sh", "finish_batch R1")
    assert result.returncode == 0, result.stderr
    assert "WAIT rule-change batch/R1: 1 job(s) in a run; rollout held, at most 45 min" in result.stdout
    assert "ALERT rule-change batch/R1: 1 job(s) still in a run after 45 min; rollout goes on" in result.stdout
