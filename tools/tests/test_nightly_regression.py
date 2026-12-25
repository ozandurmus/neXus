"""Nightly full regression (G2818): the parallel jobs together hold every test and no test is in two of them, every
part has a verdict, and a scheduled run that did not succeed is said once a day.

Offline: the workflow file, the repository's test sources, and pure functions of tools/delivery/nightly_regression.py
and tools/delivery/ops/nightly_ci_alert.py (GitHub is a fake `gh`).
"""
import datetime as dt
import json
from pathlib import Path
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
sys.path.insert(0, str(ROOT / "tools" / "delivery" / "ops"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import nightly_ci_alert as alert  # noqa: E402
import nightly_regression as nightly  # noqa: E402
import standalone_orchestrate  # noqa: E402
from delivery_ops_support import OPS, OpsEnv  # noqa: E402

JOBS = yaml.safe_load((ROOT / ".github/workflows/validation.yml").read_text(encoding="utf-8"))["jobs"]
PART_JOBS = list(nightly.PARTS)


def runs_on_the_nightly(job: dict) -> bool:
    return "'schedule'" in job.get("if", "")


def commands(job_id: str) -> str:
    return "\n".join(step.get("run", "") for step in JOBS[job_id]["steps"])


def shards(job_id: str) -> list:
    return JOBS[job_id]["strategy"]["matrix"]["shard"]


# ---- the workflow ----------------------------------------------------------------------------------------------------

def test_the_nightly_runs_exactly_the_parts_and_their_verdict():
    assert {j for j, job in JOBS.items() if runs_on_the_nightly(job)} == {*PART_JOBS, "full-regression"}
    for job_id in PART_JOBS:
        assert JOBS[job_id]["timeout-minutes"] == 40, job_id
        assert "needs" not in JOBS[job_id], job_id
    for job_id in ("nightly-java-unit", "nightly-integration", "nightly-vitest"):
        assert JOBS[job_id]["strategy"]["fail-fast"] is False, "one failed shard must not cancel the others"
    # The pull-request integration job would run the same suite a second time on a manual dispatch.
    assert JOBS["integration"]["if"] == "github.event_name == 'pull_request'"


def test_the_verdict_job_always_runs_and_waits_for_every_part():
    job = JOBS["full-regression"]
    assert job["needs"] == PART_JOBS
    assert job["if"].startswith("always() && ")
    step = next(s for s in job["steps"] if "nightly_regression.py result" in s.get("run", ""))
    assert step["env"]["NEEDS"] == "${{ toJSON(needs) }}"
    assert "continue-on-error" not in step


def test_each_kind_of_test_command_is_in_one_job_only():
    nightly_jobs = [*PART_JOBS, "full-regression"]
    for fragment, owner in (
            ("python -m pytest -q -n auto --dist worksteal", "nightly-scripts"),
            ("repository_privacy_check.py", "nightly-scripts"),
            ("tools/delivery/project_queue.py check", "nightly-scripts"),
            ("npx tsc --noEmit -p .", "nightly-frontend-check"),
            ("npx vitest run", "nightly-vitest"),
            ("nightly_regression.py java", "nightly-java-unit"),
            (":integration-tests:test", "nightly-integration")):
        assert [j for j in nightly_jobs if fragment in commands(j)] == [owner], fragment


def test_a_failed_shard_selection_never_becomes_an_empty_or_unfiltered_gradle_run():
    java, integration = commands("nightly-java-unit"), commands("nightly-integration")
    assert 'test -n "$tasks"' in java and "nightly_regression.py java ${{ matrix.shard }})" in java
    assert 'test -n "$args"' in integration and "set -f" in integration


# ---- completeness: union of the shards = everything, and disjoint --------------------------------------------------

def test_java_shards_hold_every_module_once():
    assert shards("nightly-java-unit") == list(nightly.JAVA_SHARDS)
    tasks = [t for shard in shards("nightly-java-unit") for t in nightly.java_tasks(shard)]
    assert len(tasks) == len(set(tasks)), "a module is in two shards"
    modules = set(nightly.modules())
    build_dirs = {p.parent.name for p in (ROOT / "ui2").glob("*/build.gradle.kts")}
    assert build_dirs <= modules, "a module directory settings.gradle.kts does not include"
    # What the former single command `unitTest architectureTest` ran: every module except the integration tests (their
    # own jobs) and the worker aggregate (disabled unless named).
    assert set(tasks) == {":%s:%s" % (m, "architectureTest" if m == "architecture-tests" else "unitTest")
                          for m in modules - {"integration-tests", "worker"}}


def test_every_java_test_source_belongs_to_a_job():
    covered = {t.split(":")[1] for shard in nightly.JAVA_SHARDS for t in nightly.java_tasks(shard)}
    owners = {p.relative_to(ROOT / "ui2").parts[0] for p in (ROOT / "ui2").glob("*/src/test/java/**/*.java")}
    assert owners - covered == {"integration-tests", "worker"}
    # ui2/worker compiles nothing itself: its remaining test sources are compiled, and run, by a worker-* module.
    builds = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "ui2").glob("worker-*/build.gradle.kts"))
    for source in (ROOT / "ui2/worker/src/test/java").rglob("*Test.java"):
        assert source.name in builds, "no worker-* module runs %s" % source.name


def test_integration_shards_hold_every_class_once():
    count = len(shards("nightly-integration"))
    assert shards("nightly-integration") == list(range(1, count + 1))
    assert "integration ${{ matrix.shard }}/${{ strategy.job-total }}" in commands("nightly-integration")
    parts = [nightly.integration_shard(i, count) for i in range(1, count + 1)]
    union = [name for part in parts for name in part]
    base = ROOT / nightly.INTEGRATION_SOURCES
    everything = {".".join(p.relative_to(base).with_suffix("").parts) for p in base.rglob("*.java")}
    assert len(union) == len(set(union)), "a class is in two shards"
    assert set(union) == everything and all(parts)
    for index in range(1, count + 1):
        selected = [a for a in nightly.integration_args(index, count) if a != "--tests" and not a.endswith("$*")]
        assert selected == parts[index - 1]


def test_no_integration_test_sits_outside_the_java_sources():
    others = [p for p in (ROOT / "ui2/integration-tests/src/test").rglob("*")
              if p.suffix in (".kt", ".groovy", ".scala")]
    assert others == []


def test_vitest_shards_are_numbered_so_vitest_splits_every_file_once():
    values = shards("nightly-vitest")
    assert values == list(range(1, len(values) + 1))
    assert "npx vitest run --shard=${{ matrix.shard }}/${{ strategy.job-total }}" in commands("nightly-vitest")


# ---- the verdict -----------------------------------------------------------------------------------------------------

def needs(**over) -> str:
    result = {job: {"result": "success"} for job in PART_JOBS}
    for job, value in over.items():
        result[job.replace("_", "-")] = {"result": value}
    return json.dumps(result)


def test_all_parts_passed():
    lines, ok = nightly.verdict(needs())
    assert ok and len(lines) == len(PART_JOBS) and all(line.endswith(": passed") for line in lines)


@pytest.mark.parametrize("result,state", [("failure", "failed"), ("cancelled", "not finished"),
                                          ("skipped", "not finished")])
def test_a_part_that_did_not_pass_is_named_and_fails_the_run(result, state):
    lines, ok = nightly.verdict(needs(nightly_vitest=result))
    assert not ok and "frontend unit tests (vitest): " + state in lines


@pytest.mark.parametrize("text", ["", "not json", "[]", "{}"])
def test_an_unreadable_result_is_never_a_pass(text):
    lines, ok = nightly.verdict(text)
    assert not ok and all(line.endswith(": not finished") for line in lines)


def test_the_verdict_is_written_to_the_step_summary(tmp_path, monkeypatch, capsys):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("NEEDS", needs(nightly_integration="failure"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert nightly.main(["result"]) == 1
    assert "integration tests (PostgreSQL 16): failed" in summary.read_text()
    assert "integration tests (PostgreSQL 16): failed" in capsys.readouterr().out


def test_the_parts_never_gate_a_ship():
    for name in ("full-regression", "nightly-scripts", "nightly-java-unit (rest)", "nightly-vitest (2)"):
        assert standalone_orchestrate._is_post_merge_check(name), name
    for name in ("validate", "integration", None):
        assert not standalone_orchestrate._is_post_merge_check(name), name


# ---- the once-a-day alert --------------------------------------------------------------------------------------------

NOW = dt.datetime(2026, 12, 25, 12, 30, tzinfo=dt.timezone(dt.timedelta(hours=3)))


def run_entry(conclusion="success", status="completed", created="2026-12-25T06:42:13Z"):
    return {"databaseId": 42, "status": status, "conclusion": conclusion, "createdAt": created, "headSha": "a" * 40}


def judge(runs):
    return alert.judge(runs, NOW.astimezone(dt.timezone.utc))


def test_judge_the_latest_scheduled_run():
    assert judge([run_entry()]) == ""
    for conclusion in ("failure", "cancelled", "timed_out", "startup_failure"):
        line = judge([run_entry(conclusion)])
        assert line.startswith("ALERT NIGHTLY-CI ") and conclusion in line and "run 42 of aaaaaaaa" in line
    assert judge([run_entry("", "in_progress")]) is None
    assert judge([]).startswith("ALERT NIGHTLY-CI no scheduled")
    assert "no scheduled validation run for" in judge([run_entry(created="2026-12-20T06:00:00Z")])


@pytest.fixture
def ops(tmp_path):
    e = OpsEnv(tmp_path)
    e.git_repo(e.repo)
    return e


def fake_gh(ops, monkeypatch, body: str):
    ops.fake("gh", 'echo x >> "%s"\n%s' % (ops.tmp / "gh.calls", body))
    monkeypatch.setenv("PATH", ops.env["PATH"])


def calls(ops) -> int:
    path = ops.tmp / "gh.calls"
    return len(path.read_text().splitlines()) if path.exists() else 0


def recent(conclusion, status="completed") -> str:
    created = (NOW - dt.timedelta(hours=3)).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return "echo '%s'" % json.dumps([run_entry(conclusion, status, created)])


def test_one_alert_line_per_day(ops, monkeypatch):
    fake_gh(ops, monkeypatch, recent("cancelled"))
    assert alert.check(ops.state, ops.repo, "12:00", NOW).startswith("ALERT NIGHTLY-CI not green")
    assert alert.check(ops.state, ops.repo, "12:00", NOW) == ""
    assert calls(ops) == 1


def test_nothing_is_asked_before_the_time_or_when_off(ops, monkeypatch):
    fake_gh(ops, monkeypatch, recent("failure"))
    assert alert.check(ops.state, ops.repo, "13:00", NOW) == ""
    assert alert.check(ops.state, ops.repo, "off", NOW) == ""
    assert calls(ops) == 0


def test_a_green_run_is_silent_and_an_unreadable_one_is_not(ops, monkeypatch):
    fake_gh(ops, monkeypatch, recent("success"))
    assert alert.check(ops.state, ops.repo, "12:00", NOW) == ""
    for name in ("nightly-ci.last", "nightly-ci.tried"):
        (ops.state / "counters" / name).unlink()
    fake_gh(ops, monkeypatch, "exit 1")
    assert alert.check(ops.state, ops.repo, "12:00", NOW).startswith("ALERT NIGHTLY-CI unreadable")


def test_a_running_run_is_asked_again_but_not_every_minute(ops, monkeypatch):
    fake_gh(ops, monkeypatch, recent("", "in_progress"))
    assert alert.check(ops.state, ops.repo, "12:00", NOW) == ""
    assert alert.check(ops.state, ops.repo, "12:00", NOW) == ""
    assert calls(ops) == 1
    assert not (ops.state / "counters" / "nightly-ci.last").exists()


def test_the_ship_runner_logs_the_line_even_while_paused(ops):
    created = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ops.fake("gh", "echo '%s'" % json.dumps([run_entry("failure", created=created)]))
    (ops.sq / "PAUSED").write_text("")
    r = ops.source("ship-runner.sh", "ship_housekeeping", extra_env={"NEXUS_NIGHTLY_CI_CHECK_AT": "00:00"})
    assert r.returncode == 0, r.stderr
    assert r.stdout.count("ALERT NIGHTLY-CI not green") == 1
    assert "ALERT NIGHTLY-CI" in (OPS / "ayyas-waiter.sh").read_text(encoding="utf-8")
