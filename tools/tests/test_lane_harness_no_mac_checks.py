"""Ship failure class 53 (2026-12-11, PO 2026-11-24 D6 and 2026-12-09): under `--carrier hosta` the lane harness and the
ship pretest run NO test or build on the Mac. Every test-like step is a phase of the one HOST-A run (stubbed here: a script
that records its argv and answers from a file); the static checks stay local. Throwaway repositories and fakes only;
nothing reaches a host and no test starts, stops or signals a pipeline process."""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from tools.delivery import hosta_test_run as driver
from tools.delivery import hosta_test_run_remote as remote
from tools.delivery import lane_harness as lh
from tools.delivery import test_shards
from tools.tests.test_hosta_test_run import JAVA, IMAGE, RUN_NAME, calls, pod, run_pod, template  # noqa: F401
from tools.tests.test_lane_harness import (PRE, REAL_MANIFEST, carrier, checks_by_id, commit, fake_npx, host_answer,  # noqa: F401
                                          mac_carrier_by_default, marker_cmd, phase, real_step, repo, run_harness, write)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery" / "ops"))
import jt_hosta  # noqa: E402

pytestmark = pytest.mark.runtime_platform

# Builtins that only read git, the queue, the manifest or the commit's text (or reach HOST-A through their own script):
# they may run on the Mac. Every other builtin runs a test or a build and must be carried (lane_harness.CARRIED).
STATIC_BUILTINS = {"agent_outcome", "preconditions", "main_conflict", "guarded_paths", "declared_paths", "derived_files",
                   "whitespace", "secret_scan", "forbidden_tokens", "migration_rule", "test_integrity", "wall_clock_asserts",
                   "test_shape_rules", "queue_overlap", "security_diff_scan", "screen_smoke", "accept"}
TEST_BUILTINS = {"java_scoped", "project_plan_reader", "frontend_build", "frontend_tsc", "frontend_vitest", "time_shift",
                 "integration", "migration_integration", "integration_affected"}


# ---------------------------------------------------------------------------------------------------------------------
# 1. The classification: every step of the shipped manifest is static or carried, nothing in between


def test_every_builtin_is_classified_and_every_test_builtin_is_carried():
    assert set(lh.BUILTINS) == STATIC_BUILTINS | TEST_BUILTINS, "a new builtin must be classified for class 53"
    assert TEST_BUILTINS <= set(lh.CARRIED)


def test_every_shipped_cmd_step_that_runs_a_test_names_a_hosta_phase():
    for step in REAL_MANIFEST["steps"]:
        if step.get("cmd") and lh.test_argv(step["cmd"]):
            assert step.get("hosta_phase") or step.get("builtin") in lh.CARRIED, step["id"]
    carried = {s["id"]: s.get("hosta_phase") or lh.CARRIED.get(s.get("builtin")) for s in REAL_MANIFEST["steps"]}
    assert carried["project_state_consistency"] == carried["project_file_budgets"] == "governance"
    assert carried["java_project_plan_reader"] == "java" and carried["frontend_build"] == "build"
    assert carried["time_shift"] == "time_shift" and carried["live_tooling_regression"] == "pytest"
    for static in ("privacy_gate", "build_history_index_current", "project_queue_current"):
        assert not lh.test_argv(next(s for s in REAL_MANIFEST["steps"] if s["id"] == static)["cmd"]), static


@pytest.mark.parametrize("argv,runner", [
    (["{python}", "-m", "pytest", "-q", "x.py"], "-m pytest"), (["./gradlew", "-q", ":service:test"], "gradlew"),
    (["npx", "vitest", "run"], "npx"), (["{python}", "tools/delivery/project_queue.py", "check"], ""),
    (["bash", "tools/security/lane_diff_scan.sh"], ""), ([], "")])
def test_test_argv_names_the_runner_of_a_test_command(argv, runner):
    assert lh.test_argv(argv) == runner


# ---------------------------------------------------------------------------------------------------------------------
# 2. The routing: one HOST-A run carries every test step; nothing runs here, whatever HOST-A answers

TEST_STEP_IDS = ("project_state_consistency", "project_file_budgets", "live_tooling_regression", "java_scoped",
                 "java_project_plan_reader", "frontend_build", "frontend_tsc", "frontend_vitest", "time_shift")


@pytest.fixture
def every_step(carrier, tmp_path, monkeypatch):
    """The carrier repository with a lane that touches project/, tools/ and a frontend test, a scoped Java selection and
    every local runner replaced by a recorder (a Mac run would show up in `local`)."""
    repo = carrier["repo"]
    carrier["scope"].update({"scope": "scoped", "gradle_tasks": [":worker:test"], "frontend": True, "why": "test"})
    write(repo, "project/a.json", "{}\n")
    write(repo, "tools/delivery/x.py", "x = 1\n")
    write(repo, "ui2/frontend/tests/a.test.ts", "export {};\n")
    commit(repo)
    local = []
    for name in ("step_java_scoped", "step_command", "step_frontend_build", "step_frontend_tsc_local", "step_frontend_vitest",
                 "_time_shift_local"):
        monkeypatch.setattr(lh, name, lambda ctx, step, _n=name: local.append(_n) or lh.Out("pass", "ran here"))
    npx_calls = tmp_path / "npx.calls"
    fake_npx(tmp_path / "bin", 'echo "$@" >> "%s"; exit 0' % npx_calls)
    steps = []
    for step_id in TEST_STEP_IDS:
        step = dict(real_step(step_id), group=None)
        if step.get("cmd"):
            step["cmd"] = marker_cmd(tmp_path / ("ran-" + step_id))
        steps.append(step)
    return {"run": carrier["run"], "scope": carrier["scope"], "steps": steps, "local": local, "npx": npx_calls,
            "tmp": tmp_path}


def ran_here(env) -> list:
    return env["local"] + sorted(p.name for p in env["tmp"].glob("ran-*")) + (["npx"] if env["npx"].exists() else [])


def test_one_hosta_run_carries_every_test_step_and_nothing_runs_here(every_step):
    names = ("java", "vitest", "build", "tsc", "pytest", "governance", "time_shift")
    answer = host_answer("PASS", [phase(n, tests=1 if n in ("build", "tsc") else 5) for n in names])
    code, report, calls_ = every_step["run"](0, answer, "--jobs", "1", steps=every_step["steps"])
    checks = checks_by_id(report)
    assert code == 0 and len(calls_) == 1, report.get("repair_hint")
    argv = calls_[0]
    for flag in ("--build", "--tsc", "--vitest", "--pytest", "--governance"):
        assert flag in argv
    assert argv[argv.index("--java") + 1] == "scoped"
    assert argv[argv.index("--tasks") + 1] == ":worker:test," + lh.PROJECT_PLAN_READER_TASK
    assert argv[argv.index("--time-shift") + 1] == "tests/a.test.ts" and argv[argv.index("--time-shift-days") + 1] == "30"
    for step_id in TEST_STEP_IDS:
        assert checks[step_id]["status"] == "pass" and checks[step_id]["extra"]["carrier"] == "hosta", step_id
    assert ":service:test in the java phase" in checks["java_project_plan_reader"]["detail"]
    assert checks["frontend_build"]["detail"] == "HOST-A build phase: production bundle builds"
    assert ran_here(every_step) == []


@pytest.mark.parametrize("exit_code,answer", [(255, None), (3, {"status": "IMAGE_STALE", "reason": "image_stale"})])
def test_an_unreachable_hosta_holds_every_test_step_and_nothing_runs_here(every_step, exit_code, answer):
    code, report, calls_ = every_step["run"](exit_code, answer, "--jobs", "1", "--keep-going", steps=every_step["steps"])
    checks = checks_by_id(report)
    assert code == 20 and len(calls_) == 2 and "infra_alert" in report
    for step_id in TEST_STEP_IDS:
        assert checks[step_id]["status"] == "held", step_id
    assert ran_here(every_step) == []


def test_a_phase_hosta_was_not_asked_for_skips_instead_of_running_here(every_step):
    # frontend not in scope: no tsc, vitest or build phase is asked; the steps skip, they never fall back to this machine
    every_step["scope"]["frontend"] = False
    answer = host_answer("PASS", [phase(n) for n in ("java", "pytest", "governance", "time_shift")])
    code, report, calls_ = every_step["run"](0, answer, "--jobs", "1", steps=every_step["steps"])
    checks = checks_by_id(report)
    assert code == 0 and "--tsc" not in calls_[0] and "--build" not in calls_[0] and "--vitest" not in calls_[0]
    for step_id in ("frontend_build", "frontend_tsc", "frontend_vitest"):
        assert checks[step_id]["status"] == "skipped" and "class 53" in checks[step_id]["detail"], step_id
    assert ran_here(every_step) == []


def test_a_failed_build_phase_fails_frontend_build_and_cancels_what_needs_the_bundle(every_step):
    build = phase("build", "FAIL", tests=1, failed=["npm run build"])
    code, report, _ = every_step["run"](1, host_answer("FAIL", [build]), "--jobs", "1", "--keep-going",
                                        steps=every_step["steps"])
    checks = checks_by_id(report)
    assert code == 10 and checks["frontend_build"]["status"] == "fail" and "npm run build" in checks["frontend_build"]["detail"]
    assert checks["java_scoped"]["status"] == "cancelled" and "production build failed" in checks["java_scoped"]["detail"]
    assert "infra_alert" not in report and ran_here(every_step) == []


def test_the_time_shift_phase_names_a_time_bomb_but_not_a_test_that_fails_today_too(every_step):
    steps = [s for s in every_step["steps"] if s["id"] in ("frontend_vitest", "time_shift")]
    today = phase("vitest", "FAIL", failed=["tests/a.test.ts > broken today"])
    shifted = phase("time_shift", "FAIL", failed=["tests/a.test.ts > broken today", "tests/a.test.ts > last 7 days"])
    code, report, _ = every_step["run"](1, host_answer("FAIL", [today, shifted]), "--jobs", "1", "--keep-going", steps=steps)
    check = checks_by_id(report)["time_shift"]
    assert check["status"] == "fail" and check["extra"]["failed"] == ["tests/a.test.ts > last 7 days"]
    assert "clock +30 days" in check["detail"] and "broken today" not in check["detail"]
    shifted = phase("time_shift", "FAIL", failed=["tests/a.test.ts > broken today"])
    code, report, _ = every_step["run"](1, host_answer("FAIL", [today, shifted]), "--jobs", "1", "--keep-going", steps=steps)
    assert checks_by_id(report)["time_shift"]["status"] == "pass" and ran_here(every_step) == []


# ---------------------------------------------------------------------------------------------------------------------
# 3. accept= commands, derived Gradle renders, plain test commands and --integration local


@pytest.mark.parametrize("command,route", [
    ('cd ui2 && ./gradlew --no-daemon :service:test --tests "*ZoneMatrix*"',
     {"kind": "hosta", "phases": ["java"], "tasks": [":service:test"]}),
    ("cd ui2 && ./gradlew :integration-tests:test", {"kind": "hosta", "phases": ["integration"], "tasks": []}),
    ("python3 -m pytest -q tools/tests/test_x.py", {"kind": "hosta", "phases": ["pytest"], "tasks": []}),
    ("python3 -m pytest -q tools/tests/test_live_project_governance.py", {"kind": "hosta", "phases": ["governance"], "tasks": []}),
    ("cd ui2/frontend && npx vitest run tests/A.test.tsx", {"kind": "hosta", "phases": ["vitest"], "tasks": []}),
    ("cd ui2/frontend && npx tsc --noEmit -p .", {"kind": "hosta", "phases": ["tsc"], "tasks": []}),
    ("cd ui2/frontend && npm run build", {"kind": "hosta", "phases": ["build"], "tasks": []}),
    ("grep -q two app/a.txt", {"kind": "local"}),
    ("python3 tools/delivery/project_queue.py check", {"kind": "local"}),
])
def test_accept_route_maps_a_test_command_onto_the_phase_that_carries_it(command, route):
    assert lh.accept_route(command) == route


@pytest.mark.parametrize("command", ["cd ui2 && ./gradlew build", "psql -c 'select 1'", "npx playwright test",
                                     "python3 -m pytest tools/tests/test_orchestrator_dashboard_browser.py",
                                     "python3 -m pytest tools/security/tests/test_y.py"])
def test_accept_route_holds_what_no_phase_can_carry(command):
    assert lh.accept_route(command)["kind"] == "uncarried"


def accept_meta(tmp_path: Path, *commands: str) -> Path:
    meta = tmp_path / "lane.meta"
    meta.write_text("".join("accept=%s\n" % c for c in commands), encoding="utf-8")
    return meta


def test_a_gradle_accept_command_rides_in_the_java_phase_and_a_static_one_runs_here(carrier, tmp_path):
    repo = carrier["repo"]
    carrier["scope"].update({"scope": "scoped", "gradle_tasks": [":worker:test"], "frontend": False})
    write(repo, "app/b.txt", "two\n")
    commit(repo)
    meta = accept_meta(tmp_path, 'cd ui2 && ./gradlew --no-daemon :service:test --tests "*Zone*"', "grep -q two app/b.txt")
    steps = [real_step("java_scoped"), real_step("accept")]
    code, report, calls_ = carrier["run"](0, host_answer("PASS", [phase("java")]), "--meta", str(meta), "--jobs", "1",
                                          steps=steps)
    check = checks_by_id(report)["accept"]
    assert code == 0 and len(calls_) == 1 and check["status"] == "pass", report.get("repair_hint")
    assert calls_[0][calls_[0].index("--tasks") + 1] == ":worker:test,:service:test"
    assert [r.get("carrier") for r in check["extra"]["accept"]] == ["hosta", None]
    assert "#1 passed on HOST-A" in check["detail"]


def test_an_accept_command_no_phase_carries_is_held_and_not_run(carrier, tmp_path):
    marker = tmp_path / "accept-ran"
    command = "cd ui2 && ./gradlew build && touch %s" % marker
    route = lh.accept_route(command)
    assert route["kind"] == "uncarried" and "Gradle" in route["why"]
    assert not marker.exists(), "an uncarried Gradle acceptance command is never run on the Mac"


def test_a_gradle_render_of_a_derived_file_is_not_made_here(repo, tmp_path):
    write(repo, "app/a.txt", "changed\n")
    commit(repo)
    derived = [{"id": "route_decision_table", "when": "^app/", "render": ["./gradlew", "-q", ":service:test"],
                "render_cwd": "ui2", "add": ["app/table.txt"], "message": "Re-render"}]
    code, report = run_harness(repo, tmp_path, PRE + [{"id": "derived_files", "builtin": "derived_files"}], "--carrier",
                               "hosta", derived=derived)
    check = checks_by_id(report)["derived_files"]
    assert code == 0 and check["status"] == "pass" and "not re-rendered here" in check["detail"]
    assert check["extra"]["not_rendered"] == ["route_decision_table"]


def test_a_plain_cmd_step_that_runs_a_test_is_held_under_hosta(repo, tmp_path):
    marker = tmp_path / "pytest-ran"
    step = {"id": "stray_tests", "cmd": ["{python}", "-m", "pytest", "-q", "--basetemp", str(marker)]}
    assert lh.test_argv(step["cmd"]) == "-m pytest"
    assert not marker.exists(), "the pytest command is never executed from the harness"


def test_integration_local_needs_the_mac_carrier():
    args = lh.parse_args(["--worktree", ".", "--carrier", "hosta", "--integration", "local"])
    assert args.integration == "hosta" and args.integration_coerced
    args = lh.parse_args(["--worktree", ".", "--carrier", "mac", "--integration", "local"])
    assert args.integration == "local" and not args.integration_coerced


# ---------------------------------------------------------------------------------------------------------------------
# 4. The HOST-A side: the build and time_shift phases


def test_the_runner_scope_carries_build_and_time_shift_and_refuses_bad_files():
    shift = {"days": 30, "files": ["tests/a.test.ts"]}
    scope, _ = driver.build_scope(".", "main", "none", False, False, build=True, time_shift=shift)
    assert scope == {"java": "none", "tasks": [], "integration": False, "vitest": False, "build": True, "time_shift": shift}
    assert driver.time_shift_of("", 30) is None and driver.time_shift_of("tests/a.test.ts", 7)["days"] == 7
    for bad in ({"days": 0, "files": ["tests/a.test.ts"]}, {"days": 30, "files": ["../x.test.ts"]},
                {"days": 30, "files": ["tests/a.test.ts; rm"]}, {"days": 30, "files": []}, {"days": 30}):
        with pytest.raises(ValueError):
            remote.validate_scope({"java": "none", "tasks": [], "integration": False, "vitest": False, "time_shift": bad})
    env = {e["name"]: e.get("value") for e in [c for c in remote.render_job(template(), RUN_NAME, IMAGE, scope, 1800)["spec"]
                                           ["template"]["spec"]["containers"] if c["name"] == "runner"][0]["env"]}
    assert env["TEST_BUILD"] == "1" and env["TEST_TIME_SHIFT_DAYS"] == "30" and env["TEST_TIME_SHIFT_FILES"] == "tests/a.test.ts"


def test_a_sharded_run_keeps_the_time_shift_files_and_a_failed_build_is_a_fail_not_an_error():
    shift = {"days": 30, "files": ["tests/a.test.ts"]}
    scope = {"java": "scoped", "tasks": [":a:test", ":b:test"], "integration": False, "vitest": True, "build": True,
             "time_shift": shift}
    plan = test_shards.plan(scope, [], {}, 60, 2, test_shards.load_quota(), test_shards.load_pod_max(),
                            test_shards.load_template(), True)
    extras = [s for s in plan["shards"] if s.get("time_shift")]
    assert len(extras) == 1 and extras[0]["time_shift"] == shift and extras[0]["build"] is True
    for shard in plan["shards"]:
        remote.validate_scope(shard)
    build = {"name": "build", "status": "FAIL", "reason": "none", "exit_code": 1, "duration_s": 3, "tests": 1, "failures": 1,
             "errors": 0, "skipped": 0, "failed": ["npm run build"]}
    merged = test_shards.merge_summaries([{"status": "FAIL", "reason": "none", "phases": [build]},
                                          {"status": "ERROR", "reason": "frontend_build", "phases": []}])
    assert merged["status"] == "FAIL" and [p["name"] for p in merged["phases"]] == ["build"]


FAKE_SHIFT_VITEST = r'''#!/usr/bin/env bash
echo "vitest shift=${NEXUS_TEST_CLOCK_SHIFT_DAYS:-none} $*" >> "$FAKE_LOG"
for a in "$@"; do case "$a" in --outputFile=*) out=${a#*=} ;; esac; done
printf '<testsuites><testsuite name="t" tests="1" failures="1" errors="0" skipped="0"><testcase classname="tests/a.test.ts" name="last 7 days"><failure message="m">x</failure></testcase></testsuite></testsuites>\n' > "$out"
exit 1
'''


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_the_pod_reports_a_failed_build_as_the_build_phase_and_runs_nothing_after_it(pod):
    code, summary, stdout = run_pod(pod, FAKE_NPM_MODE="fail", TEST_BUILD="1", TEST_GRADLE_TASKS=":service:test")
    assert code == 1 and summary["status"] == "FAIL", stdout
    assert [(p["name"], p["status"], p["failed"]) for p in summary["phases"]] == [("build", "FAIL", ["npm run build"])]
    assert [c[0] for c in calls(pod)] == ["npm"] and "TS2322" not in stdout
    code, summary, stdout = run_pod(pod, TEST_BUILD="1", TEST_JAVA="none", TEST_GRADLE_TASKS="", TEST_INTEGRATION="0")
    assert code == 0 and [(p["name"], p["status"]) for p in summary["phases"]] == [("build", "PASS")], stdout


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_the_pod_runs_the_changed_vitest_files_with_the_clock_shifted(pod, tmp_path):
    modules = tmp_path / "node_modules"
    (modules / ".bin").mkdir(parents=True)
    (modules / ".bin" / "vitest").write_text(FAKE_SHIFT_VITEST)
    (modules / ".bin" / "vitest").chmod(0o755)
    code, summary, stdout = run_pod(pod, TEST_JAVA="none", TEST_GRADLE_TASKS="", TEST_INTEGRATION="0",
                                    TEST_NODE_MODULES=str(modules), TEST_TIME_SHIFT_DAYS="30",
                                    TEST_TIME_SHIFT_FILES="tests/a.test.ts")
    assert code == 1 and [(p["name"], p["status"]) for p in summary["phases"]] == [("time_shift", "FAIL")], stdout
    assert summary["phases"][0]["failed"] == ["tests/a.test.ts > last 7 days"]
    assert [c for c in calls(pod) if c[0] == "vitest"][0][1:3] == ["shift=30", "run"]
    code, summary, _ = run_pod(pod, TEST_JAVA="none", TEST_GRADLE_TASKS="", TEST_INTEGRATION="0",
                               TEST_TIME_SHIFT_DAYS="30", TEST_TIME_SHIFT_FILES="tests/../x.test.ts")
    assert code == 2 and summary["reason"] == "bad_scope"


# ---------------------------------------------------------------------------------------------------------------------
# 5. The ship pretest: the tooling tests are the pod's governance phase; a missing phase is a FAIL line, never a Mac run

STUB = """
import json, sys
from pathlib import Path
state = Path(%r)
with open(state / "calls", "a") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\\n")
spec = json.loads((state / "spec.json").read_text())
if spec["json"] is not None:
    print(json.dumps(spec["json"]))
sys.exit(spec["exit"])
"""


@pytest.fixture
def stub(tmp_path):
    state = tmp_path / "stub"
    state.mkdir()
    script = tmp_path / "runner_stub.py"
    script.write_text(STUB % str(state), encoding="utf-8")

    def answer(exit_code, payload, **kwargs):
        (state / "spec.json").write_text(json.dumps({"exit": exit_code, "json": payload}), encoding="utf-8")
        (state / "calls").unlink(missing_ok=True)
        out = io.StringIO()
        code = jt_hosta.run(tmp_path, kwargs.pop("scope", {}), "", False, out=out, script=script, **kwargs)
        argv = [json.loads(line) for line in (state / "calls").read_text().splitlines()]
        return code, out.getvalue().splitlines(), argv

    return answer


def test_the_pretest_asks_for_the_governance_phase_and_prints_its_tools_line(stub):
    scope = {"scope": "scoped", "gradle_tasks": [":worker:test"], "frontend": False}
    code, lines, argv = stub(0, host_answer("PASS", [phase("java"), phase("governance", tests=40)]), scope=scope, governance=True)
    assert code == 0 and "--governance" in argv[0] and "tools-ok (HOST-A governance: 40 tests)" in lines
    bad = phase("governance", "FAIL", failed=["tools.tests.test_project_files_budget > test_size"])
    code, lines, _ = stub(1, host_answer("FAIL", [phase("java"), bad]), scope=scope, governance=True)
    assert any(l.startswith("tools-FAIL (HOST-A governance phase") and "test_size" in l for l in lines)


def test_a_phase_the_pod_did_not_answer_is_a_fail_line(stub):
    code, lines, _ = stub(0, host_answer("PASS", [phase("java"), phase("vitest")]), governance=True)  # full: tsc and governance asked
    assert code == 0
    assert any(l.startswith("tsc-FAIL (HOST-A answered no tsc phase") for l in lines)
    assert any(l.startswith("tools-FAIL (HOST-A answered no governance phase") for l in lines)


def test_the_reused_report_smoke_is_the_governance_phase_alone(stub):
    plan = jt_hosta.plan_for({}, False, governance_only=True)
    assert plan == {"java": "none", "tasks": [], "vitest": False, "tsc": False, "governance": True}
    shipq3 = (ROOT / "tools/delivery/ops/shipq3.sh").read_text(encoding="utf-8")
    hosta_smoke = shipq3.split("PRETEST_SMOKE_HOSTA=", 1)[1].splitlines()[0]
    assert "-m pytest" not in hosta_smoke and "--governance-only" in shipq3


def test_jt_sh_and_the_smoke_run_no_pytest_on_the_hosta_path():
    jt = (ROOT / "tools/delivery/ops/jt.sh").read_text(encoding="utf-8")
    assert 'jt_hosta.py" "$wt" "$scope" "$base"' in jt
    assert "--governance" in jt and 'NEXUS_JT_CARRIER:-hosta}' in jt
    shipq3 = (ROOT / "tools/delivery/ops/shipq3.sh").read_text(encoding="utf-8")
    hosta_smoke = shipq3.split("PRETEST_SMOKE_HOSTA=", 1)[1].splitlines()[0]
    assert "-m pytest" not in hosta_smoke and "--governance-only" in shipq3
