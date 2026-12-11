"""Failure class 21 for the ship pretest (G1611, batch D20261202-13 ran its Java pretest on the Mac for 75 minutes beside
eight lanes): jt.sh sends the Java and vitest run to the HOST-A test pod (jt_hosta.py, the lane harness's carrier) and
falls back to the Mac only when HOST-A cannot be reached, one Gradle at a time; the ship log records carrier and duration;
a Mac Gradle death is never a test failure. The HOST-A runner is a stub answering from a sequence."""
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OPS, OpsEnv  # noqa: E402
from test_delivery_ops_jt import jt_worktree  # noqa: E402

sys.path.insert(0, str(OPS))
import jt_hosta  # noqa: E402

DAEMON_GONE = "Gradle build daemon disappeared unexpectedly (it may have been killed or may have crashed)"

RUNNER_STUB = """
import json, os, sys
from pathlib import Path
state = Path(os.environ["STUB_STATE"])
with open(state / "calls", "a") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\\n")
with open(state / "origins", "a") as handle:
    handle.write(os.environ.get("NEXUS_TEST_ORIGIN", "-") + "\\n")
seq = json.loads((state / "seq.json").read_text())
step = seq.pop(0) if len(seq) > 1 else seq[0]
(state / "seq.json").write_text(json.dumps(seq))
if step.get("json") is not None:
    print(json.dumps(step["json"]))
sys.exit(step["exit"])
"""


def phase(name, status="PASS", tests=10, failed=(), reason=None, exit_code=None, flaky=()):
    out = {"name": name, "status": status, "reason": reason or ("ok" if status == "PASS" else "tests_failed"),
           "exit_code": exit_code if exit_code is not None else (0 if status == "PASS" else 1), "duration_s": 5,
           "tests": tests, "failures": len(failed) if status == "FAIL" else 0, "errors": 0, "skipped": 0, "failed": list(failed)}
    if flaky:
        out["flaky"] = list(flaky)
    return out


def answer(status, phases, governance=True):
    """A runner answer; the pod's governance phase (asked by jt.sh since PO 2026-12-10) is in it unless a test says otherwise."""
    if governance and not any(p["name"] == "governance" for p in phases):
        phases = list(phases) + [phase("governance", tests=12)]
    return {"status": status, "reason": "ok", "run": "ui2-test-run-0123456789ab", "commit": "c" * 40, "tree": "t" * 40,
            "summary": {"status": status, "reason": "ok", "phases": phases}}


PASS = {"exit": 0, "json": answer("PASS", [phase("java", tests=321), phase("vitest", tests=54)])}
UNREACHABLE = {"exit": 255, "json": None}
EVICTED = {"exit": 2, "json": {"status": "ERROR", "reason": "preempted"}}
SCOPE = json.dumps({"scope": "scoped", "gradle_tasks": [":service:test"], "frontend": True})


@pytest.fixture
def ops(tmp_path):
    env = OpsEnv(tmp_path)
    state = tmp_path / "runner"
    state.mkdir()
    stub = tmp_path / "runner_stub.py"
    stub.write_text(RUNNER_STUB)
    env.env.update({"NEXUS_JT_CARRIER": "hosta", "NEXUS_HOSTA_TEST_RUN": str(stub), "STUB_STATE": str(state)})
    env.runner_state = state
    return env


def runner(ops, *answers):
    (ops.runner_state / "seq.json").write_text(json.dumps(list(answers)))
    (ops.runner_state / "calls").unlink(missing_ok=True)


def runner_calls(ops):
    f = ops.runner_state / "calls"
    return [json.loads(line) for line in f.read_text().splitlines()] if f.exists() else []


def jt(ops, wt, scope=SCOPE, base="refs/shipq/x", extra_env=None):
    r = ops.bash(f'bash "{OPS}/jt.sh" "{wt}" \'{scope}\' {base}', extra_env=extra_env)
    return r.stdout.splitlines(), r.stdout + r.stderr


def carrier_line(lines):
    found = [line for line in lines if line.startswith("PRETEST-CARRIER ")]
    assert found, lines
    return found[-1]


# ---- HOST-A is the default ------------------------------------------------------------------------------------------------

def test_the_pretest_runs_java_and_vitest_on_hosta_and_not_on_the_mac(ops):
    calls = ops.tmp / "gradle.calls"
    wt = jt_worktree(ops, f'echo "$@" >> "{calls}"; exit 0')
    ops.fake("npx", f'echo "npx $@" >> "{ops.tmp}/npx.calls"; exit 0')
    runner(ops, PASS)
    lines, text = jt(ops, wt)
    assert "java tests 321 failures 0" in lines and any(l.startswith("vitest-ok") for l in lines), text
    assert re.fullmatch(r"PRETEST-CARRIER carrier=hosta duration_s=\d+ run=ui2-test-run-0123456789ab", carrier_line(lines))
    assert not calls.exists(), "no Gradle ran on the Mac"
    assert "vitest" not in (ops.tmp / "npx.calls").read_text()      # vitest ran in the pod; only the type check stays here
    assert "tsc-ok" in lines
    call = runner_calls(ops)[0]
    assert call[call.index("--java") + 1] == "scoped" and "--vitest" in call and "--integration" not in call
    assert call[call.index("--tasks") + 1] == ":service:test" and call[call.index("--base") + 1] == "refs/shipq/x"
    # class 52: the ship pretest's Jobs are `pretest` (higher PriorityClass, never held back by the lane pod limit)
    assert (ops.runner_state / "origins").read_text().split() == ["pretest"]


def test_a_scope_that_is_not_scoped_asks_for_the_full_suite():
    assert jt_hosta.plan_for({"scope": "full"}, False) == {"java": "full", "tasks": [], "vitest": True, "tsc": True}
    assert jt_hosta.plan_for({}, False)["java"] == "full"
    assert jt_hosta.plan_for({"scope": "scoped", "gradle_tasks": [":a:test"], "frontend": False}, False) == {
        "java": "scoped", "tasks": [":a:test"], "vitest": False, "tsc": False}


def test_a_project_change_adds_the_service_tests_for_the_plan_reader_test_to_a_scoped_hosta_run(ops):
    wt = jt_worktree(ops, "exit 0")
    ops.git(wt, "update-ref", "refs/shipq/y", "HEAD~0")
    (wt / "project" / "a.json").write_text('{"v": 2}\n')
    ops.git(wt, "commit", "-q", "-am", "project change")
    ops.fake("npx", "exit 0")
    runner(ops, {"exit": 0, "json": answer("PASS", [phase("java")])})
    scope = json.dumps({"scope": "scoped", "gradle_tasks": [":worker:test"], "frontend": False})
    lines, text = jt(ops, wt, scope=scope, base="refs/shipq/y")
    call = runner_calls(ops)[0]
    assert call[call.index("--tasks") + 1] == ":worker:test,:service:test" and "--vitest" not in call
    assert "ppr-ok (HOST-A :service:test)" in lines and "frontend tests skipped (scoped: no frontend change)" in lines


def test_a_test_failure_on_hosta_is_a_failure_with_the_names_and_no_mac_run(ops):
    calls = ops.tmp / "gradle.calls"
    wt = jt_worktree(ops, f'echo "$@" >> "{calls}"; exit 0')
    ops.fake("npx", "exit 0")
    failed = ["com.example.FooTest > rejectsStale()"]
    runner(ops, {"exit": 1, "json": answer("FAIL", [phase("java", "FAIL", tests=50, failed=failed), phase("vitest", "FAIL", failed=["tests/A.test.tsx"])])})
    lines, text = jt(ops, wt)
    assert "java tests 50 failures 1" in lines and any("FooTest > rejectsStale()" in l and l.startswith("FAIL ") for l in lines)
    assert any(l.startswith("vitest-FAIL") and "tests/A.test.tsx" in l for l in lines)
    assert carrier_line(lines).startswith("PRETEST-CARRIER carrier=hosta") and not calls.exists()


# ---- the pod's single re-run of at most two failed Java tests (PO 2026-12-03) ----------------------------------------------

def test_a_test_that_passed_on_the_pods_single_rerun_is_a_pass_with_a_flaky_line_and_a_log_entry(ops):
    calls = ops.tmp / "gradle.calls"
    wt = jt_worktree(ops, f'echo "$@" >> "{calls}"; exit 0')
    ops.fake("npx", "exit 0")
    flaky_log = ops.tmp / "flaky-tests.log"
    names = ["FooTest.rejectsStale (AssertionFailedError)", "BarTest.times (TimeoutException)"]
    runner(ops, {"exit": 0, "json": answer("PASS", [phase("java", tests=50, flaky=names), phase("vitest", tests=54)])})
    lines, text = jt(ops, wt, extra_env={"NEXUS_FLAKY_LOG": str(flaky_log)})
    assert "java tests 50 failures 0" in lines, text
    assert [l for l in lines if l.startswith("FLAKY ")] == [
        "FLAKY FooTest.rejectsStale (AssertionFailedError) passed on re-run (HOST-A)",
        "FLAKY BarTest.times (TimeoutException) passed on re-run (HOST-A)"]
    assert carrier_line(lines).startswith("PRETEST-CARRIER carrier=hosta ") and not calls.exists()
    logged = flaky_log.read_text().splitlines()
    assert len(logged) == 2 and all(" hosta-java " in l and "single re-run" in l for l in logged)
    assert "FooTest.rejectsStale (AssertionFailedError)" in logged[0] and "BarTest.times (TimeoutException)" in logged[1]


def test_a_test_that_failed_again_on_the_rerun_stays_a_failure_and_logs_nothing_flaky(ops):
    wt = jt_worktree(ops, "exit 0")
    ops.fake("npx", "exit 0")
    flaky_log = ops.tmp / "flaky-tests.log"
    failed = ["FooTest.rejectsStale (AssertionFailedError)"]
    runner(ops, {"exit": 1, "json": answer("FAIL", [phase("java", "FAIL", tests=50, failed=failed)])})
    lines, text = jt(ops, wt, extra_env={"NEXUS_FLAKY_LOG": str(flaky_log)})
    assert "java tests 50 failures 1" in lines and not [l for l in lines if l.startswith("FLAKY ")]
    assert any(l.startswith("FAIL ") and "FooTest.rejectsStale" in l for l in lines)
    assert not flaky_log.exists()


def test_more_than_two_failed_tests_are_a_plain_failure_without_any_flaky_line(ops):
    wt = jt_worktree(ops, "exit 0")
    ops.fake("npx", "exit 0")
    flaky_log = ops.tmp / "flaky-tests.log"
    failed = ["ATest.a (AssertionFailedError)", "BTest.b (AssertionFailedError)", "CTest.c (AssertionFailedError)"]
    runner(ops, {"exit": 1, "json": answer("FAIL", [phase("java", "FAIL", tests=50, failed=failed)])})
    lines, text = jt(ops, wt, extra_env={"NEXUS_FLAKY_LOG": str(flaky_log)})
    assert "java tests 50 failures 3" in lines and not [l for l in lines if l.startswith("FLAKY ")]
    assert not flaky_log.exists()


def test_a_flaky_list_on_a_failed_java_phase_is_never_logged_as_a_pass():
    result = answer("FAIL", [phase("java", "FAIL", failed=["X.y"], flaky=["A.b"])])
    assert not [l for l in jt_hosta.verdict_lines(result) if l.startswith("FLAKY ")]


def test_a_compile_failure_on_hosta_counts_as_a_failure_without_a_test_name(ops):
    wt = jt_worktree(ops, "exit 0")
    ops.fake("npx", "exit 0")
    runner(ops, {"exit": 1, "json": answer("FAIL", [phase("java", "FAIL", tests=0, exit_code=1, reason="gradle_failed"), phase("vitest")])})
    lines, _ = jt(ops, wt)
    assert "java tests 0 failures 1" in lines and any(l.startswith("FAIL gradle.exit 1") for l in lines)


# ---- a death is retried; a host that stays down ends the pretest as FAIL INFRA, never a Mac run -------------------------------------------

def test_a_hosta_death_is_retried_once_on_hosta(ops):
    wt = jt_worktree(ops, "exit 0")
    ops.fake("npx", "exit 0")
    runner(ops, EVICTED, PASS)
    lines, _ = jt(ops, wt)
    assert len(runner_calls(ops)) == 2 and "java tests 321 failures 0" in lines
    assert "carrier=hosta" in carrier_line(lines) and "attempts=2" in carrier_line(lines)


def test_an_unreachable_hosta_is_fail_infra_and_never_runs_on_the_mac(ops):
    """PO 2026-12-09: no Mac fallback. The Mac's gradle is never invoked; the item waits on a FAIL INFRA line."""
    calls = ops.tmp / "gradle.calls"
    wt = jt_worktree(ops, f'echo "$@" >> "{calls}"; exit 0')
    ops.fake("npx", "exit 0")
    runner(ops, UNREACHABLE)
    lines, text = jt(ops, wt)
    assert len(runner_calls(ops)) == 2 and not calls.exists() and not any(l.startswith("java tests") for l in lines)
    assert any(l.startswith("FAIL INFRA") and "no Mac fallback" in l for l in lines), text
    line = carrier_line(lines)
    assert line.startswith("PRETEST-CARRIER carrier=infra duration_s=") and "reason=HOST-A unreachable" in line


def test_a_host_that_cannot_run_the_tree_is_asked_twice_then_fail_infra(ops):
    calls = ops.tmp / "gradle.calls"
    wt = jt_worktree(ops, f'echo "$@" >> "{calls}"; exit 0')
    ops.fake("npx", "exit 0")
    runner(ops, {"exit": 3, "json": {"status": "IMAGE_STALE", "reason": "image_stale"}})
    lines, _ = jt(ops, wt)
    assert len(runner_calls(ops)) == 2 and not calls.exists()
    assert any(l.startswith("FAIL INFRA") for l in lines) and "carrier=infra" in carrier_line(lines)


def test_two_hosta_deaths_are_fail_infra_never_a_mac_run_or_a_test_failure(ops):
    calls = ops.tmp / "gradle.calls"
    wt = jt_worktree(ops, f'echo "$@" >> "{calls}"; exit 0')
    ops.fake("npx", "exit 0")
    runner(ops, EVICTED)
    lines, _ = jt(ops, wt)
    assert "carrier=infra" in carrier_line(lines) and "HOST-A run died (preempted)" in carrier_line(lines)
    assert not calls.exists() and not any(l.startswith("FAIL ") and not l.startswith("FAIL INFRA") for l in lines)


def test_the_mac_carrier_switch_keeps_the_old_run_and_says_so(ops):
    calls = ops.tmp / "gradle.calls"
    wt = jt_worktree(ops, f'echo "$@" >> "{calls}"; exit 0')
    ops.fake("npx", "exit 0")
    runner(ops, PASS)
    lines, _ = jt(ops, wt, extra_env={"NEXUS_JT_CARRIER": "mac"})
    assert not runner_calls(ops) and calls.exists() and "PRETEST-CARRIER carrier=mac duration_s=" in carrier_line(lines)


# ---- the Mac path: one Gradle at a time, an infrastructure death is never a test failure ----------------------------------

def test_a_mac_gradle_daemon_death_is_run_once_more(ops):
    counter = ops.tmp / "count"
    counter.write_text("0")
    body = (f'n=$(cat "{counter}"); echo $((n + 1)) > "{counter}"; '
            f'if [ "$n" = 0 ]; then echo "{DAEMON_GONE}"; exit 1; fi; exit 0')
    wt = jt_worktree(ops, body)
    ops.fake("npx", "exit 0")
    scope = json.dumps({"scope": "scoped", "gradle_tasks": [":service:test"], "frontend": False})
    lines, text = jt(ops, wt, scope=scope, extra_env={"NEXUS_JT_CARRIER": "mac"})
    assert any(l.startswith("INFRA Mac Gradle died") for l in lines) and "java tests 0 failures 0" in lines, text
    assert counter.read_text().strip() == "2"          # base ref given and no project change: only the two scoped runs


def test_two_mac_daemon_deaths_are_an_infra_line_not_a_test_failure_or_a_pass(ops):
    wt = jt_worktree(ops, f'echo "{DAEMON_GONE}"; exit 1')
    ops.fake("npx", "exit 0")
    scope = json.dumps({"scope": "scoped", "gradle_tasks": [":service:test"], "frontend": False})
    lines, _ = jt(ops, wt, scope=scope, extra_env={"NEXUS_JT_CARRIER": "mac"})
    assert any(l.startswith("FAIL INFRA") and "carrier=mac" in l for l in lines)
    assert not any(l.startswith("java tests") for l in lines)      # fail closed: never "failures 0"


def test_a_gradle_run_waits_for_the_one_mac_slot(ops):
    stamp = ops.tmp / "stamp"
    holder = subprocess.Popen(["sleep", "30"])
    try:
        slot = ops.tmp / "mac-gradle.lock"
        slot.mkdir()
        (slot / "pid").write_text(str(holder.pid))
        ops.fake("gradle-fake", f'date +%s.%N > "{stamp}"; exit 0')
        release = subprocess.Popen(["bash", "-c", f'sleep 1.5; rm -rf "{slot}"'])
        started = time.time()
        r = ops.source("jt.sh", f'NEXUS_GRADLE="{ops.bin}/gradle-fake" jt_gradle x; echo rc=$?')
        assert "rc=0" in r.stdout
        assert time.time() - started >= 1.2, "the second Gradle must have waited for the slot"
        assert not slot.exists(), "and released it"
        release.wait()
    finally:
        holder.kill()


def test_a_mac_slot_whose_owner_died_is_taken_over(ops):
    slot = ops.tmp / "mac-gradle.lock"
    slot.mkdir()
    (slot / "pid").write_text("2147483646")
    ops.fake("gradle-fake", "exit 0")
    r = ops.source("jt.sh", f'NEXUS_GRADLE="{ops.bin}/gradle-fake" jt_gradle x; echo rc=$?')
    assert "rc=0" in r.stdout and not slot.exists()


def test_the_shell_and_the_python_slot_use_the_same_directory_protocol():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from tools.delivery import lane_harness as lh
    assert lh.MAC_GRADLE_LOCK_DEFAULT == "/tmp/nexus-mac-gradle.lock"
    assert "OPS_MAC_GRADLE_LOCK=${NEXUS_MAC_GRADLE_LOCK:-/tmp/nexus-mac-gradle.lock}" in (OPS / "ops_lib.sh").read_text()
    for death in ("Gradle build daemon disappeared unexpectedly", "Out of memory: Kill", "Killed: 9"):
        assert death in lh.INFRA_LOCAL.pattern and death in (OPS / "ops_lib.sh").read_text()


# ---- the ship log records carrier and duration ----------------------------------------------------------------------------

def record(ops, out_text=None, path="ran"):
    out = ops.tmp / "pretest.out"
    if out_text is not None:
        out.write_text(out_text)
    r = ops.source("shipq3.sh", f'PRETEST_PATH={path}; pretest_record "{out}"')
    return r.stdout.strip()


def test_the_ship_log_line_names_the_carrier_and_the_duration(ops):
    assert record(ops, "java tests 3 failures 0\nPRETEST-CARRIER carrier=hosta duration_s=412 run=ui2-test-run-x\n") == \
        "PRETEST carrier=hosta duration_s=412 run=ui2-test-run-x"
    assert record(ops, "PRETEST-CARRIER carrier=infra duration_s=90 reason=HOST-A unreachable (x)\n"
                       "PRETEST-CARRIER carrier=infra duration_s=95 reason=y\n") == \
        "PRETEST carrier=infra duration_s=95 reason=y"          # the last line wins


def test_a_reused_harness_report_and_an_unknown_pretest_are_named_as_such(ops):
    assert record(ops, "smoke-ok\n", path="reused").startswith("PRETEST carrier=none (smoke only")
    assert record(ops, "java tests 3 failures 0\n") == "PRETEST carrier=unknown"
    assert record(ops, None) == "PRETEST carrier=unknown"                    # no output file at all


def test_the_pretest_run_writes_the_carrier_line_into_the_ship_out_file(ops):
    out_file, jt_out = ops.tmp / "ship.out", ops.tmp / "pretest.out"
    ops.fake("fake-jt", f'echo "java tests 3 failures 0"; echo "PRETEST-CARRIER carrier=hosta duration_s=77 run=r"')
    r = ops.source("shipq3.sh", f'OUT="{out_file}"; NEXUS_JT="{ops.bin}/fake-jt" pretest_run_recorded wt scope base "{jt_out}"; echo rc=$?')
    assert "rc=0" in r.stdout
    assert out_file.read_text().strip() == "PRETEST carrier=hosta duration_s=77 run=r"


# ---- the type check is a phase of the pod run (PO 2026-12-03) ------------------------------------------------------------

def test_the_type_check_runs_in_the_pod_and_the_mac_runs_no_tsc(ops):
    wt = jt_worktree(ops, "exit 0")
    ops.fake("npx", f'echo "npx $@" >> "{ops.tmp}/npx.calls"; exit 0')
    runner(ops, {"exit": 0, "json": answer("PASS", [phase("java", tests=321), phase("vitest", tests=54), phase("tsc", tests=1)])})
    lines, text = jt(ops, wt)
    assert "tsc-ok (HOST-A)" in lines and "tsc-ok" not in lines, text
    assert not (ops.tmp / "npx.calls").exists(), "neither vitest nor tsc ran on the Mac"
    call = runner_calls(ops)[0]
    assert "--tsc" in call and "--vitest" in call


def test_a_type_error_in_the_pod_fails_the_pretest_with_the_names_and_not_the_message(ops):
    wt = jt_worktree(ops, "exit 0")
    ops.fake("npx", "exit 0")
    bad = phase("tsc", "FAIL", tests=1, failed=["src/App.tsx > TS2322"], exit_code=2)
    runner(ops, {"exit": 1, "json": answer("FAIL", [phase("java"), phase("vitest"), bad])})
    lines, _ = jt(ops, wt)
    failure = [l for l in lines if l.startswith("tsc-FAIL")]
    assert failure and "src/App.tsx > TS2322" in failure[0] and "HOST-A tsc phase" in failure[0]
    assert "tsc-ok" not in lines


def test_a_runner_that_answers_no_tsc_phase_leaves_the_type_check_to_this_machine(ops):
    wt = jt_worktree(ops, "exit 0")
    npx = ops.tmp / "npx.calls"
    ops.fake("npx", f'echo "$@" >> "{npx}"; exit 0')
    runner(ops, PASS)
    lines, _ = jt(ops, wt)
    assert "tsc-ok" in lines and "tsc --noEmit -p ." in npx.read_text()


def test_a_scope_without_frontend_asks_for_no_type_check_in_the_pod(ops):
    wt = jt_worktree(ops, "exit 0")
    ops.fake("npx", "exit 0")
    runner(ops, {"exit": 0, "json": answer("PASS", [phase("java")])})
    scope = json.dumps({"scope": "scoped", "gradle_tasks": [":worker:test"], "frontend": False})
    jt(ops, wt, scope=scope)
    assert "--tsc" not in runner_calls(ops)[0]


# ---- the governance tests are the pod's governance phase; no pytest and no Gradle on the Mac (PO 2026-12-10) ----------------

def local_python(ops):
    """A python3 on PATH that logs its arguments and runs the real one; the worktree's two non-test checks are stubs."""
    log = ops.tmp / "python.calls"
    ops.fake("python3", f'echo "$@" >> "{log}"; exec "{sys.executable}" "$@"')
    return log


def stub_local_checks(wt, ok=True):
    tools = wt / "tools" / "delivery"
    tools.mkdir(parents=True, exist_ok=True)
    (tools / "build_history_index.py").write_text("import sys\nsys.exit(0)\n" if ok else "import sys\nprint('Error: index stale')\nsys.exit(1)\n")
    (tools / "project_queue.py").write_text("import sys\nsys.exit(0)\n")


def test_plan_for_asks_for_the_governance_phase_only_when_told():
    assert "governance" not in jt_hosta.plan_for({"scope": "full"}, False)
    assert jt_hosta.plan_for({"scope": "full"}, False, governance=True)["governance"] is True
    assert jt_hosta.plan_for({"scope": "scoped", "gradle_tasks": [":a:test"]}, False, governance=True)["governance"] is True
    assert jt_hosta.plan_for({"scope": "full"}, False, governance_only=True) == {
        "java": "none", "tasks": [], "vitest": False, "tsc": False, "governance": True}


def test_the_governance_tests_run_in_the_pod_and_the_mac_runs_no_pytest(ops):
    calls = ops.tmp / "gradle.calls"
    wt = jt_worktree(ops, f'echo "$@" >> "{calls}"; exit 0')
    stub_local_checks(wt)
    py = local_python(ops)
    ops.fake("npx", "exit 0")
    runner(ops, PASS)
    lines, text = jt(ops, wt)
    assert "tools-ok (HOST-A governance)" in lines and not any(l.startswith("tools-FAIL") for l in lines), text
    assert "--governance" in runner_calls(ops)[0]
    local = py.read_text()
    assert "-m pytest" not in local and "tools/tests/test_" not in local     # nothing of the governance suite ran here
    assert "build_history_index.py --check" in local and "project_queue.py check" in local   # the non-test checks stay local
    assert not calls.exists(), "no Gradle ran on the Mac"
    out = ops.tmp / "v"
    out.write_text("\n".join(lines) + "\n")
    assert "rc=0" in ops.source("shipq3.sh", f'pretest_green "{out}"; echo rc=$?').stdout


def test_a_failed_governance_phase_is_a_tools_fail_line_with_the_names_and_the_pretest_is_red(ops):
    wt = jt_worktree(ops, "exit 0")
    stub_local_checks(wt)
    ops.fake("npx", "exit 0")
    gov = phase("governance", "FAIL", tests=12, failed=["tools/tests/test_project_files_budget.py > test_history_budget"])
    runner(ops, {"exit": 1, "json": answer("FAIL", [phase("java", tests=321), phase("vitest", tests=54), gov])})
    lines, _ = jt(ops, wt)
    failure = [l for l in lines if l.startswith("tools-FAIL")]
    assert len(failure) == 1 and "HOST-A governance phase" in failure[0] and "test_history_budget" in failure[0]
    assert "tools-ok (HOST-A governance)" not in lines and "java tests 321 failures 0" in lines
    out = ops.tmp / "v"
    out.write_text("\n".join(lines) + "\n")
    assert "rc=1" in ops.source("shipq3.sh", f'pretest_green "{out}"; echo rc=$?').stdout


def test_a_runner_that_answers_no_governance_phase_fails_the_pretest_closed(ops):
    wt = jt_worktree(ops, "exit 0")
    stub_local_checks(wt)
    ops.fake("npx", "exit 0")
    runner(ops, {"exit": 0, "json": answer("PASS", [phase("java"), phase("vitest")], governance=False)})
    lines, _ = jt(ops, wt)
    assert any(l.startswith("tools-FAIL") and "no governance phase" in l for l in lines)


def test_a_failing_local_non_test_check_is_a_tools_fail_line_even_when_the_pod_is_green(ops):
    wt = jt_worktree(ops, "exit 0")
    stub_local_checks(wt, ok=False)
    py = local_python(ops)
    ops.fake("npx", "exit 0")
    runner(ops, PASS)
    lines, _ = jt(ops, wt)
    assert any(l.startswith("tools-FAIL (local project-state checks)") for l in lines)
    assert "-m pytest" not in py.read_text()


def test_a_dead_pod_with_the_governance_phase_asked_is_still_fail_infra_and_no_pytest_runs_here(ops):
    wt = jt_worktree(ops, "exit 0")
    stub_local_checks(wt)
    py = local_python(ops)
    ops.fake("npx", "exit 0")
    runner(ops, UNREACHABLE)
    lines, _ = jt(ops, wt)
    assert any(l.startswith("FAIL INFRA") for l in lines) and "carrier=infra" in carrier_line(lines)
    assert not any(l.startswith("tools-ok") for l in lines) and "-m pytest" not in py.read_text()


def test_the_mac_carrier_opt_in_still_runs_the_governance_pytest_here(ops):
    wt = jt_worktree(ops, "exit 0")
    stub_local_checks(wt)
    py = local_python(ops)
    ops.fake("npx", "exit 0")
    runner(ops, PASS)
    scope = json.dumps({"scope": "scoped", "gradle_tasks": [":service:test"], "frontend": False})
    lines, _ = jt(ops, wt, scope=scope, extra_env={"NEXUS_JT_CARRIER": "mac"})
    assert "-m pytest -q -p no:cacheprovider tools/tests/test_live_project_governance.py" in py.read_text()
    assert not runner_calls(ops) and "PRETEST-CARRIER carrier=mac duration_s=" in carrier_line(lines)
    assert any(l.startswith("tools-") for l in lines)


# ---- the smoke of a reused harness report (shipq3.sh) -------------------------------------------------------------------------

def smoke(ops, wt):
    out = ops.tmp / "smoke.out"
    r = ops.source("shipq3.sh", f'PRETEST_WHY=x; pretest_smoke "{wt}" "{out}"; echo rc=$?')
    return int(r.stdout.strip().splitlines()[-1].split("=")[1]), out.read_text()


def test_the_default_smoke_runs_the_governance_phase_on_hosta_and_no_pytest_on_the_mac(ops):
    wt = jt_worktree(ops, "exit 0")
    stub_local_checks(wt)
    py = local_python(ops)
    runner(ops, {"exit": 0, "json": answer("PASS", [phase("governance", tests=12)], governance=False)})
    rc, text = smoke(ops, wt)
    assert rc == 0 and "smoke-ok" in text and "tools-ok (HOST-A governance)" in text, text
    call = runner_calls(ops)[0]
    assert "--governance" in call and call[call.index("--java") + 1] == "none" and "--vitest" not in call and "--tsc" not in call
    assert "-m pytest" not in py.read_text() and "carrier=hosta" in text


def test_a_governance_failure_in_the_smoke_fails_it_and_a_dead_pod_is_fail_infra_not_a_pass(ops):
    wt = jt_worktree(ops, "exit 0")
    stub_local_checks(wt)
    bad = phase("governance", "FAIL", failed=["tools/tests/test_cold_start_budget.py > test_cold_start"])
    runner(ops, {"exit": 1, "json": answer("FAIL", [bad], governance=False)})
    rc, text = smoke(ops, wt)
    assert rc == 1 and "tools-FAIL (HOST-A governance phase" in text and "test_cold_start" in text
    runner(ops, UNREACHABLE)
    rc, text = smoke(ops, wt)
    assert rc != 0 and "FAIL INFRA" in text and "smoke-ok" not in text and "tools-FAIL smoke" in text


def test_the_smoke_of_the_mac_opt_in_keeps_the_pytest_command_and_the_hosta_one_has_none():
    ops_lib_text = (OPS / "shipq3.sh").read_text()
    assert "PRETEST_SMOKE_MAC=" in ops_lib_text and "-m pytest" in ops_lib_text.split("PRETEST_SMOKE_MAC=")[1].splitlines()[0]
    assert "pytest" not in ops_lib_text.split("PRETEST_SMOKE_HOSTA=")[1].splitlines()[0]
    assert "pytest" not in ops_lib_text.split("PRETEST_SMOKE_LOCAL=")[1].splitlines()[0]
