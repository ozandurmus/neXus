"""Ship failure classes 21 and 23 in the lane harness (G1611): an infrastructure death of a heavy test step (Gradle daemon
gone, OOM kill, evicted pod, unreachable carrier) is classified INFRA, retried once and never reported as a test failure
of the lane; two deaths in a row hold the lane with an ALERT naming the carrier. HOST-A is the default carrier, the Mac
runs one Gradle at a time, and a lane that touches a db/migration file runs the PostgreSQL 16 schema tests in every
profile. The HOST-A runner is a stub that answers from a sequence; nothing here reaches a host."""
from __future__ import annotations

import json
import os
import shutil
import threading
import time
from pathlib import Path

import pytest

from tools.delivery import lane_harness as lh
from tools.tests.test_lane_harness import (FAKE_BIN_MODE, PRE, REAL_MANIFEST, checks_by_id, commit, fake_npx, git, host_answer,  # noqa: F401
                                          mac_carrier_by_default, phase, real_step, repo, run_harness, statuses, write)

pytestmark = [pytest.mark.runtime_platform, pytest.mark.skipif(shutil.which("git") is None, reason="git is required")]

DAEMON_GONE = "FAILURE: Build failed with an exception.\n* What went wrong:\nGradle build daemon disappeared unexpectedly (it may have been killed or may have crashed)\n"

SEQUENCE_STUB = """
import json, sys
from pathlib import Path
state = Path(sys.argv[1])
with open(state / "calls", "a") as handle:
    handle.write(json.dumps(sys.argv[2:]) + "\\n")
seq = json.loads((state / "seq.json").read_text())
step = seq.pop(0) if len(seq) > 1 else seq[0]
(state / "seq.json").write_text(json.dumps(seq))
if step.get("json") is not None:
    print(json.dumps(step["json"]))
sys.exit(step["exit"])
"""

ERROR_ANSWER = {"status": "ERROR", "reason": "no_host_result"}
EVICTED = {"status": "ERROR", "reason": "preempted"}


# ---------------------------------------------------------------------------------------------------------------------
# Classification


@pytest.mark.parametrize("text,rc,failures,kind", [
    (DAEMON_GONE, 1, 0, "Gradle build daemon disappeared unexpectedly"),
    ("kernel: Out of memory: Kill process 4242 (java)", 1, 0, "Out of memory: Kill"),
    ("java.lang.OutOfMemoryError: unable to create native thread", 1, 0, "unable to create native thread"),
    ("There is insufficient memory for the Java Runtime Environment", 1, 0, "insufficient memory"),
    ("Pod was evicted: The node was low on resource: memory", 1, 0, "evicted"),
    ("no message at all", 137, 0, "process killed (exit 137)"),
    ("no message at all", -9, 0, "process killed (exit -9)"),
])
def test_an_infrastructure_death_is_classified_infra(text, rc, failures, kind):
    assert kind.lower() in lh.local_infra(text, rc, failures).lower()


@pytest.mark.parametrize("text,rc,failures", [
    (DAEMON_GONE, 0, 0),                                 # a passing run is never a death
    (DAEMON_GONE, 1, 3),                                 # test failures were listed: a lane failure first
    ("FooTest > bar() FAILED\njava.lang.AssertionError", 1, 1),
    ("compileJava FAILED: cannot find symbol", 1, 0),    # a compile error is the lane's
    ("", 1, 0),
])
def test_a_test_or_build_failure_is_never_infra(text, rc, failures):
    assert lh.local_infra(text, rc, failures) == ""


@pytest.mark.parametrize("rc,result,timed_out,kind", [
    (2, {"status": "ERROR", "reason": "preempted"}, False, "death"),
    (2, {"status": "ERROR", "reason": "pod_not_started"}, False, "death"),
    (2, {"status": "ERROR", "reason": "no_summary"}, False, "death"),
    (2, {"status": "ERROR", "reason": "no_host_result"}, False, "unreachable"),
    (255, {}, False, "unreachable"),
    (127, {}, False, "unreachable"),
    (124, {}, True, "unreachable"),
    (2, {"status": "ERROR", "reason": "runner", "summary": {"phases": [{"name": "java", "status": "ERROR"}]}}, False, "death"),
])
def test_a_failed_hosta_call_is_a_death_or_an_unreachable_host(rc, result, timed_out, kind):
    assert lh._hosta_infra(rc, result, timed_out)["kind"] == kind


@pytest.mark.parametrize("rc,result", [(3, {"status": "IMAGE_STALE", "reason": "image_stale"}),
                                       (3, {"status": "NOT_CONFIGURED", "reason": "no_host"})])
def test_a_host_that_cannot_run_this_tree_is_a_configuration_state_not_a_death(rc, result):
    assert lh._hosta_infra(rc, result, False) is None


# ---------------------------------------------------------------------------------------------------------------------
# The Mac Gradle slot: one Gradle at a time


def test_the_mac_gradle_slot_admits_one_holder_at_a_time(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_MAC_GRADLE_LOCK", str(tmp_path / "slot"))
    monkeypatch.setenv("NEXUS_MAC_GRADLE_POLL_S", "0.02")
    ctx = lh.Context(worktree=tmp_path, manifest={}, manifest_sha="", args=None, meta={}, base_ref="main")
    inside, peak, lock = [0], [0], threading.Lock()

    def work():
        with lh.mac_gradle_slot(ctx):
            with lock:
                inside[0] += 1
                peak[0] = max(peak[0], inside[0])
            time.sleep(0.05)
            with lock:
                inside[0] -= 1

    threads = [threading.Thread(target=work) for _ in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert peak[0] == 1 and not (tmp_path / "slot").exists()


def test_a_slot_whose_owner_is_gone_is_taken_over(tmp_path, monkeypatch):
    slot = tmp_path / "slot"
    slot.mkdir()
    (slot / "pid").write_text("2147483646\n")        # no such process
    monkeypatch.setenv("NEXUS_MAC_GRADLE_LOCK", str(slot))
    ctx = lh.Context(worktree=tmp_path, manifest={}, manifest_sha="", args=None, meta={}, base_ref="main")
    with lh.mac_gradle_slot(ctx) as waited:
        assert waited == 0 and (slot / "pid").read_text().strip() == str(os.getpid())


def test_a_gradle_command_waits_for_the_slot_and_a_stopped_run_does_not(tmp_path, monkeypatch):
    slot = tmp_path / "slot"
    slot.mkdir()
    (slot / "pid").write_text("%d\n" % os.getpid())  # alive: held by this very process
    monkeypatch.setenv("NEXUS_MAC_GRADLE_LOCK", str(slot))
    monkeypatch.setenv("NEXUS_MAC_GRADLE_POLL_S", "0.02")
    ctx = lh.Context(worktree=tmp_path, manifest={}, manifest_sha="", args=None, meta={}, base_ref="main", log_dir=tmp_path / "log")
    gradlew = tmp_path / "gradlew"
    gradlew.write_text("#!/bin/sh\nexit 0\n")
    gradlew.chmod(FAKE_BIN_MODE)
    threading.Timer(0.3, ctx.stop_run, args=("test stop",)).start()
    with pytest.raises(lh.Cancelled):
        ctx.run([str(gradlew)], step_id="g")


# ---------------------------------------------------------------------------------------------------------------------
# The carrier: default HOST-A, retry once, hold on a second death


def test_hosta_is_the_default_carrier(monkeypatch):
    monkeypatch.delenv("NEXUS_HARNESS_CARRIER", raising=False)
    assert lh.parse_args(["--worktree", "."]).carrier == "hosta"
    assert lh.parse_args(["--worktree", "."]).integration == "hosta"
    assert lh.parse_args(["--worktree", ".", "--carrier", "mac"]).integration == "local"
    monkeypatch.setenv("NEXUS_HARNESS_CARRIER", "mac")
    assert lh.parse_args(["--worktree", "."]).carrier == "mac"


@pytest.fixture
def seq(repo, tmp_path, monkeypatch):
    """A carrier fixture whose HOST-A runner answers from a list (the last answer repeats) and whose fake ui2/gradlew
    answers from a second list: each entry is a shell snippet (the Mac run)."""
    # one committed gradlew that dispatches on files this fixture rewrites (a rewritten gradlew would dirty the tree)
    write(repo, "ui2/gradlew", '#!/bin/sh\necho "$@" >> "$G_CALLS"\nn=$(cat "$G_COUNT"); n=$((n + 1)); echo $n > "$G_COUNT"\n'
                               'line=$(sed -n "${n}p" "$G_RUNS"); [ -n "$line" ] || line=$(tail -1 "$G_RUNS")\neval "$line"\n')
    (repo / "ui2/gradlew").chmod(FAKE_BIN_MODE)
    write(repo, "ui2/frontend/package.json", "{}\n")
    write(repo, "ui2/frontend/node_modules/.keep", "")
    write(repo, ".gitignore", "node_modules/\nbuild/\n")
    commit(repo, "Carrier base")
    git(repo, "branch", "-f", "main", "HEAD")
    state = tmp_path / "state"
    state.mkdir()
    stub = tmp_path / "hosta_stub.py"
    stub.write_text(SEQUENCE_STUB, encoding="utf-8")
    monkeypatch.setattr(lh, "get_scope", lambda ctx: {"scope": "full", "gradle_tasks": [], "frontend": False, "modules": [],
                                                      "why": "test: full"})
    mac_calls = tmp_path / "mac-calls"
    monkeypatch.setenv("G_CALLS", str(mac_calls))
    monkeypatch.setenv("G_COUNT", str(tmp_path / "mac-count"))
    monkeypatch.setenv("G_RUNS", str(tmp_path / "mac-runs"))

    def arrange(answers, mac_runs=("exit 0",)):
        (state / "seq.json").write_text(json.dumps(answers))
        (state / "calls").unlink(missing_ok=True)
        mac_calls.unlink(missing_ok=True)
        (tmp_path / "mac-runs").write_text("\n".join(mac_runs) + "\n")
        (tmp_path / "mac-count").write_text("0")

    def run(*args, steps=None, expect=None):
        steps = steps or [real_step("java_scoped")]
        code, report = run_harness(repo, tmp_path, PRE + steps, "--carrier", "hosta", "--jobs", "1", *args,
                                   hosta_carrier_cmd=["{python}", str(stub), str(state)])
        calls = [json.loads(line) for line in (state / "calls").read_text().splitlines()] if (state / "calls").exists() else []
        macs = mac_calls.read_text().splitlines() if mac_calls.exists() else []
        return code, report, calls, macs

    return {"repo": repo, "arrange": arrange, "run": run}


def java_change(repo):
    write(repo, "ui2/service/src/main/java/A.java", "class A {}\n")
    commit(repo)


def test_a_hosta_death_is_retried_once_on_hosta_and_a_pass_is_a_pass(seq):
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 2, "json": EVICTED}, {"exit": 0, "json": host_answer("PASS", [phase("java", tests=40)])}])
    code, report, calls, macs = seq["run"]()
    java = checks_by_id(report)["java_scoped"]
    assert code == 0 and len(calls) == 2 and not macs
    assert java["status"] == "pass" and java["extra"]["carrier"] == "hosta"
    assert report["carrier"] == "hosta" and report["hosta_run"]["attempts"] and "evicted" in report["hosta_run"]["attempts"][0]
    assert report["infra"][0]["carrier"] == "hosta" and report["infra"][0]["attempt"] == 1
    assert any("not a test failure of the lane" in note for note in report["notes"])


def test_two_hosta_deaths_in_a_row_hold_the_lane_and_name_the_carrier(seq):
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 2, "json": EVICTED}])                 # the same death, every time
    code, report, calls, macs = seq["run"]()
    java = checks_by_id(report)["java_scoped"]
    assert code == 20 and report["result"] == "HELD_FOR_PO" and len(calls) == 2 and not macs
    assert java["status"] == "held" and "ALERT infra" in java["detail"] and "carrier=hosta" in java["detail"]
    assert "not a test failure of the lane" in report["infra_alert"] and "carrier=hosta" in report["infra_alert"]
    assert [event["attempt"] for event in report["infra"]] == [1, 2]
    assert "fail" not in statuses(report).values()


def test_an_unreachable_hosta_is_asked_twice_then_the_mac_runs_the_step(seq):
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 255, "json": None}], mac_runs=("exit 0",))
    code, report, calls, macs = seq["run"]()
    java = checks_by_id(report)["java_scoped"]
    assert code == 0 and len(calls) == 2 and len(macs) == 1
    assert report["carrier"] == "mac-fallback" and java["extra"]["carrier"] == "mac-fallback"
    assert java["detail"].startswith("carrier=mac-fallback")


def test_a_host_that_cannot_run_the_tree_goes_straight_to_the_mac_without_a_second_call(seq):
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 3, "json": {"status": "IMAGE_STALE", "reason": "image_stale"}}])
    code, report, calls, macs = seq["run"]()
    assert code == 0 and len(calls) == 1 and len(macs) == 1 and report["carrier"] == "mac-fallback"


def test_a_mac_daemon_death_in_the_fallback_is_retried_and_never_a_lane_failure(seq):
    """G1607: 374 tests, 0 failures, "Gradle build daemon disappeared unexpectedly" -- counted as a failure of the lane."""
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 255, "json": None}], mac_runs=("echo '%s'; exit 1" % DAEMON_GONE.splitlines()[-1], "exit 0"))
    code, report, calls, macs = seq["run"]()
    java = checks_by_id(report)["java_scoped"]
    assert code == 0 and java["status"] == "pass" and len(macs) == 2
    assert "retried on the Mac after an infrastructure death" in java["detail"]
    assert java["extra"]["retried_after_infra"].startswith("Gradle build daemon disappeared")
    assert [e["carrier"] for e in report["infra"]] == ["hosta", "hosta", "mac"]


def test_two_mac_deaths_hold_the_lane_naming_the_carrier(seq):
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 255, "json": None}], mac_runs=("echo '%s'; exit 1" % DAEMON_GONE.splitlines()[-1],))
    code, report, calls, macs = seq["run"]()
    java = checks_by_id(report)["java_scoped"]
    assert code == 20 and java["status"] == "held" and len(macs) == 2
    assert "carrier=mac" in report["infra_alert"] and "daemon disappeared" in report["infra_alert"]
    assert "fail" not in statuses(report).values()


def test_a_mac_death_while_hosta_is_reachable_is_retried_on_hosta(seq):
    """HOST-A answered but left the java phase out: the Mac runs it, dies, and the one retry goes to HOST-A."""
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 0, "json": host_answer("PASS", [phase("vitest")])},          # no java phase
                    {"exit": 0, "json": host_answer("PASS", [phase("java", tests=77)])}],  # the retry
                   mac_runs=("echo 'Killed: 9'; exit 137",))
    code, report, calls, macs = seq["run"]()
    java = checks_by_id(report)["java_scoped"]
    assert code == 0 and java["status"] == "pass" and len(macs) == 1 and len(calls) == 2
    assert "--java" in calls[1] and calls[1][calls[1].index("--java") + 1] == "full"
    assert "--vitest" not in calls[1] and "--integration" not in calls[1]          # only the phase that died
    assert "retried on HOST-A after an infrastructure death on the Mac" in java["detail"]


def test_a_mac_death_and_a_dead_hosta_retry_hold_naming_both_carriers(seq):
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 0, "json": host_answer("PASS", [phase("vitest")])}, {"exit": 2, "json": EVICTED}],
                   mac_runs=("echo 'Killed: 9'; exit 137",))
    code, report, calls, macs = seq["run"]()
    assert code == 20 and "carrier=mac+hosta" in report["infra_alert"]


def test_carrier_mac_retries_once_on_the_mac_and_holds_on_a_second_death(seq):
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 0, "json": None}], mac_runs=("echo 'Killed: 9'; exit 137", "exit 0"))
    state_calls = seq["run"]
    code, report, calls, macs = state_calls("--carrier", "mac")        # a later --carrier wins
    assert code == 0 and len(macs) == 2 and not calls
    seq["arrange"]([{"exit": 0, "json": None}], mac_runs=("echo 'Killed: 9'; exit 137",))
    code, report, calls, macs = state_calls("--carrier", "mac")
    assert code == 20 and len(macs) == 2 and "carrier=mac" in report["infra_alert"]


def test_a_real_test_failure_on_the_mac_is_still_a_lane_failure(seq):
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 255, "json": None}], mac_runs=("echo 'FooTest > bar() FAILED'; exit 1",))
    code, report, calls, macs = seq["run"]()
    assert code == 10 and checks_by_id(report)["java_scoped"]["status"] == "fail" and len(macs) == 1
    assert "infra_alert" not in report


def test_an_unhandled_infra_status_is_an_error_not_a_pass(repo, tmp_path):
    step = {"id": "x", "builtin": "accept"}
    ctx = lh.Context(worktree=repo, manifest={}, manifest_sha="", args=None, meta={}, base_ref="main")
    lh.BUILTINS["accept"], original = (lambda c, s: lh.Out("infra", "died")), lh.BUILTINS["accept"]
    try:
        record = lh.execute_step(ctx, step)
    finally:
        lh.BUILTINS["accept"] = original
    assert record["status"] == "error" and "not retried" in record["detail"]


def test_a_gradle_command_step_that_dies_twice_holds(repo, tmp_path):
    write(repo, "ui2/gradlew", "#!/bin/sh\necho 'Killed: 9'\nexit 137\n")
    (repo / "ui2/gradlew").chmod(FAKE_BIN_MODE)
    commit(repo, "gradlew")
    step = {"id": "reader", "cmd": ["./gradlew", "-q", ":service:test"], "cwd": "ui2", "timeout_s": 60}
    code, report = run_harness(repo, tmp_path, PRE + [step], "--carrier", "mac")
    assert code == 20 and report["checks"][1]["status"] == "held" and "carrier=mac" in report["infra_alert"]


# ---------------------------------------------------------------------------------------------------------------------
# Class 23: a migration meets the PostgreSQL 16 schema tests, quick profile included

MIGRATION = "ui2/service/src/main/resources/db/migration/V9999__x.sql"
MIGRATION_STEPS = [real_step("integration"), real_step("migration_integration")]


def test_the_manifest_runs_the_schema_tests_when_a_migration_changes():
    step = real_step("migration_integration")
    assert step["builtin"] == "migration_integration" and step["when"] == "^ui2/service/src/main/resources/db/migration/"
    assert "lane" in step["profiles"] and "quick" not in step["profiles"] and "quick" not in lh.QUICK_SKIPPED
    assert lh.MIGRATION_TESTS == ("*AuditRedactionPolicyTest", "*AuditPresentationAllowlistMatchesLiveSchemaTest",
                                  "*MigrationLint*", "*Flyway*")
    root = Path(__file__).resolve().parents[2] / "ui2/integration-tests/src/test/java/com/securityexpert/nexus/ui2/integration/schema"
    for name in ("AuditRedactionPolicyTest", "AuditPresentationAllowlistMatchesLiveSchemaTest", "MigrationLintTest",
                 "FlywaySecondApplyIsNoOpTest"):
        assert (root / (name + ".java")).is_file(), name


def test_the_quick_profile_selects_the_schema_tests_for_a_migration_but_not_the_full_suite(repo, tmp_path):
    write(repo, MIGRATION, "select 1;\n")
    commit(repo)
    ctx_args = lh.parse_args(["--worktree", str(repo), "--base", "main", "--profile", "quick"])
    ctx = lh.Context(worktree=repo, manifest={"steps": MIGRATION_STEPS}, manifest_sha="", args=ctx_args, meta=lh.parse_meta(None),
                     base_ref="main")
    ctx.base_sha = git(repo, "rev-parse", "main")
    ctx.refresh()
    chosen = {s["id"]: lh.step_selected(ctx, s, "quick") for s in MIGRATION_STEPS}
    assert chosen["integration"] is not None and chosen["migration_integration"] is None
    ctx.changed = ["docs/a.md"]
    assert lh.step_selected(ctx, MIGRATION_STEPS[1], "quick") is not None


def test_a_migration_lane_carries_the_schema_tests_to_hosta_in_the_quick_profile(seq):
    write(seq["repo"], MIGRATION, "select 1;\n")
    commit(seq["repo"])
    seq["arrange"]([{"exit": 0, "json": host_answer("PASS", [phase("integration", tests=390)])}])
    code, report, calls, macs = seq["run"]("--profile", "quick", steps=MIGRATION_STEPS)
    check = checks_by_id(report)["migration_integration"]
    assert code == 0 and check["status"] == "pass" and check["extra"]["carrier"] == "hosta" and not macs
    assert len(calls) == 1 and "--integration" in calls[0] and calls[0][calls[0].index("--java") + 1] == "none"
    assert statuses(report)["integration"] == "skipped"


def test_a_failing_schema_test_on_hosta_fails_the_lane(seq):
    write(seq["repo"], MIGRATION, "select 1;\n")
    commit(seq["repo"])
    failed = ["com.example.AuditRedactionPolicyTest > rejectsUnredactedColumn()"]
    seq["arrange"]([{"exit": 1, "json": host_answer("FAIL", [phase("integration", "FAIL", tests=390, failed=failed)])}])
    code, report, calls, macs = seq["run"]("--profile", "quick", steps=MIGRATION_STEPS)
    check = checks_by_id(report)["migration_integration"]
    assert code == 10 and check["status"] == "fail" and "AuditRedactionPolicyTest" in check["detail"]


def test_without_a_migration_the_schema_tests_do_not_run(seq):
    java_change(seq["repo"])
    seq["arrange"]([{"exit": 0, "json": host_answer("PASS", [phase("integration")])}])
    code, report, calls, macs = seq["run"]("--profile", "quick", steps=MIGRATION_STEPS)
    assert statuses(report)["migration_integration"] == "skipped" and not calls


def test_a_local_run_selects_the_named_schema_tests_on_the_local_postgres(repo, tmp_path, monkeypatch):
    write(repo, "ui2/gradlew", "#!/bin/sh\necho \"$@\" > \"%s\"\nexit 0\n" % (tmp_path / "args"))
    (repo / "ui2/gradlew").chmod(FAKE_BIN_MODE)
    write(repo, ".gitignore", "build/\n")
    write(repo, MIGRATION, "select 1;\n")
    commit(repo)

    class FakePostgres:
        jdbc_url = "jdbc:postgresql://127.0.0.1:1/postgres"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(lh, "EmbeddedPostgres", FakePostgres)
    results = repo / "ui2/integration-tests/build/test-results/test"
    results.mkdir(parents=True)
    (results / "TEST-x.xml").write_text('<testsuite tests="7"><testcase classname="a.MigrationLintTest" name="n"/></testsuite>')
    code, report = run_harness(repo, tmp_path, PRE + [real_step("migration_integration")], "--profile", "quick")
    check = checks_by_id(report)["migration_integration"]
    assert code == 0 and check["status"] == "pass" and "7 migration schema tests" in check["detail"]
    args = (tmp_path / "args").read_text()
    for name in lh.MIGRATION_TESTS:
        assert "--tests %s" % name in args
    assert ":integration-tests:test" in args


def test_a_local_run_is_covered_by_the_full_integration_step_of_the_lane_profile(repo, tmp_path):
    write(repo, MIGRATION, "select 1;\n")
    commit(repo)
    ctx_args = lh.parse_args(["--worktree", str(repo), "--integration", "local", "--profile", "lane"])
    ctx = lh.Context(worktree=repo, manifest={"steps": MIGRATION_STEPS}, manifest_sha="", args=ctx_args, meta={}, base_ref="main")
    ctx.base_sha = git(repo, "rev-parse", "main")
    ctx.refresh()
    out = lh._migration_local(ctx, MIGRATION_STEPS[1])
    assert out.status == "skipped" and "covered" in out.detail
