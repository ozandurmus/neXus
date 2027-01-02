"""lane-runner.sh (tools/delivery/ops): distinct lane outcomes, exit 3 never silent, FAILED_WORKTREE re-queued once."""
import datetime as dt
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OPS as OPS_DIR, OpsEnv  # noqa: E402

LANE = "20261124-1200-G1-D1-p1-sample"


@pytest.fixture
def ops(tmp_path):
    e = OpsEnv(tmp_path)
    e.git_repo(e.repo)
    return e


def outcome(ops, text):
    log = ops.logs / "probe.nohup"
    log.write_text(text)
    return ops.source("lane-runner.sh", f'lane_outcome "{log}"').stdout.strip()


@pytest.mark.parametrize("text,expected", [
    ("", "RUNNING"),
    ("report only\n", "RUNNING"),
    ("[argon] exit=0 head=abc x\n", "OK"),
    ("[lane] no commit made\n[argon] exit=3 head=abc x\n", "NO_CHANGE"),
    ("[argon] FAILED: a permission was auto-denied; extend settings\n[argon] exit=3 head=abc x\n", "PERMISSION_DENIED"),
    ('the "run_command" permission was auto-denied\n[argon] exit=3 head=abc x\n', "PERMISSION_DENIED"),
    ("backend returned an empty conversation id\n[argon] exit=1 head=abc x\n", "INFRA_ERROR"),
    ("read tcp: connection reset by peer\n[argon] exit=3 head=abc x\n", "INFRA_ERROR"),
    ("error: interrupted\n\n[argon] exit=1 head=abc x\n", "INFRA_ERROR"),
    ("the run was interrupted by a test\n[argon] exit=1 head=abc x\n", "FAILED"),
    ("RESOURCE_EXHAUSTED: quota\n[argon] exit=1 head=abc x\n", "QUOTA"),
    ("[argon] exit=143 head=abc x\n", "SIGNAL_KILLED"),
    ("[argon] exit=137 head=abc x\n", "SIGNAL_KILLED"),
    ("[argon] exit=128+15 head=abc x\n", "SIGNAL_KILLED"),
    ("[argon] exit=128+9 head=abc x\n", "SIGNAL_KILLED"),
    ("Claude AI usage limit reached|1796169600\n[argon] exit=143 head=abc x\n", "USAGE_LIMIT"),
    ("You've hit your 5-hour limit · resets 3am (Europe/Istanbul)\n[argon] exit=137 head=abc x\n", "USAGE_LIMIT"),
    ("some failure\n[argon] exit=1 head=abc x\n", "FAILED"),
    ("some failure\n[argon] exit=2 head=abc x\n", "FAILED"),
])
def test_lane_outcome_classification(ops, text, expected):
    assert outcome(ops, text) == expected


def test_infra_text_early_in_the_log_does_not_make_a_clean_no_change_an_infra_error(ops):
    text = "connection reset (retrying)\n" + "work line\n" * 60 + "[lane] no commit made\n[argon] exit=3 head=abc x\n"
    assert outcome(ops, text) == "NO_CHANGE"


def finish(ops, name=LANE, pre=""):
    # The harness gate is a background job in production; here it only records that it was started.
    r = ops.source("lane-runner.sh", f'start_harness_gate() {{ echo "GATE $1" >> "$L/gate-calls"; }}\n{pre}\n'
                                     f'finish_lane "$Q/started/{name}.brief"')
    assert r.returncode == 0, r.stderr
    return r.stdout


def gate_calls(ops):
    f = ops.logs / "gate-calls"
    return f.read_text().split("\n")[:-1] if f.exists() else []


def test_exit_0_goes_through_the_harness_gate_never_straight_to_the_ship_queue(ops):
    ops.write_lane(LANE, "[argon] exit=0 head=abc x", meta="base=origin/main\nallow_paths=1\ntitle=T\n")
    out = finish(ops)
    assert gate_calls(ops) == [f"GATE {LANE}"] and "harness gate started" in out
    assert not (ops.sq / f"{LANE}.ship").exists()   # the gate writes the entry from a typed harness exit
    # The gate reads the brief and meta from done/, so they are there before it starts.
    assert (ops.lq / "done" / f"{LANE}.brief").exists() and (ops.lq / "done" / f"{LANE}.meta").exists()
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == "OK"
    assert not (ops.lq / "started" / f"{LANE}.brief").exists()


def test_ship_no_lane_is_not_gated_or_queued(ops):
    ops.write_lane(LANE, "[argon] exit=0 head=abc x", meta="base=origin/main\nship=no\n")
    finish(ops)
    assert gate_calls(ops) == [] and not (ops.sq / f"{LANE}.ship").exists()
    assert (ops.lq / "done" / f"{LANE}.brief").exists()


def test_exit_3_without_a_marker_is_an_explicit_no_change_not_a_silent_done(ops):
    ops.write_lane(LANE, "[argon] exit=3 head=abc x", report="[lane] no commit made")
    out = finish(ops)
    assert "NO_CHANGE" in out
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == "NO_CHANGE"
    assert not (ops.sq / f"{LANE}.ship").exists()


def test_a_permission_denial_is_held_with_an_alert_never_done(ops):
    ops.write_lane(LANE, "[argon] exit=3 head=abc x", report='[argon] FAILED: a permission was auto-denied; the "run_command" permission')
    out = finish(ops)
    assert (ops.lq / "hold" / f"{LANE}.brief").exists() and (ops.lq / "hold" / f"{LANE}.meta").exists()
    assert not (ops.lq / "done" / f"{LANE}.brief").exists()
    assert "ALERT HELD" in out and "permission" in out


def test_an_infra_error_is_requeued_once_then_held_with_an_alert(ops):
    ops.write_lane(LANE, "[argon] exit=3 head=abc x", report="backend returned an empty conversation id", age_s=600)
    out = finish(ops)
    assert (ops.lq / f"{LANE}.brief").exists() and (ops.lq / f".transient-{LANE}").exists()
    assert "INFRA error" in out and not (ops.lq / "hold" / f"{LANE}.brief").exists()
    assert not (ops.lq / "PAUSED").exists()
    # second one in a row: the re-queued lane started again and failed the same way
    (ops.lq / f"{LANE}.brief").rename(ops.lq / "started" / f"{LANE}.brief")
    (ops.logs / f"q-{LANE}.nohup").write_text("backend returned an empty conversation id\n[argon] exit=3 head=abc x\n")
    out = finish(ops)
    assert (ops.lq / "hold" / f"{LANE}.brief").exists() and "ALERT HELD" in out
    assert not (ops.lq / f".transient-{LANE}").exists()


def test_a_fast_failing_lane_pauses_the_runner_and_is_requeued(ops):
    ops.write_lane(LANE, "[argon] exit=1 head=abc x", report="boom", age_s=30)
    out = finish(ops)
    assert (ops.lq / "PAUSED").exists() and (ops.lq / f"{LANE}.brief").exists() and "FAST FAIL" in out


def test_a_slow_failing_lane_is_done_failed_with_an_alert(ops):
    ops.write_lane(LANE, "[argon] exit=1 head=abc x", report="boom", age_s=900)
    out = finish(ops)
    assert not (ops.lq / "PAUSED").exists() and "ALERT FAILED" in out
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == "FAILED"


def test_a_quota_hit_switches_to_claude_and_requeues(ops):
    ops.write_lane(LANE, "[argon] exit=1 head=abc x", report="RESOURCE_EXHAUSTED: usage limit", age_s=900)
    out = finish(ops)
    assert (ops.lq / "ENGINE_CLAUDE").exists() and (ops.lq / f"{LANE}.brief").exists() and "quota hit" in out


def test_a_second_lane_hitting_the_same_quota_is_requeued_too_but_only_once(ops):
    (ops.lq / "ENGINE_CLAUDE").touch()        # the first lane of this quota window already switched
    ops.write_lane(LANE, "[argon] exit=3 head=abc x", report="RESOURCE_EXHAUSTED (code 429): Individual quota reached", age_s=900)
    finish(ops)
    assert (ops.lq / f"{LANE}.brief").exists()
    (ops.lq / f"{LANE}.brief").unlink()
    ops.write_lane(LANE, "[argon] exit=3 head=abc x", report="RESOURCE_EXHAUSTED (code 429): Individual quota reached", age_s=900)
    finish(ops)
    assert not (ops.lq / f"{LANE}.brief").exists()
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == "FAILED"


def test_an_agy_429_marks_the_model_and_does_not_switch_to_claude(ops):
    ops.write_lane(LANE, "[argon] exit=3 head=abc x", age_s=900, meta="base=origin/main\nagy_model=gemini-4-carbon-high\n",
                   report="RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 10m32s.")
    out = finish(ops)
    assert (ops.lq / ".agy-limited-gemini-4-carbon-high").exists() and not (ops.lq / "ENGINE_CLAUDE").exists()
    assert (ops.lq / f"{LANE}.brief").exists() and "rate-limited" in out


def test_routing_skips_a_rate_limited_model(ops):
    (ops.lq / ".agy-limited-gemini-4-carbon-high").touch()
    r = ops.source("lane-runner.sh", 'agy_limited gemini-4-carbon-high && echo LIMITED; agy_limited gemini-4-neon-high || echo FREE')
    assert "LIMITED" in r.stdout and "FREE" in r.stdout


def test_a_report_that_mentions_quotas_is_not_a_quota_hit(ops):
    # 2026-11-26: the planner's own prose ("... rate limit ... quota ... 429 ...") switched lanes to Claude and paused.
    ops.write_lane(LANE, "[argon] exit=3 head=abc x", age_s=60,
                   report="Findings: the agy quota note, a rate limit of 429 per window and usage limit wording.\n[lane] no commit made")
    out = finish(ops)
    assert not (ops.lq / "ENGINE_CLAUDE").exists() and not (ops.lq / "PAUSED").exists()
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == "NO_CHANGE" and "NO_CHANGE" in out


def test_the_real_agy_429_lines_are_a_quota_hit(ops):
    ops.write_lane(LANE, "[argon] exit=3 head=abc x", age_s=900, meta="base=origin/main\nagy_model=gemini-4-carbon-high\n",
                   report="error: Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 10m32s.\n"
                          'AGY_ERROR: {"short_error":"RESOURCE_EXHAUSTED (code 429): Individual quota reached."}')
    out = finish(ops)
    assert (ops.lq / ".agy-limited-gemini-4-carbon-high").exists() and (ops.lq / f"{LANE}.brief").exists()


# ---- review 2026-12-02 item 5 (failure class 15): a usage limit is never "done" ---------------------------------------

@pytest.mark.parametrize("line", [
    "You've hit your 5-hour limit · resets 3am (Europe/Istanbul)",
    "You've hit your weekly limit · resets Dec 4, 9am (Europe/Istanbul)",
    "Claude AI usage limit reached|1796169600",
])
@pytest.mark.parametrize("exit_line", ["[argon] exit=0 head=abc x", "[argon] exit=1 head=abc x",
                                       "[lane] no commit made\n[argon] exit=3 head=abc x"])
def test_a_usage_limit_line_is_its_own_outcome_whatever_the_exit_code(ops, line, exit_line):
    assert outcome(ops, f"working\n{line}\n{exit_line}\n") == "USAGE_LIMIT"


@pytest.mark.parametrize("text", [
    "Findings: the agy quota note, a rate limit of 429 per window and usage limit wording.\n[argon] exit=0 head=abc x\n",
    "- Failure class 15: a lane that hit your 5-hour limit is re-queued\n[argon] exit=0 head=abc x\n",
    "You've hit your 5-hour limit\n" + "report line\n" * 5 + "[argon] exit=0 head=abc x\n",
])
def test_a_report_that_only_names_the_limit_is_not_a_usage_limit(ops, text):
    assert outcome(ops, text) == "OK"


def test_a_long_lane_killed_by_the_usage_limit_is_requeued_unchanged_and_starts_pause_until_the_reset(ops):
    now = int(time.time())
    reset = now + 5400
    ops.write_lane(LANE, "[argon] exit=1 head=abc x", age_s=3 * 3600,
                   meta="base=origin/main\nclaude_model=opus\nlabel=L1-1\nall_time=1\nqueued_as=x\n",
                   report=f"Claude AI usage limit reached|{reset}")
    (ops.lq / "started" / f"{LANE}.brief").write_text("the original brief\n")
    out = finish(ops)
    assert (ops.lq / f"{LANE}.brief").read_text() == "the original brief\n"
    assert (ops.lq / f"{LANE}.meta").read_text() == "base=origin/main\nclaude_model=opus\n"
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == "USAGE_LIMIT_REQUEUED"
    assert (ops.lq / "PAUSED_UNTIL").read_text().split()[0] == str(reset)
    assert "USAGE LIMIT in" in out and not (ops.lq / "PAUSED").exists() and gate_calls(ops) == []
    r = ops.source("lane-runner.sh", "usage_paused && echo PAUSED_NOW")
    assert "PAUSED_NOW" in r.stdout
    # A second hit on the same lane is re-queued again (not FAILED): the limit is not the lane's fault.
    (ops.lq / f"{LANE}.brief").unlink()
    ops.write_lane(LANE, "[argon] exit=1 head=abc x", age_s=900, report=f"Claude AI usage limit reached|{reset}")
    finish(ops)
    assert (ops.lq / f"{LANE}.brief").exists()


def test_the_pause_ends_at_the_reset_time(ops):
    (ops.lq / "PAUSED_UNTIL").write_text(f"{int(time.time()) - 5} usage limit hit by x\n")
    r = ops.source("lane-runner.sh", "usage_paused || echo RUNNING")
    assert "RUNNING" in r.stdout and "usage-limit pause over" in r.stdout and not (ops.lq / "PAUSED_UNTIL").exists()
    r = ops.source("lane-runner.sh", "usage_pause 200 a; usage_pause 100 b; cat \"$Q/PAUSED_UNTIL\"")
    assert r.stdout.split()[0] == "200"


@pytest.mark.parametrize("line,expected", [
    # now = 1796100000 = 2026-12-01 07:40 Europe/Istanbul (UTC+3)
    ("You've hit your 5-hour limit · resets 3pm (Europe/Istanbul)", "2026-12-01 15:00"),
    ("You've hit your 5-hour limit · resets 3am (Europe/Istanbul)", "2026-12-02 03:00"),
    ("You've hit your weekly limit · resets Dec 4, 9:30am (Europe/Istanbul)", "2026-12-04 09:30"),
    ("Claude usage limit reached. Your limit will reset at 11pm (Europe/Istanbul).", "2026-12-01 23:00"),
    ("Claude AI usage limit reached|1796184000", "2026-12-02 07:00"),
    ("usage limit reached", "2026-12-01 08:40"),          # no readable reset: now + NEXUS_USAGE_LIMIT_PAUSE_S
    ("You've hit your weekly limit · resets Jan 1, 2027 at 7pm (Europe/Istanbul)", "2027-01-01 19:00"),
    ("You've hit your weekly limit · resets Jan 1 at 7pm (Europe/Istanbul)", "2027-01-01 19:00"),
    ("You've hit your weekly limit · resets Dec 4, 2026, 9am (Europe/Istanbul)", "2026-12-04 09:00"),
])
def test_the_reset_time_is_read_from_the_line(ops, line, expected):
    r = ops.source("lane-runner.sh", f'usage_reset_epoch "{line}"', extra_env={"NEXUS_NOW_EPOCH": "1796100000"})
    epoch = int(r.stdout.strip())
    got = dt.datetime.fromtimestamp(epoch, dt.timezone(dt.timedelta(hours=3))).strftime("%Y-%m-%d %H:%M")
    assert got == expected


def test_the_loop_waits_while_usage_paused():
    src = (OPS_DIR / "lane-runner.sh").read_text()
    loop = src[src.index("lane_main() {"):]
    assert loop.index("if usage_paused; then start_next_lane codex-only; sleep 60; continue; fi") < loop.index("start_next_lane")


def test_a_running_lane_is_left_alone(ops):
    ops.write_lane(LANE, None, report="working")
    assert finish(ops) == ""
    assert (ops.lq / "started" / f"{LANE}.brief").exists()


def test_worktree_failure_requeues_once_then_alerts(ops):
    brief = ops.lq / "17-sample.brief"
    brief.write_text("b\n")
    (ops.lq / "17-sample.meta").write_text("base=origin/main\n")
    r = ops.source("lane-runner.sh", f'wt_failed "{brief}" 17-sample')
    assert "brief stays queued for one retry" in r.stdout and brief.exists()
    assert (ops.lq / ".wtretry-17-sample").exists()
    r = ops.source("lane-runner.sh", f'wt_failed "{brief}" 17-sample')
    assert "ALERT worktree failed twice" in r.stdout
    assert not brief.exists() and (ops.lq / "done" / "17-sample.brief.FAILED_WORKTREE").exists()
    assert (ops.lq / "done" / "17-sample.meta").exists() and not (ops.lq / ".wtretry-17-sample").exists()


def test_start_next_lane_requeues_a_brief_whose_worktree_cannot_be_created(ops):
    """End to end through start_next_lane: a base ref that does not exist makes `git worktree add` fail."""
    brief = ops.lq / "20261124-1201-G2-D2-p1-bad.brief"
    brief.write_text("b\n")
    (ops.lq / "20261124-1201-G2-D2-p1-bad.meta").write_text("base=refs/heads/does-not-exist\nengine=claude\n")
    ops.fake("ps", "exit 0")   # no engine process running
    for _ in range(2):
        r = ops.source("lane-runner.sh", 'MAX=3; start_next_lane')
        assert r.returncode == 0, r.stderr
    assert (ops.lq / "done" / "20261124-1201-G2-D2-p1-bad.brief.FAILED_WORKTREE").exists()
    assert "ALERT worktree failed twice" in r.stdout


# ---- AGY_ONLY mode (PO decision record 2026-11-26) ---------------------------------------------------------------------

def agy_env(ops, agy_running=0):
    """Stub engines: argon_task_neon.py and claude_task.sh record their arguments; `ps` lists `agy_running` agy lanes."""
    (ops.state / "argon_task_neon.py").write_text("import sys\nopen(sys.argv[sys.argv.index('--log')+1] + '.args','w').write(' '.join(sys.argv))\n"
                                                  "print('[argon] exit=0 head=abc x')\n")
    (ops.state / "claude_task.sh").write_text('echo "CLAUDE $*"\n')
    ops.fake("ps", "".join('echo "/usr/bin/Python /s/argon_task_neon.py --worktree w"\n' for _ in range(agy_running)) + "exit 0")


def queue_brief(ops, name, meta):
    (ops.lq / f"{name}.brief").write_text("b\n")
    (ops.lq / f"{name}.meta").write_text(meta)


def start(ops, name, meta, agy_only=True, agy_running=0, extra=""):
    agy_env(ops, agy_running)
    (ops.lq / "started").mkdir(exist_ok=True)
    if agy_only:
        (ops.lq / "AGY_ONLY").touch()
    queue_brief(ops, name, meta)
    r = ops.source("lane-runner.sh", f"MAX=3; {extra}\nstart_next_lane")
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_agy_only_routes_a_pin_claude_lane_to_agy(ops):
    out = start(ops, "20261126-1300-G5-D5-p1-pinned", "base=main\nengine=claude\npin_claude=1\nclaude_model=sonnet\n")
    assert "gemini-4-neon-medium" in out and "claude" not in out.replace("pin_claude", "")


def test_without_agy_only_pin_claude_still_runs_on_claude(ops):
    out = start(ops, "20261126-1300-G5-D5-p1-pinned", "base=main\nengine=claude\npin_claude=1\nclaude_model=sonnet\n", agy_only=False)
    assert "(claude sonnet" in out


def test_agy_only_ignores_engine_claude_and_agy_off(ops):
    (ops.lq / "ENGINE_CLAUDE").touch(); (ops.lq / "AGY_OFF").touch()
    out = start(ops, "20261126-1300-G5-D5-fix-x", "base=main\n")
    assert "gemini-4-neon-medium" in out


def test_agy_only_sends_a_state_sync_lane_to_agy_not_claude(ops):
    out = start(ops, "20261126-1300-G5-D5-state-sync", "base=main\nengine=claude\nclaude_model=sonnet\n")
    assert "gemini-4-neon-high" in out


def test_agy_only_lifts_the_half_and_half_slot_cap(ops):
    # Two agy lanes already run (MAX 3): normally the third spills to Claude, under AGY_ONLY it stays on agy.
    out = start(ops, "20261126-1300-G5-D5-p1-third", "base=main\n", agy_running=2)
    assert "gemini-4-neon-medium" in out
    ops.lq.joinpath("AGY_ONLY").unlink()
    for f in ops.lq.glob("20261126*"):
        f.unlink()
    out = start(ops, "20261126-1301-G6-D6-p1-fourth", "base=main\n", agy_only=False, agy_running=2)
    assert "(claude" in out


def test_explicit_gemini_model_in_the_meta_is_honored_by_an_agy_lane(ops):
    out = start(ops, "20261126-1300-G5-D5-p1-explicit", "base=main\nengine=agy\nmodel=gemini-4-neon-xhigh\n", agy_only=False)
    assert "gemini-4-neon-xhigh" in out and "carbon" not in out
    args = next(ops.logs.glob("q-*.log.args")).read_text()
    assert "--model gemini-4-neon-xhigh --effort xhigh" in args


def test_without_a_model_line_the_lane_name_still_routes(ops):
    out = start(ops, "20261126-1300-G5-D5-p1-named", "base=main\nengine=agy\n", agy_only=False)
    assert "gemini-4-neon-medium" in out


def test_agy_only_with_every_model_rate_limited_keeps_the_brief_queued(ops):
    for m in ("gemini-4-carbon-high", "gemini-4-neon-high", "gemini-4-neon-medium", "gemini-4-hydrogen-high"):
        (ops.lq / f".agy-limited-{m}").touch()
    out = start(ops, "20261126-1300-G5-D5-p1-limited", "base=main\nengine=claude\npin_claude=1\n")
    assert "stays queued" in out and (ops.lq / "20261126-1300-G5-D5-p1-limited.brief").exists()
    assert not (ops.lq / "ENGINE_CLAUDE").exists()


def test_agy_only_quota_hit_never_creates_engine_claude(ops):
    (ops.lq / "AGY_ONLY").touch()
    ops.write_lane(LANE, "[argon] exit=3 head=abc x", age_s=900, meta="base=origin/main\nagy_model=gemini-4-carbon-high\n",
                   report="error: Individual quota reached. Resets in 10m32s.")
    finish(ops)
    assert not (ops.lq / "ENGINE_CLAUDE").exists() and (ops.lq / f"{LANE}.brief").exists()
    assert (ops.lq / ".agy-limited-gemini-4-carbon-high").exists()


def planner_setup(ops, agy_only=True):
    (ops.state / "refill-p1.template").write_text("# Planner\nWrite 3 to 6 lane briefs into the lane queue.\n")
    (ops.lq / "NO_REFILL").touch()
    if agy_only:
        (ops.lq / "AGY_ONLY").touch()
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    (ops.lq / "hold").mkdir(exist_ok=True)
    (ops.lq / "hold" / "20261125-0900-G1-D1-held-one.brief").write_text("x\n")
    # QUEUE.md lives on origin/main
    (ops.repo / "project").mkdir(exist_ok=True)
    (ops.repo / "project" / "QUEUE.md").write_text("QUEUE-MARKER-LINE\n")
    ops.git(ops.repo, "add", "-A"); ops.git(ops.repo, "commit", "-q", "-m", "q")
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "HEAD")


def test_agy_only_planner_brief_carries_the_inlined_state_and_runs_on_agy(ops):
    planner_setup(ops)
    r = ops.source("lane-runner.sh", "maybe_refill")
    assert r.returncode == 0, r.stderr
    brief = next(ops.lq.glob("*refill-p1.brief")).read_text()
    meta = next(ops.lq.glob("*refill-p1.meta")).read_text()
    assert "QUEUE-MARKER-LINE" in brief and "held-one" in brief and "### status.sh" in brief and "planner-out/" in brief
    assert "All required ops state is already provided inline below; do NOT call read_file on paths outside your current worktree." in brief
    assert "exactly 3 lane briefs" in brief and len(brief) < 45000
    assert "engine=agy" in meta and "planner_out=1" in meta and "pin_claude" not in meta and "adddir" not in meta
    assert "claude_model" not in meta


def test_without_agy_only_the_planner_stays_on_claude(ops):
    planner_setup(ops, agy_only=False)
    ops.source("lane-runner.sh", "maybe_refill")
    brief = next(ops.lq.glob("*refill-p1.brief")).read_text()
    meta = next(ops.lq.glob("*refill-p1.meta")).read_text()
    assert "QUEUE-MARKER-LINE" not in brief and "engine=claude" in meta and "pin_claude=1" in meta and "adddir=" in meta


def test_a_finished_planner_lane_moves_planner_out_into_the_lane_queue(ops):
    (ops.lq / "AGY_ONLY").touch()
    wt = ops.codo / f"nexus-q-{LANE}"
    (wt / "planner-out").mkdir(parents=True)
    for i in (1, 2):
        (wt / "planner-out" / f"job{i}.brief").write_text(f"brief {i}\n")
        (wt / "planner-out" / f"job{i}.meta").write_text("base=origin/main\nallow_paths=1\npin_claude=1\nadddir=/x\nship=no\n")
    ops.write_lane(LANE, "[argon] exit=0 head=abc x", meta="base=origin/main\nship=no\nplanner_out=1\n")
    finish(ops)
    briefs = sorted(ops.lq.glob("2*-job*.brief"))
    assert len(briefs) == 2 and briefs[0].read_text().startswith("brief")
    meta = briefs[0].with_suffix(".meta").read_text()
    assert "base=origin/main" in meta and "engine=agy" in meta and "ship=no" in meta
    assert "allow_paths" not in meta and "pin_claude" not in meta and "adddir" not in meta


def test_the_lane_runner_re_executes_itself_only_when_its_script_changed(ops, tmp_path):
    script = tmp_path / "lane-runner.sh"
    script.write_text("echo one\n")
    body = (f'LANE_SELF="{script}"; LANE_SELF_SUM=$(script_sum "$LANE_SELF"); lane_reexec() {{ echo REEXEC; }}\n'
            'lane_self_check; echo "after-unchanged"\n'
            f'echo two >> "{script}"; lane_self_check; echo "after-changed"')
    r = ops.source("lane-runner.sh", body)
    assert r.stdout.split() .count("REEXEC") == 1 and "after-unchanged" in r.stdout
    assert r.stdout.index("after-unchanged") < r.stdout.index("REEXEC")


@pytest.mark.parametrize("lane_name,meta,expected", [
    ("20261126-1300-G5-D5-docs-update", "base=main\n", "gemini-4-hydrogen-high"),
    ("20261126-1300-G5-D5-checklist-audit", "base=main\n", "gemini-4-hydrogen-high"),
    ("20261126-1300-G5-D5-p1-feature", "base=main\n", "gemini-4-neon-medium"),
    ("20261126-1300-G5-D5-refill-p1", "base=main\n", "gemini-4-neon-medium"),
    ("20261126-1300-G5-D5-misc-job", "base=main\n", "gemini-4-neon-medium"),
    ("20261126-1300-G5-D5-p1-deep", "base=main\nmodel=gemini-4-carbon-high\n", "gemini-4-carbon-high"),
])
def test_minimum_required_model_routing_by_lane_name_and_explicit_meta(ops, lane_name, meta, expected):
    out = start(ops, lane_name, meta)
    assert f"({expected}," in out
    args = next(ops.logs.glob("q-*.log.args")).read_text()
    assert f"--model {expected}" in args


@pytest.mark.parametrize("lane_name", [
    "20261126-1300-G5-D5-p1-fallback",
    "20261126-1300-G5-D5-docs-fallback",
])
def test_rate_limit_fallback_from_neon_or_hydrogen_never_escalates_to_carbon(ops, lane_name):
    for m in ("gemini-4-hydrogen-high", "gemini-4-neon-medium", "gemini-4-neon-high"):
        (ops.lq / f".agy-limited-{m}").touch()
    out = start(ops, lane_name, "base=main\n")
    assert "stays queued" in out and "gemini-4-carbon-high" not in out
    assert (ops.lq / f"{lane_name}.brief").exists()


def test_rate_limit_fallback_order_moves_down_and_sideways_never_up_to_carbon(ops):
    (ops.lq / ".agy-limited-gemini-4-neon-medium").touch()
    out = start(ops, "20261126-1300-G5-D5-p1-down", "base=main\n")
    assert "-> 20261126-1300-G5-D5-p1-down on gemini-4-hydrogen-high" in out
    assert "(gemini-4-hydrogen-high," in out


def test_agy_only_planner_brief_emits_explicit_minimum_model_tier_table(ops):
    planner_setup(ops)
    r = ops.source("lane-runner.sh", "maybe_refill")
    assert r.returncode == 0, r.stderr
    brief = next(ops.lq.glob("*refill-p1.brief")).read_text()
    for tier in ("gemini-4-hydrogen-high", "gemini-4-neon-medium", "gemini-4-neon-high", "gemini-4-carbon-high"):
        assert tier in brief
    assert "Always write an explicit model=" in brief


def test_waiting_briefs_start_by_prio_then_by_name(ops):
    # 2026-12-24: a repair with prio=1 waited behind four older briefs because only the name was sorted.
    for name, meta in (("20261224-0800-G1-D1-plain", "base=main\n"), ("20261224-0801-G2-D2-second", "prio=2\n"),
                       ("20261224-0900-G3-D3-first-late", "prio=1\n"), ("20261224-0802-G4-D4-no-meta", None),
                       ("20261224-0803-G5-D5-first-early", "prio=1\n"), ("20261224-0700-G6-D6-odd", "prio=high\n")):
        (ops.lq / f"{name}.brief").write_text("x\n")
        if meta is not None:
            (ops.lq / f"{name}.meta").write_text(meta)
    r = ops.source("lane-runner.sh", "brief_order")
    assert r.returncode == 0, r.stderr
    assert [Path(p).stem[14:16] for p in r.stdout.split()] == ["G5", "G3", "G2", "G6", "G1", "G4"]
    assert "for b in $(brief_order)" in (OPS_DIR / "lane-runner.sh").read_text()


def test_start_next_lane_removes_zero_commit_leftover_branch_and_creates_worktree(ops):
    name = "20261126-1300-G5-D5-p1-stale"
    wt = ops.codo / f"nexus-q-{name}"
    ops.git(ops.repo, "worktree", "add", "-q", "-b", f"lane/q-{name}", str(wt), "main")
    out = start(ops, name, "base=main\n")
    assert "removed zero-commit leftover branch" in out
    assert f"started L20261126-5 #5 {name}" in out
    assert (ops.lq / "started" / f"{name}.brief").exists()
    assert wt.exists()


def test_start_next_lane_refuses_to_delete_leftover_branch_with_commits(ops):
    name = "20261126-1300-G5-D5-p1-precious"
    wt = ops.codo / f"nexus-q-{name}"
    ops.git(ops.repo, "worktree", "add", "-q", "-b", f"lane/q-{name}", str(wt), "main")
    (wt / "work.txt").write_text("keep me\n")
    ops.git(wt, "add", "work.txt")
    ops.git(wt, "commit", "-q", "-m", "valuable work")
    out = start(ops, name, "base=main\n")
    assert "removed zero-commit leftover branch" not in out
    assert "brief stays queued for one retry" in out
    assert "valuable work" in ops.git(ops.repo, "log", "-1", "--pretty=%s", f"lane/q-{name}")


# ---- after=<lane name> in a brief's .meta (2026-12-01) -------------------------------------------------------------------

DEP = "20261130-2258-G1339-D175-p1-dependency"
DEPENDENT = "20261201-0800-G1400-D1-p1-dependent"


def ship_marker(ops, folder, name=DEP):
    d = ops.sq / folder if folder else ops.sq
    d.mkdir(exist_ok=True)
    (d / f"{name}.ship").write_text(f"name={name}\n")


def test_a_brief_whose_after_lane_has_not_shipped_stays_queued_without_an_alert(ops):
    ship_marker(ops, "")   # still in the ship queue: known, not shipped
    out = start(ops, DEPENDENT, f"base=main\nafter={DEP}\n")
    assert "started" not in out and "ALERT" not in out
    assert (ops.lq / f"{DEPENDENT}.brief").exists() and not (ops.lq / "started" / f"{DEPENDENT}.brief").exists()


def test_a_brief_starts_once_its_after_lane_is_in_ship_queue_done(ops):
    ship_marker(ops, "done")
    out = start(ops, DEPENDENT, f"base=main\nafter={DEP}\n")
    assert f"started L20261201-1 #1400 {DEPENDENT}" in out
    assert (ops.lq / "started" / f"{DEPENDENT}.brief").exists()


def test_every_after_line_must_have_shipped(ops):
    ship_marker(ops, "done")
    other = "20261130-2300-G1340-D176-p1-second"
    ship_marker(ops, "", other)   # the second lane is still in the ship queue
    out = start(ops, DEPENDENT, f"base=main\nafter={DEP}\nafter={other}\n")
    assert "started" not in out and (ops.lq / f"{DEPENDENT}.brief").exists()
    (ops.sq / "done" / f"{other}.ship").write_text("x\n")
    out = start(ops, DEPENDENT, f"base=main\nafter={DEP}\nafter={other}\n")
    assert f"{DEPENDENT}" in out and "started" in out


def test_a_waiting_brief_does_not_block_a_later_brief(ops):
    ship_marker(ops, "")
    later = "20261201-0801-G1401-D2-p1-free"
    (ops.lq / f"{later}.brief").write_text("b\n")
    (ops.lq / f"{later}.meta").write_text("base=main\n")
    out = start(ops, DEPENDENT, f"base=main\nafter={DEP}\n")
    assert f"started L20261201-2 #1401 {later}" in out and (ops.lq / f"{DEPENDENT}.brief").exists()


@pytest.mark.parametrize("folder,reason", [("failed", "dependency-in-ship-queue-failed"),
                                           ("superseded", "dependency-in-ship-queue-superseded")])
def test_an_after_lane_in_failed_or_superseded_alerts_once_and_keeps_the_brief(ops, folder, reason):
    ship_marker(ops, folder)
    out = start(ops, DEPENDENT, f"base=main\nafter={DEP}\n")
    assert f"ALERT AFTER-BLOCKED {DEPENDENT} {DEP} {reason}" in out
    again = ops.source("lane-runner.sh", "MAX=3; start_next_lane").stdout
    assert "ALERT" not in again and (ops.lq / f"{DEPENDENT}.brief").exists()


def test_an_unknown_after_lane_alerts_only_after_six_hours(ops):
    out = start(ops, DEPENDENT, f"base=main\nafter={DEP}\n")
    assert "ALERT" not in out and (ops.lq / f".after-{DEPENDENT}.unknown.{DEP}").exists()
    marker = ops.lq / f".after-{DEPENDENT}.unknown.{DEP}"
    old = marker.stat().st_mtime - 7 * 3600
    os.utime(marker, (old, old))
    out = ops.source("lane-runner.sh", "MAX=3; start_next_lane").stdout
    assert f"ALERT AFTER-BLOCKED {DEPENDENT} {DEP} dependency-unknown-over-6h" in out
    assert "ALERT" not in ops.source("lane-runner.sh", "MAX=3; start_next_lane").stdout
    assert (ops.lq / f"{DEPENDENT}.brief").exists()


def test_a_dependency_known_in_the_lane_queue_is_pending_not_unknown(ops):
    queue_brief(ops, DEP, "base=main\n")
    r = ops.source("lane-runner.sh", f"after_state {DEP}")
    assert r.stdout.strip() == "pending"
    assert ops.source("lane-runner.sh", "after_state 20200101-0000-G1-D1-nothing").stdout.strip() == "unknown"


def test_status_counts_briefs_waiting_after_and_the_waiter_still_sees_free_lanes_as_idle(ops):
    queue_brief(ops, DEPENDENT, f"base=main\nafter={DEP}\n")
    r = ops.bash(f'bash "{OPS_DIR}/status.sh"')
    assert "briefs waiting after=: 1" in r.stdout
    ship_marker(ops, "done")
    assert "briefs waiting after=: 0" in ops.bash(f'bash "{OPS_DIR}/status.sh"').stdout
    queue_brief(ops, DEPENDENT, f"base=main\nafter=20200101-0000-G1-D1-never\n")
    ops.fake("ps", "exit 0")
    r = ops.source("ayyas-waiter.sh", "briefs_waiting")
    assert r.stdout.strip() == "0"


@pytest.mark.parametrize("value", ["G2001", "20261207-2328-G2001", "2026-12-07-G1-D1-x", "lane name"])
def test_a_malformed_after_value_alerts_once_and_keeps_the_brief_queued(ops, value):
    ship_marker(ops, "done")   # a well-formed second dependency that is met must not let the brief start
    out = start(ops, DEPENDENT, f"base=main\nafter={DEP}\nafter={value}\n")
    shown = value.replace(" ", "")
    assert f"ALERT AFTER-MALFORMED {DEPENDENT} {shown}" in out and "started" not in out
    assert (ops.lq / f"{DEPENDENT}.brief").exists()
    again = ops.source("lane-runner.sh", "MAX=3; start_next_lane").stdout
    assert "ALERT" not in again and (ops.lq / f"{DEPENDENT}.brief").exists()


def test_a_failed_dependency_alerts_on_the_first_pass_not_after_the_unknown_window(ops):
    ship_marker(ops, "failed")
    out = start(ops, DEPENDENT, f"base=main\nafter={DEP}\n")
    assert f"ALERT AFTER-BLOCKED {DEPENDENT} {DEP} dependency-in-ship-queue-failed" in out
    assert not list(ops.lq.glob(".after-*.unknown.*"))


def agy_started_args(ops, name):
    return (ops.logs / f"q-{name}.log.args").read_text() if (ops.logs / f"q-{name}.log.args").exists() else ""


AGY_NAME = "20261207-2330-G9-D1-docs-agy-path"


def start_with_brief(ops, text, name=AGY_NAME, meta="base=main\nengine=agy\nmodel=gemini-4-neon-medium\n"):
    agy_env(ops)
    (ops.lq / "started").mkdir(exist_ok=True)
    (ops.lq / f"{name}.brief").write_text(text)
    (ops.lq / f"{name}.meta").write_text(meta)
    r = ops.source("lane-runner.sh", "MAX=3; start_next_lane")
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.mark.parametrize("path", ["/Users/someone/ops/state.txt", "/private/var/x/y", "/tmp/notes.md", "~/ops/state.txt"])
def test_a_brief_citing_an_outside_absolute_path_is_rerouted_from_agy_to_claude_sonnet(ops, path):
    out = start_with_brief(ops, f"Read {path}, then fix.\n")
    assert f"NOTE AGY-PATH {AGY_NAME} -> claude {path}" in out
    assert "(claude sonnet" in out and "gemini-4-" not in out
    meta = (ops.lq / "started" / f"{AGY_NAME}.meta").read_text()
    assert "claude_model=sonnet" in meta


def test_a_brief_without_outside_paths_stays_on_agy(ops):
    out = start_with_brief(ops, "Edit tools/x.sh and docs/y.md only.\nRelative ui2/tmp/z is fine.\n")
    assert "AGY-PATH" not in out and "gemini-4-neon-medium" in out


def test_a_path_inside_the_future_worktree_is_not_outside(ops):
    wt = f"{ops.codo}/nexus-q-{AGY_NAME}"
    out = start_with_brief(ops, f"Read {wt}/docs/a.md\n")
    assert "AGY-PATH" not in out and "gemini-4-" in out


def test_a_bash_command_line_is_not_a_cited_path(ops):
    text = ("Reserve the number first:\n"
            "bash /Users/someone/ops-scripts/reserve-migration.sh my-lane\n"
            "  $ bash ~/ops-scripts/x.sh\n"
            "- `bash /tmp/y.sh`\n")
    out = start_with_brief(ops, text)
    assert "AGY-PATH" not in out and "gemini-4-" in out
    out = start_with_brief(ops, text + "Also read /Users/someone/other.txt.\n", name="20261207-2331-G10-D2-docs-agy-path2")
    assert "NOTE AGY-PATH 20261207-2331-G10-D2-docs-agy-path2 -> claude /Users/someone/other.txt" in out


def test_a_path_after_bash_mid_sentence_is_a_command_not_a_cited_path(ops):
    text = "Get the number from `bash /Users/someone/ops-scripts/reserve-migration.sh my-lane` and use it.\n"
    out = start_with_brief(ops, text)
    assert "AGY-PATH" not in out and "gemini-4-" in out
    out = start_with_brief(ops, text + "Run bash /tmp/a.sh then read /tmp/b.txt.\n", name="20261207-2332-G11-D3-docs-agy-path3")
    assert "NOTE AGY-PATH 20261207-2332-G11-D3-docs-agy-path3 -> claude /tmp/b.txt" in out


def test_an_outside_path_never_blocks_a_claude_lane_or_changes_its_model(ops):
    out = start_with_brief(ops, "Read /tmp/x\n", meta="base=main\nengine=claude\npin_claude=1\nclaude_model=opus\n")
    assert "AGY-PATH" not in out and "(claude opus" in out


def _wait_agy_args(ops, name):
    args_path = ops.logs / f"q-{name}.log.args"
    for _ in range(100):
        if args_path.exists() and args_path.read_text().strip():
            return args_path.read_text()
        time.sleep(0.05)
    return agy_started_args(ops, name)


@pytest.mark.parametrize("path", ["/Users/someone/ops/state.txt", "/private/var/x/y", "/tmp/notes.md", "~/ops/state.txt"])
def test_agy_only_blocks_outside_path_route_to_claude_and_keeps_engine_agy(ops, path):
    (ops.lq / "AGY_ONLY").touch()
    out = start_with_brief(ops, f"Read {path}, then fix.\n")
    assert f"NOTE AGY-PATH {AGY_NAME} cites {path} -- AGY_ONLY, stays on agy" in out
    assert "-> claude" not in out and "(claude" not in out
    assert "(gemini-4-neon-medium," in out
    meta = (ops.lq / "started" / f"{AGY_NAME}.meta").read_text()
    assert "agy_model=gemini-4-neon-medium" in meta and "claude_model" not in meta
    assert "--model gemini-4-neon-medium" in _wait_agy_args(ops, AGY_NAME)
    assert "CLAUDE " not in (ops.logs / f"q-{AGY_NAME}.nohup").read_text()


def test_agy_only_planner_brief_citing_outside_template_path_stays_on_agy(ops):
    ops.git(ops.repo, "remote", "add", "origin", str(ops.repo))
    planner_setup(ops, agy_only=True)
    (ops.state / "refill-p1.template").write_text("# Planner\nInspect ~/ops-scripts/lane-queue and write 3 to 6 lane briefs.\n")
    r = ops.source("lane-runner.sh", "maybe_refill")
    assert r.returncode == 0, r.stderr
    rn = next(ops.lq.glob("*refill-p1.brief")).stem
    agy_env(ops)
    started = ops.source("lane-runner.sh", "MAX=3; start_next_lane")
    assert started.returncode == 0, started.stderr
    assert f"NOTE AGY-PATH {rn} cites ~/ops-scripts/lane-queue -- AGY_ONLY, stays on agy" in started.stdout
    assert "(gemini-4-neon-medium," in started.stdout and "(claude" not in started.stdout
    assert "--model gemini-4-neon-medium" in _wait_agy_args(ops, rn)


def test_agy_only_keeps_ship_runner_port_and_fix_lanes_with_outside_paths_on_agy(ops):
    ops.git(ops.repo, "remote", "add", "origin", str(ops.repo))
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    (ops.state / "lane-common-rules.md").write_text("## Common rules\n")
    for sub in ("failed", "reland"):
        (ops.sq / sub).mkdir(exist_ok=True)
    (ops.sq / "reland" / f"{LANE}.ship").write_text(f"branch=main\nname={LANE}\n")
    queued = ops.source("ship-runner.sh", f'queue_port "{LANE}" main main reland')
    assert queued.returncode == 0, queued.stderr
    port_brief = next(ops.lq.glob("*-port-*.brief"))
    port_name = port_brief.stem
    port_brief.write_text(port_brief.read_text() + "\nDiagnostic note: /tmp/conflict-note.txt\n")

    # Combine AGY_ONLY with ENGINE_CLAUDE, AGY_OFF, slot cap full (2 of 3) and primary model rate-limited.
    (ops.lq / "AGY_ONLY").touch()
    (ops.lq / "ENGINE_CLAUDE").touch()
    (ops.lq / "AGY_OFF").touch()
    (ops.lq / ".agy-limited-gemini-4-neon-medium").touch()
    agy_env(ops, agy_running=2)
    started = ops.source("lane-runner.sh", "MAX=3; start_next_lane")
    assert started.returncode == 0, started.stderr
    assert f"NOTE AGY-PATH {port_name} cites /tmp/conflict-note.txt -- AGY_ONLY, stays on agy" in started.stdout
    assert "(gemini-4-hydrogen-high," in started.stdout and "(claude" not in started.stdout
    assert "--model gemini-4-hydrogen-high" in _wait_agy_args(ops, port_name)

    ship_file = ops.sq / f"{LANE}.ship"
    ship_file.write_text(f"branch=main\nname={LANE}\n")
    failed = ops.source(
        "ship-runner.sh",
        f'ok=("{ship_file}"); why="unit tests did not pass (/tmp/fix-note.txt)"; fail_item "{ship_file}" "{LANE}" B99',
    )
    assert failed.returncode == 0, failed.stderr
    fix_name = next(ops.lq.glob("*-fix-*.brief")).stem
    started_fix = ops.source("lane-runner.sh", "MAX=3; start_next_lane")
    assert started_fix.returncode == 0, started_fix.stderr
    assert f"NOTE AGY-PATH {fix_name} cites /tmp/fix-note.txt -- AGY_ONLY, stays on agy" in started_fix.stdout
    assert "(gemini-4-hydrogen-high," in started_fix.stdout and "(claude" not in started_fix.stdout
    assert "--model gemini-4-hydrogen-high" in _wait_agy_args(ops, fix_name)


def test_p1_port_and_fix_lanes_stay_on_claude_when_claude_has_quota(ops):
    """PO 2026-11-30: product (P1), port and fix lanes run on Claude; agy only for mechanical work and reviews."""
    for name in ("20261126-1300-G5-D5-p1-product", "20261126-1300-G5-D5-port-x", "20261126-1300-G5-D5-fix-y"):
        out = start(ops, name, "base=main\n", agy_only=False)
        assert "gemini-4-" not in out, (name, out)


# ---- failure class 27: signal-killed lane (SIGTERM 143 / SIGKILL 137) saves WIP and continues once -------------------

def _make_lane_wt(ops, name=LANE, base="main"):
    wt = ops.codo / f"nexus-q-{name}"
    ops.git(ops.repo, "worktree", "add", "-q", "-b", f"lane/q-{name}", str(wt), base)
    return wt


@pytest.mark.parametrize("code", ["143", "137"])
def test_signal_killed_with_changes_commits_wip_and_queues_continuation(ops, code):
    wt = _make_lane_wt(ops)
    (wt / "README.md").write_text("edited by killed lane\n")
    (wt / "new_file.txt").write_text("untracked work\n")
    meta = ("base=main\nengine=claude\nclaude_model=opus\neffort=high\nprio=1\n"
            "allow_paths=1\napproved=po 2026-12-01\nlabel=L1-1\nall_time=1\nqueued_as=p1-sample\n")
    brief_path = ops.write_lane(LANE, f"[argon] exit={code} head=abc x", meta=meta, age_s=60)
    brief_path.write_text("original task brief\n")

    out = finish(ops)
    queued = list(ops.lq.glob("*.brief"))
    assert len(queued) == 1
    new_lane = queued[0].stem
    assert f"SIGNAL-KILLED {LANE} exit={code} -> WIP saved, continued as {new_lane}" in out
    assert "ALERT FAILED" not in out and not (ops.lq / "PAUSED").exists() and gate_calls(ops) == []
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == "SIGNAL_KILLED_REQUEUED"

    # WIP commit landed on the lane branch with both tracked and untracked changes, and old worktree was cleaned up.
    assert ops.git(ops.repo, "log", "-1", "--pretty=%s", f"lane/q-{LANE}") == f"WIP {LANE}: saved after signal exit {code}"
    assert ops.git(ops.repo, "show", f"lane/q-{LANE}:new_file.txt") == "untracked work"
    assert not wt.exists()

    # Continuation brief starts with the WIP notice followed by the original brief; meta keeps engine/model/prio, drops class 6 keys.
    cont_brief = queued[0].read_text()
    assert cont_brief.startswith("CONTINUATION: the previous run was killed by a signal; its work is in HEAD (WIP commit); do not start over")
    assert cont_brief.endswith("original task brief\n")
    cont_meta = queued[0].with_suffix(".meta").read_text()
    assert f"base=lane/q-{LANE}\n" in cont_meta and f"continuation_of={LANE}\n" in cont_meta
    for kept in ("engine=claude\n", "claude_model=opus\n", "effort=high\n", "prio=1\n"):
        assert kept in cont_meta
    for dropped in ("allow_paths", "approved", "label=", "all_time=", "queued_as="):
        assert dropped not in cont_meta

    # Starting the continuation lane checks out the WIP commit in its new worktree.
    agy_env(ops, 0)
    r = ops.source("lane-runner.sh", "MAX=3; start_next_lane")
    assert r.returncode == 0, r.stderr
    assert (ops.codo / f"nexus-q-{new_lane}" / "new_file.txt").read_text() == "untracked work\n"
    assert (ops.codo / f"nexus-q-{new_lane}" / "README.md").read_text() == "edited by killed lane\n"


def test_signal_killed_clean_tree_queues_continuation_from_base_unchanged(ops):
    wt = _make_lane_wt(ops)
    base_sha = ops.git(ops.repo, "rev-parse", "main")
    meta = "base=main\nengine=agy\nmodel=gemini-4-neon-medium\nprio=1\nallow_paths=1\napproved=po\n"
    brief_path = ops.write_lane(LANE, "[argon] exit=143 head=abc x", meta=meta, age_s=900)
    brief_path.write_text("clean tree brief\n")

    out = finish(ops)
    queued = list(ops.lq.glob("*.brief"))
    assert len(queued) == 1
    new_lane = queued[0].stem
    assert f"SIGNAL-KILLED {LANE} exit=143 -> clean tree, continued as {new_lane}" in out
    assert "ALERT FAILED" not in out and not wt.exists()
    assert ops.git(ops.repo, "rev-parse", "main") == base_sha
    cont_meta = queued[0].with_suffix(".meta").read_text()
    assert "base=main\n" in cont_meta and f"continuation_of={LANE}\n" in cont_meta
    assert "engine=agy\n" in cont_meta and "model=gemini-4-neon-medium\n" in cont_meta and "prio=1\n" in cont_meta
    assert "allow_paths" not in cont_meta and "approved" not in cont_meta
    cont_brief = queued[0].read_text()
    assert cont_brief.startswith("CONTINUATION: the previous run was killed by a signal")
    assert cont_brief.endswith("clean tree brief\n")


def test_signal_killed_clean_tree_with_prior_commit_keeps_lane_branch_as_base(ops):
    wt = _make_lane_wt(ops)
    (wt / "committed.txt").write_text("already committed\n")
    ops.git(wt, "add", "committed.txt")
    ops.git(wt, "commit", "-q", "-m", "partial work")
    brief_path = ops.write_lane(LANE, "[argon] exit=137 head=abc x", meta="base=main\nengine=claude\n", age_s=900)
    brief_path.write_text("prior commit brief\n")

    finish(ops)
    queued = list(ops.lq.glob("*.brief"))
    assert len(queued) == 1
    assert f"base=lane/q-{LANE}\n" in queued[0].with_suffix(".meta").read_text()
    assert queued[0].read_text().startswith("CONTINUATION: the previous run was killed by a signal; its work is in HEAD (WIP commit); do not start over")


def test_signal_killed_second_death_is_held_with_alert(ops):
    wt1 = _make_lane_wt(ops)
    (wt1 / "step1.txt").write_text("first run\n")
    ops.write_lane(LANE, "[argon] exit=143 head=abc x", meta="base=main\nengine=claude\nclaude_model=opus\n", age_s=900)
    finish(ops)

    cont_brief = next(ops.lq.glob("*.brief"))
    new_lane = cont_brief.stem
    agy_env(ops, 0)
    r = ops.source("lane-runner.sh", "MAX=3; start_next_lane")
    assert r.returncode == 0, r.stderr

    wt2 = ops.codo / f"nexus-q-{new_lane}"
    (wt2 / "step2.txt").write_text("second run before kill\n")
    # The stub engine runs in a background nohup process that truncates and writes this log; wait for it to finish
    # so it cannot overwrite the simulated death line below (a race that left the lane looking RUNNING).
    nohup_log = ops.logs / f"q-{new_lane}.nohup"
    for _ in range(100):
        if nohup_log.exists() and nohup_log.read_text().strip():
            break
        time.sleep(0.1)
    time.sleep(0.2)
    nohup_log.write_text("\n[argon] exit=143 head=def x\n")

    out = finish(ops, name=new_lane)
    assert "ALERT HELD" in out and "second signal death" in out and "continued as" not in out
    assert (ops.lq / "hold" / f"{new_lane}.brief").exists() and (ops.lq / "hold" / f"{new_lane}.meta").exists()
    assert list(ops.lq.glob("*.brief")) == []
    # Even on second death, uncommitted work was saved to the continuation branch before holding.
    assert ops.git(ops.repo, "log", "-1", "--pretty=%s", f"lane/q-{new_lane}") == f"WIP {new_lane}: saved after signal exit 143"


def test_signal_killed_with_usage_limit_text_takes_class_15_path(ops):
    wt = _make_lane_wt(ops)
    (wt / "dirty.txt").write_text("uncommitted\n")
    reset = int(time.time()) + 5400
    brief_path = ops.write_lane(LANE, "[argon] exit=143 head=abc x", age_s=3600,
                                meta="base=main\nclaude_model=opus\nlabel=L1-1\nall_time=1\nqueued_as=x\n",
                                report=f"Claude AI usage limit reached|{reset}")
    brief_path.write_text("original usage limit brief\n")

    out = finish(ops)
    assert "USAGE LIMIT in" in out and "SIGNAL-KILLED" not in out
    assert (ops.lq / f"{LANE}.brief").read_text().endswith("\n\noriginal usage limit brief\n")
    assert f"base=lane/kept-{LANE}-1\n" in (ops.lq / f"{LANE}.meta").read_text()   # class 57: the uncommitted work is kept
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == "USAGE_LIMIT_REQUEUED"
    assert (ops.lq / "PAUSED_UNTIL").read_text().split()[0] == str(reset)
    assert len(list(ops.lq.glob("*.brief"))) == 1
    assert "WIP" not in ops.git(ops.repo, "log", "-1", "--pretty=%s")


# ---- dead wrapper: no exit line and the recorded wrapper pid is gone (2026-12-07 G1986-G1988) ---------------------

def _dead_pid():
    import subprocess
    p = subprocess.Popen(["true"])
    p.wait()
    return p.pid


def test_dead_wrapper_without_exit_line_is_requeued_once(ops):
    _make_lane_wt(ops)
    brief_path = ops.write_lane(LANE, None, meta="base=main\nengine=claude\nclaude_model=opus\n", age_s=900)
    brief_path.write_text("the brief\n")
    past = time.time() - 900
    os.utime(brief_path, (past, past))
    pid = _dead_pid()
    (ops.logs / f"q-{LANE}.pid").write_text(f"{pid}\n")
    out = finish(ops)
    assert f"DEAD WRAPPER {LANE}: no exit line and wrapper pid {pid} gone after" in out
    queued = list(ops.lq.glob("*.brief"))
    assert len(queued) == 1 and queued[0].read_text().startswith("CONTINUATION: the previous run was killed by a signal")
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == "SIGNAL_KILLED_REQUEUED"
    assert not (ops.logs / f"q-{LANE}.pid").exists() and gate_calls(ops) == []


def test_live_wrapper_pid_keeps_the_lane_running(ops):
    ops.write_lane(LANE, None, age_s=900)
    (ops.logs / f"q-{LANE}.pid").write_text(f"{os.getpid()}\n")
    assert finish(ops) == ""
    assert (ops.lq / "started" / f"{LANE}.brief").exists() and (ops.logs / f"q-{LANE}.pid").exists()


def test_no_pid_file_keeps_the_lane_running(ops):
    ops.write_lane(LANE, None, age_s=900)
    assert finish(ops) == ""
    assert (ops.lq / "started" / f"{LANE}.brief").exists()


def test_dead_wrapper_inside_120_seconds_is_left_alone(ops):
    ops.write_lane(LANE, None, age_s=60)
    (ops.logs / f"q-{LANE}.pid").write_text(f"{_dead_pid()}\n")
    assert finish(ops) == ""
    assert (ops.lq / "started" / f"{LANE}.brief").exists()


def test_dead_wrapper_twice_in_a_row_is_held(ops):
    _make_lane_wt(ops)
    ops.write_lane(LANE, None, meta="base=main\nengine=claude\n", age_s=900)
    (ops.logs / f"q-{LANE}.pid").write_text(f"{_dead_pid()}\n")
    finish(ops)
    new_lane = next(ops.lq.glob("*.brief")).stem
    agy_env(ops, 0)
    r = ops.source("lane-runner.sh", "MAX=3; start_next_lane")
    assert r.returncode == 0, r.stderr
    # the continuation's wrapper also died without an exit line
    past = time.time() - 900
    os.utime(ops.lq / "started" / f"{new_lane}.brief", (past, past))
    (ops.logs / f"q-{new_lane}.pid").write_text(f"{_dead_pid()}\n")
    out = finish(ops, name=new_lane)
    assert f"ALERT HELD {new_lane}: second signal death" in out and "dead wrapper" in out
    assert (ops.lq / "hold" / f"{new_lane}.brief").exists() and not list(ops.lq.glob("*.brief"))


DEP_A = "20261208-0100-G2063-D1-dep-a"
DEP_B = "20261208-0101-G2064-D1-dep-b"
OTHER = "20261208-0102-G2065-D1-other"


def _queue_meta(ops, name, text):
    (ops.lq / f"{name}.meta").write_text(text)


def test_signal_continuation_repoints_queued_dependents(ops):
    _make_lane_wt(ops)
    brief_path = ops.write_lane(LANE, "[argon] exit=143 head=abc x", meta="base=main\nprio=1\n", age_s=900)
    brief_path.write_text("brief\n")
    _queue_meta(ops, DEP_A, f"prio=2\nafter={LANE}\nengine=agy\n")
    _queue_meta(ops, DEP_B, f"after={OTHER}\nafter={LANE}\n")
    unrelated = f"prio=3\nafter={OTHER}\nnote=after={LANE}x\n"
    _queue_meta(ops, OTHER, unrelated)

    out = finish(ops)
    new_lane = next(p.stem for p in ops.lq.glob("*.meta") if "continuation_of=" in p.read_text())
    assert f"NOTE AFTER-REPOINTED {DEP_A} {LANE} -> {new_lane}" in out
    assert f"NOTE AFTER-REPOINTED {DEP_B} {LANE} -> {new_lane}" in out
    assert out.count("AFTER-REPOINTED") == 2
    assert (ops.lq / f"{DEP_A}.meta").read_text() == f"prio=2\nafter={new_lane}\nengine=agy\n"
    assert (ops.lq / f"{DEP_B}.meta").read_text() == f"after={OTHER}\nafter={new_lane}\n"
    assert (ops.lq / f"{OTHER}.meta").read_text() == unrelated
    assert not list(ops.lq.glob("*.meta.*"))


def test_after_repoint_is_idempotent_and_exact(ops):
    _queue_meta(ops, DEP_A, f"after={LANE}\n")
    _queue_meta(ops, OTHER, f"after={LANE}-2\nafter=x{LANE}\n")
    new = "20261208-0200-G2081-D1-new"
    first = ops.source("ops_lib.sh", f'after_repoint "{LANE}" "{new}" "$OPS_STATE/lane-queue"').stdout
    assert first.split() == [DEP_A]
    second = ops.source("ops_lib.sh", f'after_repoint "{LANE}" "{new}" "$OPS_STATE/lane-queue"').stdout
    assert second == ""
    assert (ops.lq / f"{DEP_A}.meta").read_text() == f"after={new}\n"
    assert (ops.lq / f"{OTHER}.meta").read_text() == f"after={LANE}-2\nafter=x{LANE}\n"


# ---- failure class 57: a lane put back into the queue keeps its work and goes on from it ------------------------------

LIMIT = "You've hit your weekly limit · resets Jan 1, 2027 at 7pm (Europe/Istanbul)"
KEPT = f"lane/kept-{LANE}"


def _commit(ops, wt, rel, subject):
    (wt / rel).parent.mkdir(parents=True, exist_ok=True)
    (wt / rel).write_text(f"{subject}\n")
    ops.git(wt, "add", rel)
    ops.git(wt, "commit", "-q", "-m", subject)
    return ops.git(wt, "rev-parse", "--short", "HEAD")


def _stopped(ops, meta="base=main\nengine=claude\n", report=LIMIT, age_s=2160, exit_line="[argon] exit=1 head=abc x"):
    brief = ops.write_lane(LANE, exit_line, report=report, meta=meta, age_s=age_s)
    brief.write_text("the original brief\n")
    past = time.time() - age_s
    os.utime(brief, (past, past))
    return finish(ops)


def _branches(ops):
    return ops.git(ops.repo, "for-each-ref", "--format=%(refname:short)", "refs/heads/lane/").split()


def _restart(ops):
    agy_env(ops, 0)
    r = ops.source("lane-runner.sh", "MAX=3; start_next_lane")
    assert r.returncode == 0, r.stderr
    assert (ops.lq / "started" / f"{LANE}.brief").exists(), r.stdout
    return ops.codo / f"nexus-q-{LANE}"


def test_a_finished_commit_is_kept_and_the_queued_lane_starts_from_it(ops):
    wt = _make_lane_wt(ops)
    sha = _commit(ops, wt, "work.txt", "finished work")
    out = _stopped(ops)
    assert f"KEPT {LANE}: {KEPT}-1 ({sha})" in out and "WIP" not in out
    assert not wt.exists() and _branches(ops) == [f"{KEPT}-1"]
    assert (ops.lq / f"{LANE}.meta").read_text() == f"engine=claude\nbase={KEPT}-1\n"
    brief = (ops.lq / f"{LANE}.brief").read_text()
    assert brief.startswith("EARLIER WORK: ") and f"{KEPT}-1" in brief and sha in brief and "WIP commit" not in brief
    assert brief.endswith("\n\nthe original brief\n") and len(brief.splitlines()) == 4
    # The same name starts again, from the kept commit.
    wt = _restart(ops)
    assert (wt / "work.txt").read_text() == "finished work\n"


def test_uncommitted_work_becomes_one_wip_commit_without_secrets_and_build_output(ops):
    wt = _make_lane_wt(ops)
    (wt / "README.md").write_text("edited\n")
    never = [".env", "conf/secrets.yaml", "conf/server.pem", ".nexus/approved_task.json", "ui2/x/build/Out.class"]
    for rel in ["new.txt", "conf/.env.example", *never]:
        (wt / rel).parent.mkdir(parents=True, exist_ok=True)
        (wt / rel).write_text("x\n")
    (wt / ".gitignore").write_text("*.ignored\n")          # the repository's list does not name the files above
    (wt / "a.ignored").write_text("x\n")
    ops.git(wt, "add", "-f", ".env")                       # even a staged secrets file stays out
    out = _stopped(ops)
    assert "with a WIP commit" in out
    assert ops.git(ops.repo, "log", "-1", "--pretty=%s", f"{KEPT}-1") == f"WIP {LANE}: saved when the lane was stopped"
    files = set(ops.git(ops.repo, "ls-tree", "-r", "--name-only", f"{KEPT}-1").split())
    assert files == {"README.md", "new.txt", "conf/.env.example", ".gitignore"}
    assert "may be unfinished" in (ops.lq / f"{LANE}.brief").read_text()


@pytest.mark.parametrize("report,exit_line,age_s", [
    (LIMIT, "[argon] exit=1 head=abc x", 900),
    ("RESOURCE_EXHAUSTED: quota", "[argon] exit=1 head=abc x", 900),
    ("backend returned an empty conversation id", "[argon] exit=3 head=abc x", 900),
    ("boom", "[argon] exit=1 head=abc x", 30),             # fast fail: still pauses
])
def test_every_way_back_into_the_queue_keeps_the_commit(ops, report, exit_line, age_s):
    wt = _make_lane_wt(ops)
    _commit(ops, wt, "work.txt", "work")
    _stopped(ops, report=report, exit_line=exit_line, age_s=age_s)
    assert _branches(ops) == [f"{KEPT}-1"]
    assert f"base={KEPT}-1\n" in (ops.lq / f"{LANE}.meta").read_text()
    assert (ops.lq / "PAUSED").exists() == (age_s == 30)


@pytest.mark.parametrize("report,exit_line,age_s", [(LIMIT, "[argon] exit=1 head=abc x", 900),
                                                     ("boom", "[argon] exit=1 head=abc x", 30)])
def test_a_lane_without_work_of_its_own_is_put_back_as_before(ops, report, exit_line, age_s):
    wt = _make_lane_wt(ops)
    _stopped(ops, report=report, exit_line=exit_line, age_s=age_s)
    assert not wt.exists() and _branches(ops) == []
    assert (ops.lq / f"{LANE}.brief").read_text() == "the original brief\n"
    assert (ops.lq / f"{LANE}.meta").read_text() == "base=main\nengine=claude\n"


def _stop_again(ops):
    """The restarted lane hits the limit too. The stub engine writes its log in the background: wait for it first."""
    log = ops.logs / f"q-{LANE}.nohup"
    for _ in range(100):
        if log.exists() and "CLAUDE " in log.read_text():
            break
        time.sleep(0.05)
    brief = ops.lq / "started" / f"{LANE}.brief"
    text, meta = brief.read_text(), (ops.lq / "started" / f"{LANE}.meta").read_text()
    ops.write_lane(LANE, "[argon] exit=1 head=abc x", report=LIMIT, age_s=900, meta=meta).write_text(text)
    return finish(ops)


def test_a_lane_stopped_twice_keeps_both_runs_without_a_name_collision(ops):
    wt = _make_lane_wt(ops)
    first = _commit(ops, wt, "one.txt", "first run")
    _stopped(ops)
    wt = _restart(ops)
    second = _commit(ops, wt, "two.txt", "second run")
    out = _stop_again(ops)
    assert f"KEPT {LANE}: {KEPT}-2" in out and sorted(_branches(ops)) == [f"{KEPT}-1", f"{KEPT}-2"]
    text = (ops.lq / f"{LANE}.brief").read_text()
    assert text.count("EARLIER WORK:") == 1 and f"{KEPT}-2" in text and second in text and first not in text
    wt = _restart(ops)
    assert (wt / "one.txt").exists() and (wt / "two.txt").exists()
    # Stopped a third time with nothing new: the start point stays the newest kept branch.
    _stop_again(ops)
    assert f"base={KEPT}-2\n" in (ops.lq / f"{LANE}.meta").read_text()
    assert sorted(_branches(ops)) == [f"{KEPT}-1", f"{KEPT}-2"]


def test_work_that_cannot_be_saved_is_never_deleted(ops):
    wt = _make_lane_wt(ops)
    _commit(ops, wt, "work.txt", "work")
    (wt / "dirty.txt").write_text("uncommitted\n")
    lock = Path(ops.git(wt, "rev-parse", "--absolute-git-dir")) / "index.lock"
    lock.write_text("")
    out = _stopped(ops)
    kept_dir = ops.codo / f"nexus-kept-{LANE}"
    assert "ALERT HELD" in out and "could not be saved" in out and f"worktree moved to {kept_dir}" in out
    assert (kept_dir / "dirty.txt").read_text() == "uncommitted\n" and not wt.exists()
    assert _branches(ops) == [f"lane/q-{LANE}"]
    assert (ops.lq / "hold" / f"{LANE}.brief").read_text() == "the original brief\n"
    assert not list(ops.lq.glob("*.brief")) and (ops.lq / "PAUSED_UNTIL").exists()


def test_commits_off_the_lane_branch_are_not_deleted(ops):
    wt = _make_lane_wt(ops)
    ops.git(wt, "checkout", "-q", "--detach")
    _commit(ops, wt, "work.txt", "detached work")
    out = _stopped(ops)
    assert "ALERT HELD" in out and (ops.codo / f"nexus-kept-{LANE}" / "work.txt").exists()


@pytest.mark.parametrize("resumed_commit", [False, True])
def test_a_resumed_lane_with_nothing_to_add_still_goes_to_the_harness_gate(ops, resumed_commit):
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "main")
    wt = _make_lane_wt(ops)
    if resumed_commit:
        _commit(ops, wt, "work.txt", "finished work")
    ops.write_lane(LANE, "[argon] exit=3 head=abc x", report="[lane] no commit made",
                   meta=f"base={KEPT}-1\nengine=claude\n")
    out = finish(ops)
    expected = "OK" if resumed_commit else "NO_CHANGE"
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == expected
    assert gate_calls(ops) == ([f"GATE {LANE}"] if resumed_commit else []), out


def test_a_signal_continuation_names_branch_and_commits(ops):
    wt = _make_lane_wt(ops)
    sha = _commit(ops, wt, "work.txt", "partial work")
    _stopped(ops, report="", exit_line="[argon] exit=137 head=abc x", age_s=900)
    brief = next(ops.lq.glob("*.brief")).read_text()
    assert f"EARLIER WORK: it is on branch lane/q-{LANE} " in brief and sha in brief
