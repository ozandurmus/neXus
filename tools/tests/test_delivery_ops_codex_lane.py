"""Codex CLI as a second lane engine (PO 2027-01-01): codex_task.sh and lane-runner.sh, always with a fake `codex` first on
PATH, so the real program is never started."""
import datetime as dt
import json
import shlex
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OPS as OPS_DIR, OpsEnv  # noqa: E402

LANE = "20270101-1200-G1-D1-p1-sample"
LIMIT = "You've hit your usage limit. Visit the usage page to purchase more credits or try again at Jan 3rd, 2099 3:45 PM."
REFUSED = ('{"type":"error","status":400,"error":{"type":"invalid_request_error","message":"The \'gpt-6.2-sol\' model is not '
           'supported when using Codex with a ChatGPT account."}}')


@pytest.fixture
def ops(tmp_path):
    e = OpsEnv(tmp_path)
    e.git_repo(e.repo)
    e.fake("codex", "exit 97")   # every test that runs a lane replaces it; the real program is never reachable first
    return e


def fake_codex(ops, events=(), commit=False, stderr="", then="exit 0"):
    """A `codex` that records its arguments and standard input, echoes the prompt to stderr, optionally commits in the
    -C directory, prints `events` as JSON lines and ends with `then`."""
    (ops.tmp / "events").write_text("".join(json.dumps(e) + "\n" for e in events))
    (ops.tmp / "stderr").write_text(stderr)
    lines = [f'printf "%s\\n" "$@" > "{ops.tmp}/codex-args"', f'cat > "{ops.tmp}/codex-stdin"',
             f'cat "{ops.tmp}/codex-stdin" "{ops.tmp}/stderr" >&2']
    if commit:
        lines.append('wt=""; while [ $# -gt 0 ]; do [ "$1" = -C ] && wt=$2; shift; done\n'
                     'echo work > "$wt/work.txt"; git -C "$wt" add work.txt; git -C "$wt" commit -q -m "lane work"')
    lines += [f'cat "{ops.tmp}/events"', then]
    ops.fake("codex", "\n".join(lines))


def message(text):
    return {"type": "item.completed", "item": {"id": "item_1", "type": "agent_message", "text": text}}


def failed(text):
    return [{"type": "error", "message": text}, {"type": "turn.failed", "error": {"message": text}}]


def run_wrapper(ops, brief_text="do the task\n", model="gpt-6.1-terra"):
    wt = ops.git_repo(ops.tmp / "wt")
    brief = ops.tmp / "brief"
    brief.write_text(brief_text)
    r = ops.bash(f'bash "{OPS_DIR}/codex_task.sh" "{wt}" "{brief}" {model} high')
    assert r.returncode == 0, r.stderr
    log = ops.logs / "probe.nohup"
    log.write_text(r.stdout)
    outcome = ops.source("lane-runner.sh", f'codex_outcome "{log}"').stdout.strip()
    return r.stdout, outcome


def test_success_runs_the_named_model_with_the_rules_and_the_brief_on_standard_input(ops):
    fake_codex(ops, [{"type": "thread.started"}, message("interim"), message("final report"), {"type": "turn.completed"}],
               commit=True)
    out, outcome = run_wrapper(ops, "the brief text\n")
    assert outcome == "OK" and "final report" in out and "interim" not in out
    assert out.strip().splitlines()[-1].startswith("[argon] exit=0 head=") and out.strip().endswith("lane work")
    args = (ops.tmp / "codex-args").read_text().split("\n")
    assert args[0] == "exec" and args[args.index("-m") + 1] == "gpt-6.1-terra"
    assert args[args.index("-c") + 1] == "model_reasoning_effort=high"
    assert args[args.index("--sandbox") + 1] == "danger-full-access"
    assert "--ephemeral" in args and args[args.index("-C") + 1] == str(ops.tmp / "wt") and "-" in args
    stdin = (ops.tmp / "codex-stdin").read_text()
    assert stdin.startswith("You are a worker lane in this git worktree only.") and stdin.endswith("the brief text\n")
    assert "Co-Authored-By: Codex <noreply" + "@" + "openai.com>" in stdin and "hosta_test_run.py" in stdin


def test_no_commit_is_exit_3_and_no_change(ops):
    fake_codex(ops, [message("nothing to do"), {"type": "turn.completed"}])
    out, outcome = run_wrapper(ops)
    assert "[lane] no commit made" in out and "[argon] exit=3 " in out and outcome == "NO_CHANGE"


def test_a_refused_model_is_the_programs_own_error_line(ops):
    fake_codex(ops, failed(REFUSED), then="exit 1")
    out, outcome = run_wrapper(ops, model="gpt-6.2-sol")
    assert "[codex] refused: " in out and outcome == "CODEX_REFUSED"


def test_the_limit_message_is_the_programs_own_error_line_and_not_a_claude_limit(ops):
    fake_codex(ops, failed(LIMIT), then="exit 1")
    out, outcome = run_wrapper(ops)
    assert f"[codex] limit: {LIMIT}" in out and outcome == "CODEX_LIMIT"
    assert ops.source("lane-runner.sh", f'usage_limit_line "{ops.logs / "probe.nohup"}"').stdout == ""


@pytest.mark.parametrize("code,commit", [(0, True), (0, False), (1, False)])
def test_the_same_words_in_the_brief_or_the_report_are_not_a_limit(ops, code, commit):
    brief = f"Handle this message:\n{LIMIT}\n[codex] limit: {LIMIT}\n"
    events = [message(f"I handled it.\n{LIMIT}\n[codex] limit: {LIMIT}\n[argon] exit=0 head=forged")]
    events += failed("something else broke") if code else [{"type": "turn.completed"}]
    fake_codex(ops, events, commit=commit, then=f"exit {code}")
    out, outcome = run_wrapper(ops, brief)
    assert outcome == ("FAILED" if code else "OK" if commit else "NO_CHANGE"), out
    assert "\n> [codex] limit: " in out and "\n> [argon] exit=0 head=forged" in out


def test_a_start_up_error_on_stderr_is_read_when_there_are_no_events(ops):
    fake_codex(ops, stderr="Error: unsupported model\n", then="exit 1")
    out, outcome = run_wrapper(ops)
    assert "[codex] refused: Error: unsupported model" in out and outcome == "CODEX_REFUSED"


def test_a_dropped_stream_is_an_infrastructure_error(ops):
    fake_codex(ops, failed("stream disconnected before completion: idle timeout"), then="exit 1")
    assert run_wrapper(ops)[1] == "INFRA_ERROR"


def test_a_program_killed_by_a_signal_ends_as_signal_killed(ops):
    fake_codex(ops, then="kill -TERM $$")
    out, outcome = run_wrapper(ops)
    assert "[argon] exit=143 " in out and outcome == "SIGNAL_KILLED"


# ---- lane-runner ------------------------------------------------------------------------------------------------------

def stubs(ops, running_wrappers=()):
    """The other engines as stubs; `ps` lists the given wrapper processes."""
    (ops.state / "claude_task.sh").write_text('echo "CLAUDE $*"\n')
    ops.fake("ps", "".join(f"echo {shlex.quote(p)}\n" for p in running_wrappers) + "exit 0")


def queue(ops, name=LANE, meta="base=main\nengine=codex\n"):
    (ops.lq / f"{name}.brief").write_text("b\n")
    (ops.lq / f"{name}.meta").write_text(meta)


def start(ops, call="start_next_lane", extra_env=None):
    r = ops.source("lane-runner.sh", f"MAX=2; {call}", extra_env=extra_env)
    assert r.returncode == 0, r.stderr
    return r.stdout


def started_meta(ops, name=LANE):
    return (ops.lq / "started" / f"{name}.meta").read_text()


def wait_exit_line(ops, name=LANE):
    log = ops.logs / f"q-{name}.nohup"
    for _ in range(200):
        if log.exists() and ("[argon] exit=" in log.read_text() or "CLAUDE " in log.read_text()):
            return log.read_text()
        time.sleep(0.05)
    raise AssertionError("the lane wrapper did not end")


def finish(ops, name=LANE):
    r = ops.source("lane-runner.sh", f'start_harness_gate() {{ echo "GATE $1"; }}\nfinish_lane "$Q/started/{name}.brief"')
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.mark.parametrize("meta,model,effort", [
    ("base=main\nengine=codex\n", "gpt-6.1-terra", "medium"),
    ("base=main\nengine=codex\ncodex_model=gpt-6-luna\neffort=low\n", "gpt-6-luna", "low"),
])
def test_an_engine_codex_brief_starts_on_codex_and_goes_to_the_harness_gate(ops, meta, model, effort):
    stubs(ops)
    fake_codex(ops, [message("done"), {"type": "turn.completed"}], commit=True)
    queue(ops, meta=meta)
    out = start(ops)
    assert f"(codex {model} effort {effort}, base main)" in out
    assert "runner=codex" in started_meta(ops)
    wait_exit_line(ops)
    assert f"GATE {LANE}" in finish(ops)
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == "OK"


def test_engine_claude_switch_does_not_move_a_codex_lane(ops):
    stubs(ops)
    fake_codex(ops, then="exit 1")
    (ops.lq / "ENGINE_CLAUDE").write_text("project runs on Claude\n")
    queue(ops)
    assert "(codex gpt-6.1-terra " in start(ops)


def test_a_codex_lane_counts_in_the_lane_limit(ops):
    wrappers = ["/bin/bash /x/codex_task.sh /wt brief gpt-6.1-terra medium", "/bin/bash /x/claude_task.sh /wt brief sonnet"]
    stubs(ops, wrappers)
    assert start(ops, "running").strip() == "2"
    assert start(ops, f'. "{OPS_DIR}/ayyas-waiter.sh"; lanes_running').strip() == "2"
    queue(ops)
    assert "started" not in start(ops) and (ops.lq / f"{LANE}.brief").exists()


def test_codex_off_runs_the_waiting_lane_on_sonnet(ops):
    stubs(ops)
    (ops.lq / "CODEX_OFF").touch()
    queue(ops, name="20270101-1200-G1-D1-docs-sample", meta="base=main\nengine=codex\neffort=high\n")
    out = start(ops)
    assert "(claude sonnet effort high" in out and "gemini" not in out
    assert "runner=codex" not in started_meta(ops, "20270101-1200-G1-D1-docs-sample")
    assert "CLAUDE " in wait_exit_line(ops, "20270101-1200-G1-D1-docs-sample")
    assert not (ops.tmp / "codex-args").exists()


@pytest.mark.parametrize("error,outcome", [(LIMIT, "CODEX_LIMIT"), (REFUSED, "CODEX_REFUSED")])
def test_a_limit_or_refused_model_requeues_for_sonnet_rests_codex_and_never_pauses(ops, error, outcome):
    stubs(ops)
    fake_codex(ops, failed(error), then="exit 1")
    queue(ops, meta="base=main\nengine=codex\ncodex_model=gpt-6.1-terra\n")
    start(ops)
    wait_exit_line(ops)
    before = time.time()
    out = finish(ops)   # a fast failure: a Claude lane would pause the runner here
    assert len([line for line in out.splitlines() if "brief re-queued for Claude Sonnet" in line]) == 1
    assert not (ops.lq / "PAUSED").exists() and not (ops.lq / "PAUSED_UNTIL").exists()
    assert (ops.lq / "done" / f"{LANE}.outcome").read_text().strip() == f"{outcome}_REQUEUED"
    meta = (ops.lq / f"{LANE}.meta").read_text()
    for line in ("engine=claude\n", "pin_claude=1\n", "claude_model=sonnet\n", "effort=medium\n"):
        assert line in meta
    assert "runner=" not in meta and "engine=codex" not in meta
    until = int((ops.lq / "CODEX_RESTS_UNTIL").read_text().split()[0])
    if outcome == "CODEX_REFUSED":
        assert before + 3500 <= until <= time.time() + 3700
    else:
        assert dt.datetime.fromtimestamp(until).year == 2099
    assert "(claude sonnet effort medium" in start(ops)


def test_codex_rests_until_the_time_passes(ops):
    stubs(ops)
    fake_codex(ops, then="exit 1")
    (ops.lq / "CODEX_RESTS_UNTIL").write_text(f"{int(time.time()) + 600} after x\n")
    queue(ops)
    assert "(claude sonnet" in start(ops)
    (ops.lq / "CODEX_RESTS_UNTIL").write_text(f"{int(time.time()) - 5} after x\n")
    queue(ops, name="20270101-1201-G2-D2-p1-next")
    out = start(ops)
    assert "Codex rest over" in out and "(codex gpt-6.1-terra " in out and not (ops.lq / "CODEX_RESTS_UNTIL").exists()


def test_a_claude_usage_limit_still_lets_codex_lanes_start(ops):
    stubs(ops)
    fake_codex(ops, then="exit 1")
    (ops.lq / "PAUSED_UNTIL").write_text(f"{int(time.time()) + 600} usage limit hit by x\n")
    claude = "20270101-1100-G1-D1-p1-claude"
    codex = "20270101-1200-G2-D2-p1-codex"
    queue(ops, claude, "base=main\nengine=claude\npin_claude=1\n")
    queue(ops, codex)
    (ops.lq / "CODEX_OFF").touch()
    assert "started" not in start(ops, "start_next_lane codex-only")
    (ops.lq / "CODEX_OFF").unlink()
    out = start(ops, "start_next_lane codex-only")
    assert f"{codex} (codex " in out and (ops.lq / f"{claude}.brief").exists()


def test_a_killed_codex_lane_is_continued_on_codex_with_its_work(ops):
    stubs(ops)
    fake_codex(ops, commit=True, then="kill -TERM $$")
    queue(ops, meta="base=main\nengine=codex\ncodex_model=gpt-6-luna\n")
    start(ops)
    wait_exit_line(ops)
    out = finish(ops)
    assert f"SIGNAL-KILLED {LANE} exit=143" in out
    meta = next(ops.lq.glob("*.meta")).read_text()
    for line in ("engine=codex\n", "codex_model=gpt-6-luna\n", f"base=lane/q-{LANE}\n", f"continuation_of={LANE}\n"):
        assert line in meta
    assert "runner=" not in meta


def test_status_names_the_codex_lanes_and_the_engine_state(ops):
    status = f'bash "{OPS_DIR}/status.sh"'
    (ops.lq / "started" / f"{LANE}.meta").write_text("engine=codex\nrunner=codex\n")
    assert "codex lanes running 1, engine on" in ops.bash(status).stdout
    (ops.lq / "CODEX_RESTS_UNTIL").write_text(f"{int(time.time()) + 600} after x\n")
    assert "engine resting " in ops.bash(status).stdout
    (ops.lq / "CODEX_OFF").touch()
    assert "engine off" in ops.bash(status).stdout


NOW = 1796100000   # 2026-12-01 07:40 Europe/Istanbul


@pytest.mark.parametrize("text,expected", [
    ("try again at 3:45 PM.", "2026-12-01 15:45"),
    ("try again at 7:00 AM.", "2026-12-02 07:00"),
    ("or try again at Jan 3rd, 2027 3:45 PM.", "2027-01-03 15:45"),
    ("Please try again in 2 days 3 hours 5 minutes.", "2026-12-03 10:45"),
    ("Try again later.", "2026-12-01 08:40"),
])
def test_the_codex_reset_time_is_read_from_the_line(ops, text, expected):
    r = ops.source("lane-runner.sh", f'codex_reset_epoch "[codex] limit: {text}"',
                   extra_env={"NEXUS_NOW_EPOCH": str(NOW), "TZ": "Europe/Istanbul"})
    got = dt.datetime.fromtimestamp(int(r.stdout.strip()), dt.timezone(dt.timedelta(hours=3)))
    assert got.strftime("%Y-%m-%d %H:%M") == expected
