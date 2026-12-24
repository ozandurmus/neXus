"""tools/delivery/standalone_orchestrate.py -- the relay-free parallel Codex path (PO 2026-10-01)."""
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "delivery"))
import standalone_orchestrate as sa  # noqa: E402


def _args(**kw):
    import argparse
    base = dict(task="small-fix", model="gpt-6-luna", effort="medium", brief="-", base=None, network=False)
    base.update(kw)
    return argparse.Namespace(**base)


@pytest.mark.parametrize("limit,standalone,relay", [
    (4, ["alpha", "beta", "gamma", "delta"], []),
    (4, ["alpha", "beta", "gamma"], ["relay-task"]),
    (1, [], ["relay-task"]),
    (6, [f"lane-{n}" for n in range(6)], []),
])
def test_refuses_at_parallel_limit(tmp_path, monkeypatch, limit, standalone, relay):
    monkeypatch.setattr(sa, "STATE_DIR", tmp_path / ".state")
    monkeypatch.setattr(sa, "_live_standalone", lambda: standalone)
    monkeypatch.setattr(sa, "_live_orchestrator_movements", lambda: relay)
    with pytest.raises(SystemExit, match="parallel limit") as error:
        sa.cmd_start(_args(max_parallel=limit))
    assert ", ".join(standalone + relay) in str(error.value)


@pytest.mark.parametrize("value", ["0", "7", "invalid"])
def test_cli_rejects_invalid_parallel_limit(value):
    with pytest.raises(SystemExit) as error:
        sa.main(["start", "--task", "small-fix", "--model", "gpt-6-luna", "--brief", "-",
                 "--max-parallel", value])
    assert error.value.code == 2


def test_cli_parallel_default(monkeypatch):
    monkeypatch.setattr(sa, "cmd_start", lambda args: args.max_parallel)
    assert sa.main(["start", "--task", "small-fix", "--model", "gpt-6-luna", "--brief", "-"]) == 4


def test_cli_model_default(monkeypatch):
    monkeypatch.setattr(sa, "cmd_start", lambda args: args.model)
    assert sa.main(["start", "--task", "small-fix", "--brief", "-"]) == "gpt-6.1-sol"
    assert "gpt-6.1-sol" in sa.MODELS


@pytest.mark.parametrize("model", ["gpt-6.1-sol", "gpt-6-luna", "gpt-6-sol", "gpt-6-astra"])
def test_cli_model_selection(monkeypatch, model):
    monkeypatch.setattr(sa, "cmd_start", lambda args: args.model)
    assert sa.main(["start", "--task", "small-fix", "--model", model, "--brief", "-"]) == model


@pytest.mark.parametrize("kw,msg", [({"task": "Bad Slug"}, "slug"), ({"model": "gpt-5-unknown"}, "model")])
def test_rejects_bad_task_or_model(tmp_path, monkeypatch, kw, msg):
    monkeypatch.setattr(sa, "STATE_DIR", tmp_path / ".state")
    with pytest.raises(SystemExit, match=msg):
        sa.cmd_start(_args(**kw))


@pytest.mark.parametrize("limit,busy", [(4, 0), (4, 3), (6, 5), (1, 0)])
def test_start_spawns_codex_with_commit_roots_and_prompt_on_stdin(tmp_path, monkeypatch, limit, busy):
    monkeypatch.setattr(sa, "STATE_DIR", tmp_path / ".state")
    monkeypatch.setattr(sa, "HOME", tmp_path)
    monkeypatch.setattr(sa, "_live_standalone", lambda: [f"lane-{n}" for n in range(busy)])
    monkeypatch.setattr(sa, "_live_orchestrator_movements", lambda: [])
    info_exclude = tmp_path / "common" / "info" / "exclude"

    def fake_git(*args, cwd=None, check=True):
        if args[:1] == ("rev-parse",) and "--git-path" in args:
            return str(info_exclude)
        if args[:1] == ("rev-parse",):
            return "abc123"
        if args[:2] == ("worktree", "add"):
            Path(args[3]).mkdir(parents=True)
        return ""

    monkeypatch.setattr(sa, "_git", fake_git)
    monkeypatch.setattr(sa.orch, "_link_frontend_dependencies", lambda w, c: None)
    monkeypatch.setattr(sa.orch, "_worktree_git_dir", lambda w: tmp_path / "common" / "worktrees" / "small-fix")
    monkeypatch.setattr(sa.orch, "_git_object_dir", lambda w: tmp_path / "common")
    spawned = {}

    class P:
        pid = 4242

    def fake_popen(argv, **kw):
        spawned["argv"], spawned["env"] = argv, kw["env"]
        return P()

    monkeypatch.setattr(sa.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(sa.sys, "stdin", type("S", (), {"read": staticmethod(lambda: "Fix the label.")})())
    assert sa.cmd_start(_args(max_parallel=limit)) == 0
    argv = spawned["argv"]
    assert argv[:2] == ["/bin/sh", "-c"] and "$@" in argv[2]
    codex = argv[4:]
    assert codex[:2] == ["codex", "exec"] and "gpt-6-luna" in codex
    assert "sandbox_workspace_write.network_access=false" in codex
    assert "sandbox_workspace_write.network_access=true" not in codex
    assert str(tmp_path / "common") in [codex[i + 1] for i, v in enumerate(codex) if v == "--add-dir"]
    prompt = Path(spawned["env"]["SA_PROMPT"]).read_text()
    assert "Do not push" in prompt and prompt.endswith("Fix the label.")
    assert ".standalone/" in info_exclude.read_text()
    record = json.loads((tmp_path / ".state" / "small-fix.json").read_text())
    assert record["branch"] == "sa/small-fix" and record["pid"] == 4242


@pytest.mark.parametrize("full,integration_pass", [(False, True), (True, True), (True, False)])
def test_ship_test_modes_and_pr_results(tmp_path, monkeypatch, full, integration_pass):
    monkeypatch.setattr(sa, "STATE_DIR", tmp_path / ".state")
    import subprocess
    calls = []

    def git(*args, **kwargs):
        if args[0] == "status":
            return ""
        if args[0] == "rev-list":
            return "1"
        return "synthetic-commit"

    def run(args, **kwargs):
        calls.append(args)
        output = ""
        code = 0
        if "repository_privacy_check.py" in " ".join(args):
            output = "Gate:                 PASS"
        elif args[:3] == ["gh", "pr", "create"]:
            output = "https://example.invalid/pr/1"
        elif "tools/e2e/hosta_e2e.sh" in args:
            output = "23 passed\nE2E: PASS\n"
        elif "tools/delivery/hosta_integration.sh" in args:
            code = 0 if integration_pass else 1
            output = "INTEGRATION: PASS" if integration_pass else "INTEGRATION: FAIL"
        return subprocess.CompletedProcess(args, code, output, "")

    monkeypatch.setattr(sa, "_git", git)
    monkeypatch.setenv("NEXUS_HOST", "synthetic-host")  # the host is local configuration; CI has none
    monkeypatch.setattr(sa, "_preview_e2e", lambda *_: None)
    monkeypatch.setattr(sa, "_wait_for_checks", lambda url: None)
    monkeypatch.setattr(sa, "_deploy", lambda *_: None)
    monkeypatch.setattr(sa.subprocess, "run", run)
    result = sa.cmd_ship(_args(task=None, branch="feature/synthetic", notes=None, title=None, full=full))
    assert result == (0 if integration_pass else 1)
    e2e = next(args for args in calls if "tools/e2e/hosta_e2e.sh" in args)
    assert e2e[-1] == ("--full" if full else "--quick")
    assert any("tools/delivery/hosta_integration.sh" in args for args in calls) == full
    comments = [args[-1] for args in calls if args[:3] == ["gh", "pr", "comment"]]
    assert any("PostgreSQL 16" in text and ("PASS" if integration_pass else "FAIL") in text for text in comments) == full


@pytest.mark.parametrize("fact", [
    "AllowTcpForwarding no", "never a jump server", "only inside container images",
    "kaniko build Jobs in ui2-build", "integration Job", "Workers cannot run Gradle in the sandbox",
    "export KUBECONFIG=$HOME/.kube/config", "ConfigMap `corp-ca`", "masked aiview persona",
    "after every deploy", "any 4xx on page/API requests fails it", "gateway reads run via `bash -lc`",
    "never on management servers", "R82 login-profile fork loop",
])
def test_preamble_standing_facts(fact):
    assert fact in sa.PREAMBLE.format(model="gpt-6-astra")


@pytest.mark.parametrize("timeout", [False, True])
def test_ship_waits_for_other_process(tmp_path, monkeypatch, capsys, timeout):
    monkeypatch.setattr(sa, "STATE_DIR", tmp_path)
    lock_path = tmp_path / "ship-preview.lock"  # 2026-11-23: the pre-merge part is the serialised one
    holder = subprocess.Popen([
        sys.executable, "-c",
        "import fcntl, sys; "
        "lock = open(sys.argv[1], 'a+'); fcntl.flock(lock, fcntl.LOCK_EX); "
        "lock.write('first-task'); lock.flush(); print('ready', flush=True); sys.stdin.readline()",
        str(lock_path),
    ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    clock = [0]
    sleeps = []
    shipped = []

    def sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds
        if not timeout:
            holder.communicate("release\n", timeout=5)

    def ship(args):
        # A separate process must still be excluded while the ship body executes.
        check = subprocess.run([
            sys.executable, "-c",
            "import fcntl, sys; lock = open(sys.argv[1], 'a+'); "
            "fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)", str(lock_path),
        ], capture_output=True, text=True, timeout=5)
        assert check.returncode != 0 and "BlockingIOError" in check.stderr
        shipped.append(args.task)
        return 0

    # Replace the module's `time` name, never attributes of the real time module: subprocess
    # polls with time.sleep() while reaping the holder (on Linux the child is often not yet
    # reaped), and a globally patched sleep would re-enter this fake from inside communicate().
    monkeypatch.setattr(sa, "time", types.SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep))
    monkeypatch.setattr(sa, "_ship", ship)
    try:
        assert holder.stdout.readline().strip() == "ready"
        assert sa.cmd_ship(_args(task="second-task")) == (3 if timeout else 0)
        assert sleeps == [60] * (45 if timeout else 1)
        assert capsys.readouterr().out.splitlines() == ["waiting for first-task preview"] * len(sleeps)
        assert shipped == ([] if timeout else ["second-task"])
    finally:
        if holder.poll() is None:
            holder.communicate("release\n", timeout=5)
    with lock_path.open("a+") as lock:
        sa.fcntl.flock(lock, sa.fcntl.LOCK_EX | sa.fcntl.LOCK_NB)


def test_ship_releases_lock_on_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(sa, "STATE_DIR", tmp_path)

    def fail(args):
        raise SystemExit("synthetic failure")

    monkeypatch.setattr(sa, "_ship", fail)
    with pytest.raises(SystemExit, match="synthetic failure"):
        sa.cmd_ship(_args())
    with (tmp_path / "ship.lock").open("a+") as lock:
        sa.fcntl.flock(lock, sa.fcntl.LOCK_EX | sa.fcntl.LOCK_NB)


def test_status_compact_and_task_json(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sa, "STATE_DIR", tmp_path)
    monkeypatch.setattr(sa, "_phase", lambda record: record["phase"])
    monkeypatch.setattr(sa, "_last_activity", lambda record: "activity\n" + "x" * 100)
    started = (sa.dt.datetime.now(sa.dt.timezone.utc) - sa.dt.timedelta(minutes=7)).isoformat()
    for task, phase in [("alpha", "running"), ("beta", "done"), ("gamma", "failed"),
                        ("stopped-task", "stopped"), ("cleaned-task", "cleaned")]:
        sa._save(task, dict(phase=phase, started_at=started, model="gpt-6-luna", branch=f"sa/{task}"))
    assert sa.cmd_status(_args(task=None)) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 4
    for line, phase in zip(lines, ["running", "done", "failed", "stopped"]):
        _, actual_phase, minutes, activity = line.split(" ", 3)
        assert actual_phase == phase and minutes == "7m"
        assert activity == ("activity " + "x" * 100)[:80]
    assert sa.cmd_status(_args(task="cleaned-task")) == 0
    assert json.loads(capsys.readouterr().out)[0]["phase"] == "cleaned"


def test_start_holds_admission_lock_and_releases_on_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(sa, "STATE_DIR", tmp_path)

    def start(args):
        with (tmp_path / "start.lock").open("a+") as second:
            with pytest.raises(BlockingIOError):
                sa.fcntl.flock(second, sa.fcntl.LOCK_EX | sa.fcntl.LOCK_NB)
        raise SystemExit("synthetic failure")

    monkeypatch.setattr(sa, "_start", start)
    with pytest.raises(SystemExit, match="synthetic failure"):
        sa.cmd_start(_args())
    with (tmp_path / "start.lock").open("a+") as lock:
        sa.fcntl.flock(lock, sa.fcntl.LOCK_EX | sa.fcntl.LOCK_NB)


def test_host_mirror_url_comes_from_local_configuration_only(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("NEXUS_HOST", raising=False)
    with pytest.raises(SystemExit, match="set NEXUS_HOST or write user@host to ~/.config/nexus/hosta"):
        sa._host_mirror_url()
    config = tmp_path / ".config" / "nexus" / "hosta"
    config.parent.mkdir(parents=True)
    config.write_text("synthetic-user@synthetic-file-host\n")
    assert sa._host_mirror_url() == "ssh://synthetic-user@synthetic-file-host/opt/nexus.git"
    monkeypatch.setenv("NEXUS_HOST", "synthetic-env-host")
    assert sa._host_mirror_url() == "ssh://synthetic-env-host/opt/nexus.git"


def _g(cwd, *a):
    return subprocess.run(["git", *a], cwd=str(cwd), capture_output=True, text=True, check=True).stdout.strip()


def _make_repo(tmp_path):
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    work = tmp_path / "work"
    subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True, capture_output=True)
    for k, v in (("user.name", "t"), ("user.email", "t@example.invalid"), ("commit.gpgsign", "false")):
        _g(work, "config", k, v)
    (work / "a.txt").write_text("a\n")
    _g(work, "add", "."); _g(work, "commit", "-q", "-m", "base"); _g(work, "push", "-q", "origin", "main")
    return work


def test_rebase_drops_empty_commits_and_keeps_net_change(tmp_path, capsys):
    work = _make_repo(tmp_path)
    _g(work, "switch", "-q", "-c", "lane")
    (work / "b.txt").write_text("b\n")
    _g(work, "add", "."); _g(work, "commit", "-q", "-m", "real")
    _g(work, "commit", "-q", "--allow-empty", "-m", "empty one")
    _g(work, "commit", "-q", "--allow-empty", "-m", "empty two")
    ok, dropped = sa._rebase_dropping_empty_commits(work)
    assert (ok, dropped) == (True, 2)
    assert _g(work, "rev-list", "--count", "origin/main..HEAD") == "1"
    assert (work / "b.txt").read_text() == "b\n"
    assert '"dropped_empty_commits": 2' in capsys.readouterr().out


def test_rebase_by_branch_name_onto_moved_main(tmp_path):
    work = _make_repo(tmp_path)
    _g(work, "switch", "-q", "-c", "lane")
    (work / "b.txt").write_text("b\n")
    _g(work, "add", "."); _g(work, "commit", "-q", "-m", "real")
    _g(work, "commit", "-q", "--allow-empty", "-m", "empty")
    _g(work, "switch", "-q", "main")
    (work / "c.txt").write_text("c\n")
    _g(work, "add", "."); _g(work, "commit", "-q", "-m", "main moved"); _g(work, "push", "-q", "origin", "main")
    ok, dropped = sa._rebase_dropping_empty_commits(work, "lane")
    assert (ok, dropped) == (True, 1)
    assert _g(work, "rev-list", "--count", "origin/main..lane") == "1"
    assert _g(work, "show", "lane:c.txt") == "c"


def test_rebase_without_empty_commits_drops_nothing(tmp_path):
    work = _make_repo(tmp_path)
    _g(work, "switch", "-q", "-c", "lane")
    (work / "b.txt").write_text("b\n")
    _g(work, "add", "."); _g(work, "commit", "-q", "-m", "real")
    assert sa._rebase_dropping_empty_commits(work) == (True, 0)


def test_rebase_conflict_reports_failure(tmp_path):
    work = _make_repo(tmp_path)
    _g(work, "switch", "-q", "-c", "lane")
    (work / "a.txt").write_text("lane\n")
    _g(work, "commit", "-q", "-am", "lane edit")
    _g(work, "switch", "-q", "main")
    (work / "a.txt").write_text("main\n")
    _g(work, "commit", "-q", "-am", "main edit"); _g(work, "push", "-q", "origin", "main")
    _g(work, "switch", "-q", "lane")
    assert sa._rebase_dropping_empty_commits(work) == (False, 0)
    subprocess.run(["git", "rebase", "--abort"], cwd=str(work), capture_output=True)


def test_merge_failure_diagnostic_names_causes():
    msg = sa._explain_merge_failure("GraphQL: This branch can't be rebased (mergePullRequest)")
    assert "empty commit" in msg and "merge commit" in msg
    assert sa._explain_merge_failure("other error") == "other error"


def test_merge_falls_back_to_squash_when_rebase_is_refused(monkeypatch, capsys):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if "--rebase" in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "GraphQL: This branch can't be rebased (mergePullRequest)")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(sa.subprocess, "run", fake_run)
    assert sa._merge_pull_request("https://example/pr/1").returncode == 0
    assert [c[-1] for c in calls] == ["--rebase", "--squash"]
    assert "--squash" in capsys.readouterr().out


def test_both_merge_calls_use_admin_with_the_pinned_head(monkeypatch):
    """PO 2026-12-23: main is locked to the owner, so gh merges only with --admin; the head pin must stay beside it."""
    calls, _ = _gh_stub(monkeypatch, [(1, "GraphQL: This branch can't be rebased"), (0, "")], [])
    head = "a" * 40
    assert sa._merge_pull_request("https://example/pr/1", head=head).returncode == 0
    pinned = ["gh", "pr", "merge", "https://example/pr/1", "--match-head-commit", head, "--admin"]
    assert calls == [pinned + ["--rebase"], pinned + ["--squash"]]


def test_merge_does_not_squash_on_other_failures(monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "checks failing")
    monkeypatch.setattr(sa.subprocess, "run", fake_run)
    assert sa._merge_pull_request("https://example/pr/1").returncode == 1
    assert [c[2] for c in calls] == ["merge", "view"]   # no squash; the state is asked once


# ---- merge resilience (2026-11-15: 502 Bad Gateway x2 and "Merge already in progress" stopped a ship) -------------

def _gh_stub(monkeypatch, merge_answers, view_states):
    """A stubbed gh: `pr merge` pops `merge_answers` (returncode, stderr); `pr view` pops `view_states` (a state, or
    None for a failing read). Returns (calls, sleeps)."""
    calls, sleeps = [], []
    merges, views = list(merge_answers), list(view_states)

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if cmd[:3] == ["gh", "pr", "merge"]:
            code, err = merges.pop(0)
            return subprocess.CompletedProcess(cmd, code, "", err)
        if cmd[:3] == ["gh", "pr", "view"]:
            assert cmd[-2:] == ["--json", "state,mergedAt"]
            state = views.pop(0)
            if state is None:
                return subprocess.CompletedProcess(cmd, 1, "", "HTTP 502: Bad Gateway")
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"state": state, "mergedAt": None}), "")
        raise AssertionError(cmd)
    monkeypatch.setattr(sa.subprocess, "run", fake_run)
    monkeypatch.setattr(sa.time, "sleep", sleeps.append)
    return calls, sleeps


BAD_GATEWAY = "HTTP 502: 502 Bad Gateway (https://api.github.com/graphql)"
IN_PROGRESS = "GraphQL: Merge already in progress (mergePullRequest)"


@pytest.mark.parametrize("answer", [BAD_GATEWAY, IN_PROGRESS, "HTTP 503: Service Unavailable", "HTTP 500: Internal Server Error"])
def test_transient_merge_answer_with_pr_already_merged_continues_without_retry(monkeypatch, answer):
    calls, sleeps = _gh_stub(monkeypatch, [(1, answer)], ["MERGED"])
    assert sa._merge_pull_request("https://example/pr/1").returncode == 0
    assert [c[2] for c in calls] == ["merge", "view"] and sleeps == []


def test_transient_merge_answer_retries_with_20_40_80_waits_until_it_lands(monkeypatch):
    calls, sleeps = _gh_stub(monkeypatch, [(1, BAD_GATEWAY), (1, IN_PROGRESS), (1, BAD_GATEWAY), (0, "")],
                             ["OPEN", "OPEN", "OPEN"])
    assert sa._merge_pull_request("https://example/pr/1").returncode == 0
    assert sleeps == [20, 40, 80]
    assert [c[2] for c in calls] == ["merge", "view", "merge", "view", "merge", "view", "merge"]


def test_transient_merge_answer_gives_up_after_three_retries(monkeypatch):
    calls, sleeps = _gh_stub(monkeypatch, [(1, BAD_GATEWAY)] * 4, ["OPEN"] * 4)
    merge = sa._merge_pull_request("https://example/pr/1")
    assert merge.returncode == 1 and BAD_GATEWAY in merge.stderr
    assert sleeps == [20, 40, 80]
    assert [c[2] for c in calls].count("merge") == 4


def test_transient_merge_answer_with_unreadable_state_is_not_taken_as_merged(monkeypatch):
    calls, sleeps = _gh_stub(monkeypatch, [(1, BAD_GATEWAY), (0, "")], [None])
    assert sa._merge_pull_request("https://example/pr/1").returncode == 0
    assert sleeps == [20]


def test_transient_merge_answer_lands_on_a_later_state_read(monkeypatch):
    calls, sleeps = _gh_stub(monkeypatch, [(1, IN_PROGRESS), (1, IN_PROGRESS)], ["OPEN", "MERGED"])
    assert sa._merge_pull_request("https://example/pr/1").returncode == 0
    assert sleeps == [20]


@pytest.mark.parametrize("answer", ["checks failing", "GraphQL: Pull request is not mergeable", "HTTP 403: Forbidden",
                                    "GraphQL: Pull request #502 has conflicts (mergePullRequest)"])
def test_other_merge_errors_are_never_retried(monkeypatch, answer):
    calls, sleeps = _gh_stub(monkeypatch, [(1, answer)], ["OPEN"])
    assert sa._merge_pull_request("https://example/pr/502").returncode == 1
    assert [c[2] for c in calls] == ["merge", "view"] and sleeps == []   # state asked once, never a retry


def test_squash_fallback_still_applies_inside_a_retry(monkeypatch):
    calls, sleeps = _gh_stub(monkeypatch, [(1, BAD_GATEWAY), (1, "GraphQL: This branch can't be rebased"), (0, "")], ["OPEN"])
    assert sa._merge_pull_request("https://example/pr/1").returncode == 0
    assert [c[-1] for c in calls if c[2] == "merge"] == ["--rebase", "--rebase", "--squash"]


def test_git_fetch_retries_a_ref_lock_race_only(monkeypatch):
    calls = []
    answers = [(1, "error: cannot lock ref 'refs/remotes/origin/main': is at a but expected b"), (0, "")]

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        rc, err = answers.pop(0)
        return types.SimpleNamespace(returncode=rc, stdout="", stderr=err)

    monkeypatch.setattr(sa.subprocess, "run", fake_run)
    monkeypatch.setattr(sa.time, "sleep", lambda s: None)
    sa._git("fetch", "-q", "origin")
    assert len(calls) == 2

    calls.clear()
    answers[:] = [(1, "fatal: could not read from remote repository")]
    with pytest.raises(SystemExit):
        sa._git("fetch", "-q", "origin")
    assert len(calls) == 1

    calls.clear()
    answers[:] = [(1, "error: cannot lock ref 'refs/heads/x'")]
    with pytest.raises(SystemExit):
        sa._git("update-ref", "refs/heads/x", "HEAD")
    assert len(calls) == 1


# ---- any merge-call error asks GitHub for the state first (2026-11-24 review: merges landed while the call errored) ----

@pytest.mark.parametrize("answer", ["GraphQL: Pull request is not mergeable", "HTTP 403: Forbidden", "EOF",
                                    "error connecting to api.github.com", "unexpected end of JSON input"])
def test_any_merge_error_with_the_pr_merged_on_github_is_not_a_failure(monkeypatch, answer):
    calls, sleeps = _gh_stub(monkeypatch, [(1, answer)], ["MERGED"])
    merge = sa._merge_pull_request("https://example/pr/1")
    assert merge.returncode == 0
    assert [c[2] for c in calls] == ["merge", "view"] and sleeps == []


def test_a_merge_call_that_cannot_run_is_checked_against_github_too(monkeypatch):
    seen = []

    def fake_run(cmd, **kw):
        seen.append(cmd[:3])
        if cmd[:3] == ["gh", "pr", "merge"]:
            raise OSError("gh vanished")
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"state": "MERGED", "mergedAt": "x"}), "")
    monkeypatch.setattr(sa.subprocess, "run", fake_run)
    assert sa._merge_pull_request("https://example/pr/1").returncode == 0
    assert seen == [["gh", "pr", "merge"], ["gh", "pr", "view"]]


def test_an_open_pr_after_a_refusal_stays_a_failure(monkeypatch):
    _gh_stub(monkeypatch, [(1, "GraphQL: Pull request is not mergeable")], ["OPEN"])
    merge = sa._merge_pull_request("https://example/pr/1", head="a" * 40)
    assert merge.returncode == 1 and "not mergeable" in merge.stderr


def test_unreadable_github_state_falls_back_to_the_tree_on_main(monkeypatch):
    _gh_stub(monkeypatch, [(1, "EOF")], [None])
    monkeypatch.setattr(sa, "_change_is_on_main", lambda head, base="origin/main": head == "a" * 40)
    assert sa._merge_pull_request("https://example/pr/1", head="a" * 40).returncode == 0
    _gh_stub(monkeypatch, [(1, "EOF")], [None])
    assert sa._merge_pull_request("https://example/pr/1", head="b" * 40).returncode == 1


def test_a_known_open_state_never_consults_the_tree_check(monkeypatch):
    _gh_stub(monkeypatch, [(1, "EOF")], ["OPEN"])
    monkeypatch.setattr(sa, "_change_is_on_main", lambda *a, **k: pytest.fail("GitHub answered; git must not overrule"))
    assert sa._merge_pull_request("https://example/pr/1", head="a" * 40).returncode == 1


def test_change_is_on_main_recognises_a_rebase_merged_patch(tmp_path, monkeypatch):
    work = _make_repo(tmp_path)
    _g(work, "switch", "-q", "-c", "lane")
    (work / "b.txt").write_text("b\n")
    _g(work, "add", "."); _g(work, "commit", "-q", "-m", "change")
    head = _g(work, "rev-parse", "HEAD")
    _g(work, "switch", "-q", "main")
    (work / "c.txt").write_text("c\n")
    _g(work, "add", "."); _g(work, "commit", "-q", "-m", "other work")
    monkeypatch.setattr(sa, "REPO_ROOT", work)
    _g(work, "push", "-q", "origin", "main")
    assert sa._change_is_on_main(head) is False                      # not merged yet
    _g(work, "cherry-pick", head)                                    # what GitHub's rebase merge does: a new commit id
    _g(work, "push", "-q", "origin", "main")
    assert sa._change_is_on_main(head) is True


def test_push_retries_transport_errors_and_succeeds_on_the_second_attempt(monkeypatch):
    calls, sleeps = [], []

    def fake_git(*args, **kw):
        calls.append(args)
        if len(calls) == 1:
            raise SystemExit("git push failed: error: RPC failed; HTTP 408 curl 22")
        return "ok"
    monkeypatch.setattr(sa, "_git", fake_git)
    monkeypatch.setattr(sa.time, "sleep", sleeps.append)
    assert sa._push_with_retry("-q", "origin", "x") == "ok"
    assert len(calls) == 2 and sleeps == [10]


def test_push_does_not_retry_a_real_refusal_and_gives_up_after_three_retries(monkeypatch):
    sleeps = []
    monkeypatch.setattr(sa.time, "sleep", sleeps.append)
    monkeypatch.setattr(sa, "_git", lambda *a, **k: (_ for _ in ()).throw(SystemExit("git push failed: rejected (stale info)")))
    with pytest.raises(SystemExit):
        sa._push_with_retry("origin", "x")
    assert sleeps == []
    monkeypatch.setattr(sa, "_git", lambda *a, **k: (_ for _ in ()).throw(SystemExit("git push failed: remote end hung up")))
    with pytest.raises(SystemExit):
        sa._push_with_retry("origin", "x")
    assert sleeps == [10, 30, 60]


# ------------------------------------------------------------------ class 35 / 36 (2026-12-02, PR 1566)

class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def _roll(*items):
    return json.dumps(list(items))


def _item(name, status="COMPLETED", conclusion="SUCCESS"):
    return {"__typename": "CheckRun", "name": name, "status": status, "conclusion": conclusion}


def _gh_views(monkeypatch, *outputs):
    queue = list(outputs)

    def run(argv, **kwargs):
        value = queue.pop(0) if len(queue) > 1 else queue[0]
        return subprocess.CompletedProcess(argv, 0, value, "")

    monkeypatch.setattr(sa.subprocess, "run", run)


def test_missing_checks_after_reopen_push_one_empty_commit_then_pass(monkeypatch, capsys):
    clock, pushed = _Clock(), []
    monkeypatch.setattr(sa, "_rerun_missing_checks", lambda url, sleep=None: True)
    _gh_views(monkeypatch, *([_roll()] * 20), _roll(_item("validate")))
    sa._wait_for_checks("u", poll=15, empty_grace=120, sleep=clock.sleep, clock=clock,
                        on_missing_push=lambda: pushed.append(1))
    assert pushed == [1]
    out = capsys.readouterr().out
    assert out.count('"checks": "empty_commit"') == 1 and '"checks": "pass"' in out


def test_missing_checks_still_empty_after_the_empty_commit_fail(monkeypatch):
    clock, pushed = _Clock(), []
    monkeypatch.setattr(sa, "_rerun_missing_checks", lambda url, sleep=None: True)
    _gh_views(monkeypatch, _roll())
    with pytest.raises(SystemExit, match="no pull request check appeared within 120 s"):
        sa._wait_for_checks("u", poll=15, empty_grace=120, sleep=clock.sleep, clock=clock,
                            on_missing_push=lambda: pushed.append(1))
    assert pushed == [1] and clock.now >= 360


def test_a_failed_reopen_pushes_the_empty_commit_without_waiting_a_second_grace(monkeypatch):
    clock, pushed = _Clock(), []
    monkeypatch.setattr(sa, "_rerun_missing_checks", lambda url, sleep=None: False)
    _gh_views(monkeypatch, *([_roll()] * 12), _roll(_item("validate")))
    sa._wait_for_checks("u", poll=15, empty_grace=120, sleep=clock.sleep, clock=clock,
                        on_missing_push=lambda: pushed.append(1))
    assert pushed == [1]


def test_rerun_missing_checks_does_not_reopen_when_the_close_failed(monkeypatch):
    calls = []
    monkeypatch.setattr(sa.subprocess, "run",
                        lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 1, "", "no"))
    assert sa._rerun_missing_checks("u", sleep=lambda s: None) is False
    assert [c[:3] for c in calls] == [["gh", "pr", "close"]]


_JAVA, _JS = "Analyze (java-kotlin)", "Analyze (javascript-typescript)"


def test_codeql_summary_pending_while_both_analyze_jobs_passed_is_satisfied(monkeypatch, capsys):
    clock = _Clock()
    _gh_views(monkeypatch, _roll(_item("validate"), _item("CodeQL", "QUEUED", ""), _item(_JAVA), _item(_JS)))
    sa._wait_for_checks("u", poll=15, sleep=clock.sleep, clock=clock)
    out = capsys.readouterr().out
    assert clock.now == 0 and out.count('"checks": "codeql_summary_satisfied"') == 1 and '"checks": "pass"' in out


@pytest.mark.parametrize("analyze", [
    [_item(_JAVA), _item(_JS, "IN_PROGRESS", "")],
    [_item(_JAVA), _item(_JS, conclusion="FAILURE")],
    [_item(_JAVA)],
    [],
])
def test_codeql_summary_is_kept_unless_every_analyze_job_passed(analyze):
    rollup = [_item("validate"), _item("CodeQL", "QUEUED", ""), *analyze]
    if len(analyze) == 1:                       # one Analyze job present and passed is satisfied; none is not
        assert sa._codeql_summary_satisfied(rollup) is True
    else:
        assert sa._codeql_summary_satisfied(rollup) is False


def test_codeql_summary_stays_blocking_in_the_gate_when_an_analyze_job_is_pending(monkeypatch):
    clock = _Clock()
    _gh_views(monkeypatch, _roll(_item("validate"), _item("CodeQL", "QUEUED", ""), _item(_JAVA),
                                 _item(_JS, "IN_PROGRESS", "")))
    monkeypatch.setattr(sa, "_rerun_pending_checks", lambda *a, **k: 0)
    with pytest.raises(SystemExit, match="still pending"):
        sa._wait_for_checks("u", timeout=60, poll=15, sleep=clock.sleep, clock=clock)
