"""A dirty host checkout is named before the merge, and a deploy that changed nothing rolls nothing back (2026-12-25,
D20261225-17; 2026-12-14, D20261214-02). Fake ssh, git, gh and rollback; nothing reaches a host or a cluster."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
sys.path.insert(0, str(ROOT / "tools" / "tests"))

import standalone_orchestrate as sa  # noqa: E402  (the module object ship_doubles patches)
from delivery_ops_support import OPS, OpsEnv  # noqa: E402
from tools.tests.test_frontend_fast_path import ship_args, ship_doubles, text  # noqa: E402

TOUCHED = "ui2/service/A.java"
OTHER = "ui2/service/B.java"
# What the deploy log holds when the host's pull refuses the checkout (run_build.sh's own last line).
PULL_REFUSED = ("t=5s build=(waiting for the new build pod) new=[]\nSTOP: run_build.sh ended without Done.\n"
                "error: Your local changes to the following files would be overwritten by merge:\n\t" + TOUCHED +
                "\nAborting\nno changes applied\n")


# ------------------------------------------------------------------------------------------------- before the merge

def host_answers(monkeypatch, events, returncode=0, output="", error=None):
    """The ship doubles, with the host-tree read answering as given."""
    ship_doubles(monkeypatch, text(TOUCHED), events, deploys=[])
    plain_git, plain_run = sa._git, sa.subprocess.run

    def git(*args, **kwargs):
        if args[:2] == ("diff", "--name-only"):
            return TOUCHED + "\0"
        return plain_git(*args, **kwargs)

    def run(args, **kwargs):
        if args[0] == "ssh" and kwargs.get("input") == sa.HOST_TREE_STATUS:
            events.append(("host-tree-read",))
            if error is not None:
                raise error
            return subprocess.CompletedProcess(args, returncode, output, "")
        return plain_run(args, **kwargs)

    monkeypatch.setattr(sa, "_git", git)
    monkeypatch.setattr(sa.subprocess, "run", run)


def listing(*paths):
    return "HOST_TREE_BEGIN\n" + "".join(" M " + p + "\0" for p in paths)


def reached(events, *prefix):
    return any(e[:len(prefix)] == prefix for e in events)


def test_a_dirty_file_the_ship_changes_stops_it_before_anything_is_pushed(monkeypatch):
    events = []
    host_answers(monkeypatch, events, output=listing(TOUCHED, OTHER))
    with pytest.raises(SystemExit) as caught:
        sa._ship(ship_args())
    assert str(caught.value).startswith("HOST_TREE_DIRTY " + TOUCHED + ":")
    assert OTHER not in str(caught.value)                    # only what this ship also changes is named
    assert not reached(events, "push") and not reached(events, "gh")
    assert not reached(events, "preview") and not reached(events, "deploy")


@pytest.mark.parametrize("answer", [
    {"output": listing(OTHER)},                                          # dirty, but not a file of this ship
    {"output": "HOST_TREE_BEGIN\n"},                                     # clean
    {"returncode": 255, "output": listing(TOUCHED)},                     # the read failed
    {"output": ""},                                                      # no answer
    {"error": OSError()},
    {"error": subprocess.TimeoutExpired("ssh", 120)},
], ids=["untouched", "clean", "failed", "empty", "no-ssh", "timeout"])
def test_anything_else_ships_as_before(monkeypatch, answer):
    events = []
    host_answers(monkeypatch, events, **answer)
    assert sa._ship(ship_args()) == 0
    assert reached(events, "host-tree-read") and reached(events, "gh", "pr", "merge")


def test_the_named_paths_are_capped(monkeypatch):
    paths = ["docs/%d.md" % n for n in range(5)]
    monkeypatch.setattr(sa, "_host_tree_dirty", lambda: set(paths))
    monkeypatch.setattr(sa, "_git", lambda *a, **k: "\0".join(paths))
    with pytest.raises(SystemExit, match=r"HOST_TREE_DIRTY docs/0.md docs/1.md docs/2.md \+2 more:"):
        sa._stop_on_dirty_host_tree("lane/q-x")


def test_the_read_lists_uncommitted_tracked_changes_and_writes_nothing(monkeypatch, tmp_path):
    env = OpsEnv(tmp_path)
    tree = env.git_repo(tmp_path / "tree", {"staged.txt": "a\n", "edited file.txt": "a\n", "clean.txt": "a\n"})
    (tree / "staged.txt").write_text("b\n")
    env.git(tree, "add", "staged.txt")
    (tree / "edited file.txt").write_text("b\n")
    (tree / "untracked.txt").write_text("b\n")
    before = (tree / ".git" / "index").read_bytes()
    real_run = subprocess.run

    def run(args, **kwargs):
        assert args[0] == "ssh"
        script = kwargs["input"].replace("/opt/nexus", str(tree))
        return real_run(["bash", "-s"], input=script, capture_output=True, text=True, env=env.env)

    monkeypatch.setenv("NEXUS_HOST", "synthetic-host")
    monkeypatch.setattr(sa.subprocess, "run", run)
    assert sa._host_tree_dirty() == {"staged.txt", "edited file.txt"}
    assert (tree / ".git" / "index").read_bytes() == before


# ------------------------------------------------------------------------------------------------- the deploy

@pytest.mark.parametrize("returncode,output,nothing", [
    (5, PULL_REFUSED, True),
    (64, "no changes applied\n", True),
    (5, "STOP: run_build.sh ended without Done.\nrollout failed\n", False),                 # not said: not certain
    (5, "STOP: run_build.sh ended without Done.\nnote: no changes applied here\n", False),  # only the whole line
    (5, '{"module": "service", "status": "BLOCKED"}\nno changes applied\n', False),        # a workload was reached
    (2, "STOP: new pod synthetic is crashing\n", False),
])
def test_the_failed_deploy_says_when_nothing_was_applied(monkeypatch, tmp_path, returncode, output, nothing):
    monkeypatch.setattr(sa, "STATE_DIR", tmp_path / "state")

    def run(args, **kwargs):
        kwargs["stdout"].write(output)
        return subprocess.CompletedProcess(args, returncode)

    monkeypatch.setattr(sa.subprocess, "run", run)
    with pytest.raises(SystemExit) as caught:
        sa._deploy()
    word = " NOTHING_APPLIED" if nothing else ""
    assert str(caught.value).startswith("deploy failed (rc=%d)%s; see " % (returncode, word))


# ------------------------------------------------------------------------------------------------- shipq3 and the runner

def run_shipq3(tmp_path, ship_log_lines):
    """The whole shipq3.sh against a local origin; the ship command only prints `ship_log_lines` (@SHA@ = main's head)
    and the rollback script only records that it ran."""
    env = OpsEnv(tmp_path)
    repo = env.git_repo(env.repo)
    env.git(repo, "config", "user.name", "t")
    env.git(repo, "config", "user.email", "t@example.invalid")
    (repo / "merged.txt").write_text("merged\n")
    env.git(repo, "add", "-A")
    env.git(repo, "commit", "-qm", "synthetic change")
    sha = env.git(repo, "rev-parse", "--short", "HEAD")
    origin = tmp_path / "origin.git"
    env.git(tmp_path, "init", "-q", "--bare", str(origin))
    env.git(repo, "remote", "add", "origin", str(origin))
    env.git(repo, "push", "-q", "origin", "main")
    env.git(repo, "checkout", "-q", "-b", "batch/T1")
    (repo / "lane.txt").write_text("lane\n")
    env.git(repo, "add", "-A")
    env.git(repo, "commit", "-qm", "lane")
    env.git(repo, "checkout", "-q", "main")
    (tmp_path / "ship-output").write_text("\n".join(ship_log_lines).replace("@SHA@", sha) + "\n")
    (repo / "scripts").mkdir()
    (repo / "scripts" / "standalone_orchestrate.py").write_text(
        "print(open(%r).read(), end='')\nraise SystemExit(1)\n" % str(tmp_path / "ship-output"))
    (env.state / "rollback-now.sh").write_text('echo ran >> "%s"\n' % (tmp_path / "rolled-back"))
    (tmp_path / "jt.sh").write_text("echo 'java tests: 1, failures 0'\n")
    (tmp_path / "previous.out").write_text("SHIPPED synthetic\nDONE\n")
    items = env.sq / "inflight" / "T1"
    items.mkdir(parents=True)
    (items / "lane-a.ship").write_text("branch=lane/q-lane-a\nname=lane-a\n")
    out = env.logs / "ship-T1.out"
    done = env.bash('bash "%s" "%s" "" batch/T1 title notes ship-T1' % (OPS / "shipq3.sh", out),
                    extra_env={"NEXUS_JT": str(tmp_path / "jt.sh"), "NEXUS_SHIP_AFTER": str(tmp_path / "previous.out"),
                               "NEXUS_SHIP_ITEMS": str(items)})
    assert out.exists(), done.stderr
    return env, out.read_text(), (tmp_path / "rolled-back").exists()


def finish(env):
    for sub in ("done", "failed", "held"):
        (env.sq / sub).mkdir(exist_ok=True)
    done = env.source("ship-runner.sh", "finish_batch T1")
    assert done.returncode == 0, done.stderr
    assert list(env.lq.glob("*.brief")) == [] and not list((env.sq / "failed").glob("*.ship"))
    assert not (env.sq / "MAIN_RED").exists() and "BLAME" not in done.stdout
    return done.stdout


MERGED = '{"pr": "https://example.invalid/pr/1", "merged": "@SHA@"}'


def test_a_deploy_that_changed_nothing_is_not_rolled_back_or_reverted_and_pauses_the_runner(tmp_path):
    env, out, rolled_back = run_shipq3(tmp_path, [
        MERGED, "DEPLOY: host tree refresh failed; full deploy instead",
        "deploy failed (rc=5) NOTHING_APPLIED; see synthetic.log: Aborting | no changes applied"])
    assert not rolled_back and "NOTHING_APPLIED batch/T1: merged, not deployed" in out
    assert "ROLLED BACK" not in out and "REVERT" not in out and "FAILED batch/T1" in out
    assert not list(env.sq.glob("*fix-revert*"))
    log = finish(env)
    assert "PAUSED: NOTHING_APPLIED batch/T1" in log and "not at fault" in log
    assert "owner=pipeline" in (env.sq / "PAUSED").read_text()
    held = env.sq / "held" / "lane-a.ship"
    assert held.exists() and "not_deployed_at=" in held.read_text() and not (env.sq / "lane-a.ship").exists()


def test_a_deploy_that_failed_after_a_workload_changed_is_rolled_back_as_before(tmp_path):
    env, out, rolled_back = run_shipq3(tmp_path, [
        MERGED, '{"module": "service", "status": "BLOCKED"}', "deploy failed (rc=5); see synthetic.log: stopped"])
    assert rolled_back and "ROLLED BACK batch/T1" in out and "REVERT queued" in out
    assert (env.sq / "000-fix-revert-ship-T1.ship").exists() and "NOTHING_APPLIED" not in out


def test_a_dirty_host_tree_keeps_the_items_queued_and_blames_nobody(tmp_path):
    # The path holds "ssh" on purpose: the runner must not read it as a network failure, nor blame the lane for it.
    env, out, rolled_back = run_shipq3(tmp_path, [
        "HOST_TREE_DIRTY tools/delivery/hosta_ssh.py: uncommitted changes in the host checkout; nothing pushed or merged"])
    assert not rolled_back and "\nHOST_TREE_DIRTY tools/delivery/hosta_ssh.py:" in "\n" + out
    assert "FAILED batch/T1" in out and not list(env.sq.glob("*fix-revert*"))
    log = finish(env)
    assert "PAUSED: HOST_TREE_DIRTY tools/delivery/hosta_ssh.py" in log and "items stay queued" in log
    assert (env.sq / "lane-a.ship").exists() and (env.sq / "PAUSED").exists()


@pytest.mark.parametrize("log,expected", [
    ("deploy failed (rc=5) NOTHING_APPLIED; see x: y", "YES"),
    ("deploy failed (rc=5); see x: NOTHING_APPLIED", "NO"),
    ('{"module": "service"}\ndeploy failed (rc=5) NOTHING_APPLIED; see x: y', "NO"),
])
def test_shipq3_reads_the_fixed_word_only_when_no_module_changed(tmp_path, log, expected):
    env = OpsEnv(tmp_path)
    path = tmp_path / "ship.log"
    path.write_text(log + "\n")
    done = env.source("shipq3.sh", f'nothing_applied "{path}" && echo YES || echo NO')
    assert done.stdout.strip() == expected, done.stderr
