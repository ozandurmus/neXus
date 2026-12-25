"""Peer branches enter the pipeline by themselves and results go back as commits (tools/delivery/ops/seat_intake.py,
PO 2026-12-24). Local temporary repositories and a stub gate script: no network, no harness, no pipeline processes."""
from __future__ import annotations

import fcntl
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OPS, OpsEnv  # noqa: E402

SCRIPT = OPS / "seat_intake.py"
REAL_NAME = "Zebrafish" + "-Holdings"     # stands for a real name of the local list
PRIVATE = ".".join(["10", "1", "2", "3"])
USER, BRANCH = "ayse", "peer/ayse/route-view"


def git(cwd: Path, env: dict, *args: str) -> str:
    return subprocess.run(["git", "-C", str(cwd), *args], env=env, capture_output=True, text=True, check=True).stdout


class World:
    def __init__(self, tmp: Path):
        self.ops = OpsEnv(tmp)
        e = self.ops.env
        self.origin = tmp / "origin.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.origin)], env=e, check=True)
        seed = self.ops.git_repo(tmp / "seed", {"README.md": "x\n", "tools/a.txt": "a\n"})
        git(seed, e, "push", "-q", str(self.origin), "main")
        git(seed, e, "checkout", "-q", "--orphan", "seat")
        git(seed, e, "commit", "-q", "-m", "info all seats: this branch is the log")
        git(seed, e, "push", "-q", str(self.origin), "seat:refs/heads/seat/ozan")
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.ops.repo)], env=e, check=True, capture_output=True)
        self.peer = tmp / "peer"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.peer)], env=e, check=True, capture_output=True)
        self.names = tmp / "real-names"
        self.names.write_text(f"# local list\n{REAL_NAME}\n")
        self.calls = tmp / "gate_calls"
        stub = tmp / "stub-gate.sh"
        stub.write_text('#!/bin/bash\necho "$1 $NEXUS_LANE_HARNESS" >> "$GATE_CALLS"\n')
        e.update({"NEXUS_SEAT_GATE": str(stub), "GATE_CALLS": str(self.calls), "NEXUS_REAL_NAMES": str(self.names),
                  "NEXUS_SEAT_SLEEP_SCALE": "0.1", "NEXUS_RESERVATION_SLEEP_SCALE": "0.1",
                  "NEXUS_LANE_HARNESS": "/nowhere/the-branch-copy.py"})
        self.state = self.ops.state
        (self.state / "seat").mkdir()
        (self.state / "seat" / "users").write_text(f"{USER}\n")

    def push(self, branch: str = BRANCH, files: dict | None = None, message: str = "Route view\n", ready: bool = True,
             what: str = "a route view") -> str:
        e = self.ops.env
        local = branch.replace("/", "_")
        if subprocess.run(["git", "-C", str(self.peer), "rev-parse", "-q", "--verify", local], env=e,
                          capture_output=True).returncode:
            git(self.peer, e, "checkout", "-q", "-b", local, "origin/main")
        else:
            git(self.peer, e, "checkout", "-q", local)
        for rel, text in (files or {}).items():
            (self.peer / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.peer / rel).write_text(text)
        git(self.peer, e, "add", "-A")
        if ready:
            message += f"\nReady: yes\nWhat: {what}\nTested: nothing\n"
        git(self.peer, e, "commit", "-q", "--allow-empty", "-m", message)
        git(self.peer, e, "push", "-q", "origin", f"{local}:refs/heads/{branch}")
        return git(self.peer, e, "rev-parse", "HEAD").strip()

    def popen(self, *args: str) -> subprocess.Popen:
        return subprocess.Popen([sys.executable, str(SCRIPT), *args], env=self.ops.env, cwd=str(self.ops.tmp), text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def run(self, *args: str, rc: int = 0):
        p = subprocess.run([sys.executable, str(SCRIPT), *args], env=self.ops.env, cwd=str(self.ops.tmp), text=True,
                           capture_output=True, timeout=120)
        assert p.returncode == rc, (p.returncode, p.stdout, p.stderr)
        return p

    def gate_calls(self, count: int) -> list[str]:
        end = time.monotonic() + 15
        while True:
            lines = self.calls.read_text().splitlines() if self.calls.exists() else []
            if len(lines) >= count or time.monotonic() > end:
                time.sleep(0.3)
                return self.calls.read_text().splitlines() if self.calls.exists() else []
            time.sleep(0.05)

    def rows(self) -> list[list[str]]:
        path = self.state / "seat" / "taken.tsv"
        return [line.split("\t") for line in path.read_text().splitlines()] if path.exists() else []

    def posts(self) -> list[str]:
        out = git(self.origin, self.ops.env, "log", "--reverse", "--format=%B%x00", "seat/ozan")
        return [m.strip() for m in out.split("\0") if m.strip()][1:]

    def log(self, name: str = "seat-intake.log") -> str:
        path = self.state / "logs" / name
        return path.read_text() if path.exists() else ""

    def taken_lane(self, **kw) -> tuple[str, str]:
        sha = self.push(files=kw.pop("files", {"ui2/route.txt": "r\n"}), **kw)
        self.run("once")
        return self.rows()[-1][2], sha

    def record(self, folder: str, lane: str, **fields: str) -> Path:
        d = self.state / "ship-queue" / folder
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"{lane}.ship"
        path.write_text("".join(f"{k}={v}\n" for k, v in {"branch": f"lane/q-{lane}", "name": lane, **fields}.items()))
        return path

    def report(self, detail: str) -> Path:
        path = self.ops.tmp / "report.json"
        path.write_text(json.dumps({"checks": [{"id": "java_scoped", "status": "fail", "detail": detail},
                                               {"id": "whitespace", "status": "pass", "detail": "ok"}]}))
        return path


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def test_a_ready_tip_becomes_a_lane_once(world):
    sha = world.push(files={"ui2/route.txt": "r\n"})
    world.run("once")
    [[branch, taken_sha, lane, answer, _]] = world.rows()
    assert (branch, taken_sha, answer) == (BRANCH, sha, "-")
    assert lane.endswith("-peer-ayse-route-view") and "-G" in lane
    worktree = world.ops.codo / f"nexus-q-{lane}"
    assert git(worktree, world.ops.env, "rev-parse", "--abbrev-ref", "HEAD").strip() == f"lane/q-{lane}"
    assert git(worktree, world.ops.env, "rev-parse", "HEAD").strip() == sha
    meta = (world.state / "lane-queue" / "done" / f"{lane}.meta").read_text().splitlines()
    assert meta == ["base=origin/main", f"peer={BRANCH}", f"peer_sha={sha}", "title=a route view", "repair_of=peer"]
    assert (world.state / "lane-queue" / "done" / f"{lane}.outcome").exists()
    # The harness is the one next to the script, never the branch's copy or an inherited setting.
    assert world.gate_calls(1) == [f"{lane} {OPS.parent / 'lane_harness.py'}"]
    world.run("once")
    assert len(world.rows()) == 1 and len(world.gate_calls(1)) == 1 and world.posts() == []


def test_without_the_trailer_nothing_is_taken_and_the_sha_stays_pinned(world):
    world.push(files={"ui2/draft.txt": "d\n"}, ready=False)
    world.run("once")
    assert world.rows() == []
    lane, sha = world.taken_lane()
    world.push(files={"ui2/later.txt": "l\n"}, message="More work\n", ready=False)
    world.run("once")
    assert [r[1] for r in world.rows()] == [sha]
    worktree = world.ops.codo / f"nexus-q-{lane}"
    assert git(worktree, world.ops.env, "rev-parse", "HEAD").strip() == sha
    assert not (worktree / "ui2" / "later.txt").exists()


def test_an_unknown_user_is_ignored_and_logged_once(world):
    world.push(branch="peer/stranger/thing", files={"ui2/x.txt": "x\n"})
    world.run("once")
    world.run("once")
    assert world.rows() == [] and world.gate_calls(0) == []
    assert world.log().count("ignored peer/stranger/thing") == 1


@pytest.mark.parametrize("case", ["line", "message", "path"])
def test_a_real_name_is_returned_without_the_value(world, case):
    files = {"ui2/x.txt": "one\ntwo\n"}
    message = "Route view\n"
    if case == "line":
        files = {"ui2/x.txt": f"one\nfor {REAL_NAME.upper()}\n"}
    elif case == "message":
        message = f"Route view for {REAL_NAME.lower()}\n"
    else:
        files = {f"ui2/{REAL_NAME}.txt": "x\n"}
    sha = world.push(files=files, message=message)
    world.run("once")
    world.run("once")
    [post] = world.posts()
    assert post.startswith(f"returned {USER} route-view@{sha[:12]}: not released")
    where = {"line": "ui2/x.txt:2", "message": f"the message of commit {sha[:12]}",
             "path": f"a file name in commit {sha[:12]}"}[case]
    assert where in post
    assert world.rows()[0][2:4] == ["-", "returned"] and world.gate_calls(0) == []
    assert "ALERT SEAT real name" in world.log("lane-runner.log")
    for text in (post, world.log(), world.log("lane-runner.log")):
        assert REAL_NAME.lower() not in text.lower()


def test_without_a_name_list_nothing_is_taken(world):
    world.names.unlink()
    world.push(files={"ui2/x.txt": "x\n"})
    world.run("once")
    assert world.rows() == [] and world.posts() == [] and "no real-name list" in world.log()
    world.run("post", "info all seats: hello", rc=1)


@pytest.mark.parametrize("path", ["tools/new.py", "Tools/new.py", "security/new.txt"])
def test_a_pipeline_path_waits_for_review_and_take_releases_it(world, path):
    sha = world.push(files={path: "p\n"})
    world.run("once")
    world.run("once")
    marker = world.state / "seat" / "needs-review" / f"{USER}-route-view"
    assert f"sha={sha}" in marker.read_text()
    assert world.rows() == [] and world.gate_calls(0) == [] and not list(world.ops.codo.glob("nexus-q-*"))
    assert world.log("lane-runner.log").count("ALERT SEAT") == 1
    world.run("take", BRANCH, rc=2)   # --approved is required
    world.run("take", BRANCH, "--approved", "read it")
    [[_, taken_sha, lane, _, _]] = world.rows()
    assert taken_sha == sha and not marker.exists() and len(world.gate_calls(1)) == 1
    assert "approved_run=read it" in (world.state / "lane-queue" / "done" / f"{lane}.meta").read_text()
    world.run("once")
    assert len(world.rows()) == 1


def test_take_needs_the_sha_when_the_waiting_hand_over_changed(world):
    world.push(files={"tools/one.py": "1\n"})
    world.run("once")
    sha = world.push(files={"tools/two.py": "2\n"})
    world.run("once")
    assert "pass --sha" in world.run("take", BRANCH, "--approved", "read it", rc=1).stderr
    assert world.rows() == []
    world.run("take", BRANCH, "--approved", "read it", "--sha", sha[:12])
    assert world.rows()[0][1] == sha


def test_a_failed_check_is_returned_once_with_its_names_and_detail(world):
    lane, sha = world.taken_lane()
    worktree = world.ops.codo / f"nexus-q-{lane}"
    detail = f"FooTest.bar failed at {worktree}/ui2/Foo.java\n" + "".join(f"line {i}\n" for i in range(20))
    world.record("held", lane, harness="FAIL", harness_report=str(world.report(detail)))
    world.run("once")
    world.run("once")
    [post] = world.posts()
    assert post.splitlines()[0] == f"returned {USER} route-view@{sha[:12]}: not released; failed checks: java_scoped"
    assert "- java_scoped: FooTest.bar failed at ui2/Foo.java" in post and str(world.ops.codo) not in post
    assert len([line for line in post.splitlines() if line.startswith("- ")]) == 10


@pytest.mark.parametrize("secret", [PRIVATE, REAL_NAME])
def test_detail_that_fails_the_text_check_is_left_out(world, secret):
    lane, _ = world.taken_lane()
    world.record("held", lane, harness="FAIL", harness_report=str(world.report(f"expected {secret}")))
    world.run("once")
    [post] = world.posts()
    assert post.endswith("failed checks: java_scoped") and secret not in post


def test_held_for_a_person_and_queued_post_nothing(world):
    lane, _ = world.taken_lane()
    held = world.record("held", lane, harness="HELD")
    world.run("once")
    held.unlink()
    world.record("", lane, harness="PASS")
    world.run("once")
    assert world.posts() == []


def test_live_is_posted_once_with_the_release_name(world):
    lane, sha = world.taken_lane()
    world.record("done", lane)
    (world.state / "logs" / "ship-runner.log").write_text(f"x SHIPPED batch/D20261224-57: other {lane}\n")
    world.run("once")
    world.run("once")
    assert world.posts() == [f"live {USER} route-view@{sha[:12]}: released in D20261224-57"]
    assert world.rows()[0][3] == "live"


def test_a_conflict_says_ozans_side_ports_it_and_the_port_goes_live(world):
    lane, sha = world.taken_lane()
    port = f"20261224-2200-G9-D9-port-{lane}"
    world.record("failed", lane, relanded_as=port)
    world.run("once")
    world.run("once")
    [post] = world.posts()
    assert post.startswith(f"info {USER} route-view@{sha[:12]}: ") and "Ozan's side ports it" in post
    world.record("done", port)
    world.run("once")
    world.run("once")
    assert len(world.posts()) == 2 and world.posts()[1].startswith(f"live {USER} route-view@{sha[:12]}: ")


@pytest.mark.parametrize("folder", ["", "held"])
def test_a_newer_hand_over_replaces_the_one_that_waits(world, folder):
    old, _ = world.taken_lane()
    world.record(folder, old, harness="PASS")
    new, _ = world.taken_lane(files={"ui2/route.txt": "better\n"})
    assert new != old
    assert not (world.state / "ship-queue" / folder / f"{old}.ship").exists()
    replaced = (world.state / "ship-queue" / "superseded" / f"{old}.ship").read_text()
    assert "superseded_kind=handover" in replaced
    assert world.posts() == []


def test_a_newer_hand_over_leaves_the_one_in_flight_and_catches_a_late_entry(world):
    old, _ = world.taken_lane()
    flying = world.record("inflight/D1", old)
    world.taken_lane(files={"ui2/route.txt": "better\n"})
    assert flying.exists()
    flying.unlink()
    late = world.record("", old)   # its gate finished after the newer hand-over was taken
    world.run("once")
    assert not late.exists() and (world.state / "ship-queue" / "superseded" / f"{old}.ship").exists()


def test_return_moves_the_held_record_and_posts(world):
    lane, sha = world.taken_lane()
    held = world.record("held", lane, harness="HELD")
    world.run("return", lane, f"see {PRIVATE}", rc=2)
    assert held.exists() and world.posts() == []
    world.run("return", lane, "the route table needs a cap")
    world.run("once")
    assert not held.exists() and (world.state / "ship-queue" / "returned" / f"{lane}.ship").exists()
    assert world.posts() == [f"returned {USER} route-view@{sha[:12]}: not released; the route table needs a cap"]
    world.run("return", "20261224-0000-G1-D1-not-a-peer-lane", "x", rc=1)


def test_post_adds_an_empty_commit_and_refuses_what_must_not_leave(world):
    world.run("post", "question ayse route-view: which cap?", "--body-file", str(world.ops.git_repo(
        world.ops.tmp / "b", {"body.txt": "I would take 50.\n"}) / "body.txt"))
    assert world.posts() == ["question ayse route-view: which cap?\n\nI would take 50."]
    show = git(world.origin, world.ops.env, "log", "-1", "--format=%an <%ae>|%T|%P", "seat/ozan").strip()
    author, tree, parent = show.split("|")
    assert author == "overwatch-seat-ozan <seat@invalid>"
    assert git(world.origin, world.ops.env, "rev-parse", f"{parent}^{{tree}}").strip() == tree
    for line in ("shout ayse x: hi", "info ayse hi without a colon", f"info ayse x: host {PRIVATE}",
                 f"info ayse x: {REAL_NAME.upper()}", "info ayse x: " + "a" * 2000):
        world.run("post", line, rc=2)
    assert len(world.posts()) == 1


def test_a_refused_push_is_fetched_again_and_retried(world):
    hook = world.origin / "hooks" / "pre-receive"
    hook.write_text('#!/bin/bash\nwhile read -r old new ref; do\n'
                    '  [ "$ref" = refs/heads/seat/ozan ] && [ ! -e refused ] && { touch refused; exit 1; }\ndone\nexit 0\n')
    hook.chmod(0o755)
    world.run("post", "info all seats: once more")
    assert (world.origin / "refused").exists() and world.posts() == ["info all seats: once more"]


def test_two_passes_at_the_same_time_take_a_hand_over_once(world):
    world.push(files={"ui2/route.txt": "r\n"})
    with open(world.state / "seat" / ".lock", "a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        world.run("once")   # another pass holds the lock: ends at once, takes nothing
        assert world.rows() == []
    passes = [world.popen("once"), world.popen("once")]
    for p in passes:
        out, err = p.communicate(timeout=120)
        assert p.returncode == 0, (out, err)
    assert len(world.rows()) == 1 and len(world.gate_calls(1)) == 1


# ---- a newer hand-over ends the older check ----------------------------------------------------------------------------

# Like harness-gate.sh around lane_harness.py: a bash with an EXIT trap waits for a harness whose step runs in a session of
# its own, and the harness, when stopped, kills that step hard.
GATE_STUB = """#!/bin/bash
trap 'echo "$1" >> "$GATE_CALLS.unlocked"' EXIT
rc=$(python3 "$GATE_CALLS.harness.py" "$1")
echo "$1 $rc" >> "$GATE_CALLS.finished"
"""
HARNESS_STUB = """import os, signal, subprocess, sys
step = subprocess.Popen([sys.executable, __file__.replace("harness.py", "step.py"), sys.argv[1]], start_new_session=True,
                        stdout=subprocess.DEVNULL)
def stop(*_):
    os.killpg(step.pid, signal.SIGKILL)
    sys.exit(1)
signal.signal(signal.SIGTERM, stop)
step.wait()
"""
STEP_STUB = """import os, signal, sys, time
base = os.environ["GATE_CALLS"] + "." + sys.argv[1]
def stop(*_):
    open(base + ".cleaned", "w").close()
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
open(base + ".ready", "w").write(str(os.getpid()))
time.sleep(120)
"""


class Checks:
    def __init__(self, world):
        self.world = world
        for suffix, text in (("harness.py", HARNESS_STUB), ("step.py", STEP_STUB)):
            Path(f"{world.calls}.{suffix}").write_text(text)
        stub = Path(world.ops.env["NEXUS_SEAT_GATE"])
        stub.write_text(GATE_STUB)
        world.ops.env["NEXUS_SEAT_END_WAIT_S"] = "20"
        self.steps: list[int] = []

    def started(self, **kw) -> str:
        lane, _ = self.world.taken_lane(**kw)
        ready = Path(f"{self.world.calls}.{lane}.ready")
        end = time.monotonic() + 20
        while not (ready.exists() and ready.read_text()):
            assert time.monotonic() < end, "the check did not start"
            time.sleep(0.05)
        self.steps.append(int(ready.read_text()))
        return lane

    def gate_record(self, lane: str) -> Path:
        return self.world.state / "seat" / "gates" / lane

    @staticmethod
    def alive(pid: int) -> bool:
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True) \
            if not Path("/proc/self/stat").exists() else None
        if state is not None:
            return bool(state.stdout.strip()) and not state.stdout.strip().startswith("Z")
        try:
            return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
        except OSError:
            return False

    def stop_all(self) -> None:
        records = list((self.world.state / "seat" / "gates").glob("*"))
        pids = [int(r.read_text().split()[0].split("=")[1]) for r in records] + self.steps
        for pid in pids:
            try:
                os.killpg(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass


@pytest.fixture
def checks(world):
    made = Checks(world)
    yield made
    made.stop_all()


def test_a_newer_hand_over_ends_the_older_check_and_its_step_cleans_up(world, checks):
    old = checks.started()
    gate = int(checks.gate_record(old).read_text().split()[0].split("=")[1])
    new = checks.started(files={"ui2/route.txt": "better\n"})
    assert not checks.alive(gate) and not checks.alive(checks.steps[0])
    assert Path(f"{world.calls}.{old}.cleaned").exists(), "the step took TERM before the harness could kill it"
    assert old in Path(f"{world.calls}.unlocked").read_text().split()
    assert not Path(f"{world.calls}.finished").exists(), "the ended gate goes no further"
    assert "superseded_kind=handover" in (world.state / "ship-queue" / "superseded" / f"{old}.ship").read_text()
    assert world.log().count(f"ended the check of lane {old}") == 1
    assert checks.alive(checks.steps[1]) and checks.gate_record(new).exists() and not checks.gate_record(old).exists()


def test_a_recycled_process_number_is_not_touched(world, checks):
    old = checks.started()
    record = checks.gate_record(old)
    record.write_text(record.read_text().split("\n")[0] + "\nstarted=another time\n")
    pid = int(record.read_text().split()[0].split("=")[1])
    checks.steps.append(pid)   # for the clean-up: the record is dropped
    checks.started(files={"ui2/route.txt": "better\n"})
    assert checks.alive(pid) and checks.alive(checks.steps[0])
    assert not (world.state / "ship-queue" / "superseded" / f"{old}.ship").exists()


@pytest.mark.parametrize("case", ["in flight", "no newer hand-over"])
def test_a_check_that_must_go_on_is_left_alone(world, checks, case):
    old = checks.started()
    if case == "in flight":
        world.record("inflight/D1", old)
        checks.started(files={"ui2/route.txt": "better\n"})
    else:
        world.run("once")
    assert checks.alive(checks.steps[0]) and checks.gate_record(old).exists()
    assert "ended the check" not in world.log()
