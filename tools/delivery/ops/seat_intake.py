#!/usr/bin/env python3
"""The pipeline machine takes finished branches of the other seat by itself and answers with commits (PO 2026-12-24).

The protocol is the README of the seat branch (`git show origin/seat/ozan:README.md`): a hand-over is a tip commit of
`peer/<user>/<task>` with the line `Ready: yes`; answers are empty commits on `seat/ozan`. Plain Git only.

  seat_intake.py once                                   one pass (launchd, every minute; one instance at a time)
  seat_intake.py take <branch> --approved "<reason>"    take a hand-over that waits for review ([--sha <sha>])
  seat_intake.py return <lane name> "<reason>"          held record -> ship-queue/returned/ and a `returned` answer
  seat_intake.py post "<kind> <to> <task>: <text>"      one answer or question ([--body-file F])

A hand-over is pinned by its sha and becomes a lane (branch lane/q-<name>, worktree, lane-queue/done meta and outcome)
that harness-gate.sh checks with the harness next to this script, never the branch's copy. A change of tools/, scripts/,
.githooks/, .github/, deploy/ or security/ runs nothing until `take`. The meta carries repair_of=peer, so a failed check
is held and returned instead of starting a repair lane. A newer hand-over of a branch ends the check this script started
for the older one (seat/gates/ records its process). Nothing here deletes a branch, force-pushes, deploys or touches
main.

State: $NEXUS_OPS_STATE/seat/ (users, taken.tsv, needs-review/, ignored), logs/seat-intake.log; ALERT lines also go to
logs/lane-runner.log. Environment: NEXUS_OPS_STATE, NEXUS_OPS_CODO, NEXUS_OPS_REPO, NEXUS_OPS_DIR (as ops_lib.sh),
NEXUS_REAL_NAMES (the local name list, default ~/.config/nexus/real-names), NEXUS_SEAT_GATE (test seam: the gate
script), NEXUS_SEAT_TRIES, NEXUS_SEAT_SLEEP_SCALE, NEXUS_SEAT_END_WAIT_S (how long an ended check's steps may take to
clean up, default 90). Standard library only.
"""
from __future__ import annotations

import argparse
import fcntl
import glob
import json
import os
import random
import re
import signal
import subprocess
import sys
import time
import unicodedata
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEAT_BRANCH = "seat/ozan"
KINDS = ("returned", "live", "answer", "question", "open", "info")
REVIEW_ROOTS = ("tools", "scripts", ".githooks", ".github", "deploy", "security")
MAX_TEXT = 2000
MAX_DETAIL_LINES = 10
GIT_TIMEOUT_S = 60
PEER_REFS = "refs/remotes/origin/peer/"
SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
LANE_NAME = re.compile(r"\d{8}-\d{4}-G\d+-D\d+-[A-Za-z0-9._-]+\Z")
READY = re.compile(r"^Ready:[ \t]*yes[ \t]*$", re.I | re.M)
WHAT = re.compile(r"^What:[ \t]*(.+)$", re.M)
HUNK = re.compile(r"^@@ -\S+ \+(\d+)(?:,\d+)? @@")
IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\.?\d)")


class SeatError(Exception):
    """Something did not work this time; the next pass may try again."""


class Refused(SeatError):
    """The text itself may not be posted."""


def fold(text: str) -> str:
    return unicodedata.normalize("NFC", text).casefold()


def one_line(text: str, limit: int = 300) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:limit]


def has_private_address(text: str) -> bool:
    for match in IPV4.finditer(text):
        a, b, c, d = (int(x) for x in match.groups())
        if max(a, b, c, d) <= 255 and (a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)):
            return True
    return False


def write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.tmp"
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def read_fields(path: Path) -> dict[str, str]:
    """key=value lines; the last line of a key wins (as ops_lib.sh `field`)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def run_git(repo: str | Path, *args: str, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    full = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    full.update(env or {})
    try:
        p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, env=full, timeout=GIT_TIMEOUT_S)
    except subprocess.TimeoutExpired as error:
        raise SeatError(f"git {args[0]} timed out") from error
    out = subprocess.CompletedProcess(p.args, p.returncode, p.stdout.decode("utf-8", "replace"),
                                      p.stderr.decode("utf-8", "replace"))
    if check and out.returncode != 0:
        raise SeatError(f"git {args[0]} failed: {one_line(out.stderr)}")
    return out


def process_table() -> dict[int, tuple[int, int, str, str]]:
    """pid -> (parent pid, process group, state, start time); {} when it cannot be read."""
    table = {}
    if Path("/proc/self/stat").exists():
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                rest = Path("/proc", entry, "stat").read_text(errors="replace").rsplit(")", 1)[1].split()
                table[int(entry)] = (int(rest[1]), int(rest[2]), rest[0], rest[19])
            except (OSError, ValueError, IndexError):
                continue
        return table
    try:
        listed = subprocess.run(["ps", "-A", "-o", "pid=,ppid=,pgid=,stat=,lstart="], capture_output=True, text=True,
                                timeout=30, env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.SubprocessError):
        return {}
    for line in listed.stdout.splitlines():
        parts = line.split(None, 4)
        if len(parts) == 5:
            table[int(parts[0])] = (int(parts[1]), int(parts[2]), parts[3], parts[4].strip())
    return table


def signal_group(group: int, sig: int) -> None:
    try:
        os.killpg(group, sig)
    except (ProcessLookupError, PermissionError):
        pass


def wait_groups_gone(groups: set[int], seconds: float) -> bool:
    end = time.monotonic() + seconds
    while True:
        if not any(g in groups and not state.startswith("Z") for _, g, state, _ in process_table().values()):
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(0.2)


class Seat:
    def __init__(self) -> None:
        home = Path.home()
        self.state = Path(os.environ.get("NEXUS_OPS_STATE") or home / "Codo" / "ops-scripts")
        self.codo = Path(os.environ.get("NEXUS_OPS_CODO") or home / "Codo")
        self.repo = Path(os.environ.get("NEXUS_OPS_REPO") or self.codo / "nexus-ship")
        self.ops_dir = Path(os.environ.get("NEXUS_OPS_DIR") or HERE)
        self.names_file = Path(os.environ.get("NEXUS_REAL_NAMES") or home / ".config" / "nexus" / "real-names")
        self.seat = self.state / "seat"
        self.taken = self.seat / "taken.tsv"
        self.review = self.seat / "needs-review"
        self.sq = self.state / "ship-queue"
        self.lq = self.state / "lane-queue"
        self.logs = self.state / "logs"
        self._successors: dict[str, list[str]] | None = None

    # ---- log -----------------------------------------------------------------------------------------------------------
    def log(self, message: str) -> None:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {one_line(message, 600)}\n"
        self.logs.mkdir(parents=True, exist_ok=True)
        targets = ["seat-intake.log"] + (["lane-runner.log"] if message.startswith("ALERT ") else [])
        for name in targets:
            with open(self.logs / name, "a", encoding="utf-8") as out:
                out.write(line)

    @contextmanager
    def lock(self, wait_s: float = 0):
        """One writer of the seat state at a time. flock is released by the kernel, so a dead holder never blocks."""
        self.seat.mkdir(parents=True, exist_ok=True)
        with open(self.seat / ".lock", "a") as handle:
            end = time.monotonic() + wait_s
            while True:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= end:
                        yield False
                        return
                    time.sleep(0.2)
            yield True

    # ---- state ---------------------------------------------------------------------------------------------------------
    def rows(self) -> list[dict]:
        try:
            text = self.taken.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        keys = ("branch", "sha", "lane", "answer", "time")
        return [dict(zip(keys, line.split("\t"))) for line in text.splitlines() if line.count("\t") == 4]

    def save(self, rows: list[dict]) -> None:
        write_atomic(self.taken, "".join(
            "\t".join(r[k] for k in ("branch", "sha", "lane", "answer", "time")) + "\n" for r in rows))

    def add_row(self, rows: list[dict], branch: str, sha: str, lane: str, answer: str) -> dict:
        row = {"branch": branch, "sha": sha, "lane": lane, "answer": answer, "time": time.strftime("%Y-%m-%dT%H:%M:%S")}
        rows.append(row)
        self.save(rows)
        return row

    def users(self) -> set[str]:
        try:
            lines = (self.seat / "users").read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return set()
        return {line.strip() for line in lines if line.strip() and not line.startswith("#")}

    def ignore_once(self, branch: str, why: str) -> None:
        path = self.seat / "ignored"
        seen = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        if branch not in seen:
            write_atomic(path, "".join(f"{b}\n" for b in seen + [branch]))
            self.log(f"ignored {branch}: {why}")

    def marker(self, branch: str) -> Path:
        _, user, task = branch.split("/", 2)
        return self.review / f"{user}-{task}"

    def waiting(self, branch: str) -> dict[str, str]:
        """The hand-over of this branch that waits for review, if any."""
        fields = read_fields(self.marker(branch))
        return fields if fields.get("branch") == branch else {}

    def drop_waiting(self, branch: str) -> None:
        """A newer hand-over was recorded: the one that waited for review is replaced."""
        if self.waiting(branch):
            self.marker(branch).unlink(missing_ok=True)

    # ---- text checks ---------------------------------------------------------------------------------------------------
    def names(self) -> list[str]:
        """The local real-name list, folded; [] when there is none (then nothing is taken and nothing is posted)."""
        try:
            lines = self.names_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        return [fold(line.strip()) for line in lines if line.strip() and not line.startswith("#")]

    @staticmethod
    def hit(names: list[str], text: str) -> bool:
        folded = fold(text)
        return any(name in folded for name in names)

    def name_location(self, names: list[str], mb: str, sha: str) -> str:
        """Where a real name is in the commit messages or added lines ("" = nowhere). Never holds the name itself."""
        log = run_git(self.repo, "log", "--format=%H%x00%B%x01", f"refs/remotes/origin/main..{sha}").stdout
        for block in log.split("\x01"):
            commit, _, body = block.strip("\n").partition("\x00")
            if body and self.hit(names, body):
                return f"the message of commit {commit[:12]}"
        for path in self.changed(mb, sha):
            if self.hit(names, path):
                return f"a file name in commit {sha[:12]}"
            diff = run_git(self.repo, "--literal-pathspecs", "diff", "--no-color", "--no-ext-diff", "--no-textconv",
                           "--no-renames", "--text", "-U0", mb, sha, "--", path).stdout
            number = None
            for line in diff.split("\n"):
                hunk = HUNK.match(line)
                if hunk:
                    number = int(hunk.group(1))
                elif number is not None and line.startswith("+"):
                    if self.hit(names, line[1:]):
                        return f"{path}:{number}"
                    number += 1
        return ""

    def changed(self, mb: str, sha: str) -> list[str]:
        out = run_git(self.repo, "diff", "--name-only", "--no-renames", "-z", mb, sha).stdout
        return [p for p in out.split("\0") if p]

    def check_message(self, message: str) -> None:
        names = self.names()
        if not names:
            raise SeatError("no real-name list, nothing can be checked")
        if len(message) > MAX_TEXT:
            raise Refused(f"the text has more than {MAX_TEXT} characters")
        if self.hit(names, message):
            raise Refused("the text holds a name of the real-name list")
        if has_private_address(message):
            raise Refused("the text holds a private address")

    # ---- posting -------------------------------------------------------------------------------------------------------
    def post(self, line: str, body: str = "", once_only: bool = False) -> None:
        """An empty commit on the seat branch, from a private bare scratch repository, pushed without force."""
        line, body = line.strip(), body.strip("\n")
        parts = re.match(r"(\S+) [^:\n]+: \S[^\n]*\Z", line)
        if not parts:
            raise Refused('the first line is not "<kind> <to> <task>: <text>"')
        if parts.group(1) not in KINDS:
            raise Refused(f"unknown kind; one of {', '.join(KINDS)}")
        message = line + (f"\n\n{body}" if body else "")
        self.check_message(message)
        scratch = self.state / ".seat.git"
        if not (scratch / "HEAD").is_file():
            self.state.mkdir(parents=True, exist_ok=True)
            run_git(self.state, "init", "-q", "--bare", str(scratch))
        url = run_git(self.repo, "remote", "get-url", "origin").stdout.strip()
        env = {"GIT_AUTHOR_NAME": "overwatch-seat-ozan", "GIT_COMMITTER_NAME": "overwatch-seat-ozan",
               "GIT_AUTHOR_EMAIL": "seat@invalid", "GIT_COMMITTER_EMAIL": "seat@invalid"}
        tries = int(os.environ.get("NEXUS_SEAT_TRIES", "5"))
        scale = float(os.environ.get("NEXUS_SEAT_SLEEP_SCALE", "1"))
        last = "no try made"
        for attempt in range(tries):
            try:
                run_git(scratch, "fetch", "-q", "--no-tags", url, f"+refs/heads/{SEAT_BRANCH}:refs/seat/tip")
                tip = run_git(scratch, "rev-parse", "refs/seat/tip").stdout.strip()
                if once_only:
                    recent = run_git(scratch, "log", "-50", "--format=%B%x00", tip).stdout.split("\0")
                    if message in (m.strip("\n") for m in recent):
                        return   # posted before (a crash or a lost answer after the push)
                commit = run_git(scratch, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", message, env=env).stdout.strip()
                run_git(scratch, "push", "-q", url, f"{commit}:refs/heads/{SEAT_BRANCH}")
                self.log(f"posted: {line}")
                return
            except SeatError as error:
                last = str(error)
                time.sleep(random.uniform(0.05, 0.4) * (attempt + 1) * scale)
        raise SeatError(f"could not post after {tries} tries: {last}")

    def answer(self, row: dict, kind: str, text: str, body: str = "", short: str = "") -> bool:
        """One automatic answer about a hand-over. `short` replaces text and body when they fail the text check.
        True when the row is settled for this kind (posted, or refused for good)."""
        _, user, task = row["branch"].split("/", 2)
        head = f"{kind} {user} {task}@{row['sha'][:12]}: "
        try:
            try:
                self.post(head + text, body, once_only=True)
            except Refused:
                if not short:
                    raise
                self.post(head + short, once_only=True)
        except Refused as error:
            self.log(f"ALERT SEAT the {kind} answer for lane {row['lane']} at {row['sha'][:12]} was refused: {error}")
        except SeatError as error:
            self.log(f"answer {kind} for {row['sha'][:12]} not posted: {error}")
            return False
        return True

    # ---- taking a hand-over --------------------------------------------------------------------------------------------
    def fetch(self) -> None:
        run_git(self.repo, "fetch", "-q", "--no-tags", "origin", f"+refs/heads/peer/*:{PEER_REFS}*",
                "+refs/heads/main:refs/remotes/origin/main")

    def merge_base(self, sha: str) -> str:
        return run_git(self.repo, "merge-base", "refs/remotes/origin/main", sha, check=False).stdout.strip()

    def message(self, sha: str) -> str:
        return run_git(self.repo, "log", "-1", "--format=%B", sha).stdout

    def consider(self, branch: str, sha: str, rows: list[dict], names: list[str]) -> None:
        parts = branch.split("/")
        if len(parts) != 3 or not all(SEGMENT.match(p) for p in parts[1:]):
            return self.ignore_once(branch, "not of the form peer/<user>/<task>")
        if parts[1] not in self.users():
            return self.ignore_once(branch, "the user is not in seat/users")
        if not READY.search(self.message(sha)) or any(r["branch"] == branch and r["sha"] == sha for r in rows):
            return None
        mb = self.merge_base(sha)
        if not mb:
            self.drop_waiting(branch)
            self.add_row(rows, branch, sha, "-", "refused")
            self.log(f"ALERT SEAT {sha[:12]} has no common history with main; not taken")
            return None
        branch_hit = self.hit(names, branch)
        location = "the branch name" if branch_hit else self.name_location(names, mb, sha)
        if location:
            self.drop_waiting(branch)
            # The answer names the task, so a hit in the branch name cannot be answered.
            row = self.add_row(rows, branch, sha, "-", "refused" if branch_hit else "-")
            self.log(f"ALERT SEAT real name in {location} of the hand-over {sha[:12]}; not taken")
            if not branch_hit:
                self.answer_name_hit(row, location)
                self.save(rows)
            return None
        paths = self.changed(mb, sha)
        if not paths:
            self.drop_waiting(branch)
            self.add_row(rows, branch, sha, "-", "-")   # answered by answer_states
            return None
        guarded = [p for p in paths if p.split("/", 1)[0].casefold() in REVIEW_ROOTS]
        if guarded:
            return self.ask_review(branch, sha, guarded)
        row = self.reserve(branch, sha, rows)
        self.drop_waiting(branch)
        self.make_lane(row, rows)
        return None

    def answer_name_hit(self, row: dict, location: str) -> None:
        if self.answer(row, "returned", f"not released; a name of the real-name list is in {location}; remove it and "
                       "send a new Ready: yes commit", short="not released; a real name is in the change or a message"):
            row["answer"] = "returned"

    def ask_review(self, branch: str, sha: str, guarded: list[str]) -> None:
        marker = self.marker(branch)
        before = self.waiting(branch)
        if before.get("sha") == sha:
            return
        replaced = f"replaced={before['sha']}\n" if before.get("sha") else ""
        write_atomic(marker, f"branch={branch}\nsha={sha}\npaths={' '.join(guarded[:20])}\n{replaced}")
        self.log(f"ALERT SEAT {branch} at {sha[:12]} changes {len(guarded)} pipeline path(s) ({guarded[0]}); nothing "
                 f"run, waits for review: seat_intake.py take {branch} --approved \"<reason>\"")

    def lane_name(self, branch: str) -> str:
        _, user, task = branch.split("/", 2)
        desc = re.sub(r"\.{2,}", ".", f"peer-{user}-{task}")[:70]
        # The ship runner reads "<digit>-fix-<digit>" and "-port-" in a name as its own fix and port lanes.
        desc = desc.replace("-fix-", "-fix_").replace("-port-", "-port_").rstrip(".-")
        desc = desc[:-5] if desc.endswith(".lock") else desc
        env = dict(os.environ, NEXUS_OPS_STATE=str(self.state), NEXUS_OPS_REPO=str(self.repo),
                   NEXUS_OPS_CODO=str(self.codo), NEXUS_OPS_DIR=str(self.ops_dir))
        p = subprocess.run(["bash", str(self.ops_dir / "lanename.sh"), desc], env=env, capture_output=True, text=True,
                           timeout=GIT_TIMEOUT_S * 2)
        name = p.stdout.strip()
        if p.returncode != 0 or not LANE_NAME.match(name):
            raise SeatError(f"no lane number: {one_line(p.stderr)}")
        return name

    def reserve(self, branch: str, sha: str, rows: list[dict]) -> dict:
        return self.add_row(rows, branch, sha, self.lane_name(branch), "new")

    def make_lane(self, row: dict, rows: list[dict], extra: str = "") -> bool:
        """The shape harness-gate.sh expects, then the gate, detached. Safe to repeat until it worked."""
        name, sha = row["lane"], row["sha"]
        worktree = self.codo / f"nexus-q-{name}"
        done = self.lq / "done"
        try:
            if run_git(self.repo, "rev-parse", "-q", "--verify", f"refs/heads/lane/q-{name}", check=False).returncode:
                run_git(self.repo, "branch", "--no-track", f"lane/q-{name}", sha)
            if not (worktree / ".git").exists():
                run_git(self.repo, "-c", "core.hooksPath=/dev/null", "worktree", "add", "-q", str(worktree),
                        f"lane/q-{name}")
            what = WHAT.findall(self.message(sha))
            title = one_line(what[-1] if what else f"Peer branch {row['branch']}", 120)
            meta = done / f"{name}.meta"
            if not meta.exists():
                write_atomic(meta, f"base=origin/main\npeer={row['branch']}\npeer_sha={sha}\ntitle={title}\n"
                                   f"repair_of=peer\n{extra}")
            if not (done / f"{name}.outcome").exists():
                write_atomic(done / f"{name}.outcome", "OK\n")
            row["answer"] = "-"
            self.save(rows)
            self.start_gate(name)
        except (SeatError, OSError) as error:
            if row["answer"] != "stuck":
                self.log(f"ALERT SEAT lane {name} could not be made or started, tried again every pass: {error}")
            row["answer"] = "stuck"
            self.save(rows)
            return False
        self.log(f"taken {row['branch']} at {sha[:12]} as lane {name}")
        return True

    def start_gate(self, name: str) -> None:
        gate = os.environ.get("NEXUS_SEAT_GATE") or str(HERE / "harness-gate.sh")
        env = dict(os.environ, NEXUS_OPS_STATE=str(self.state), NEXUS_OPS_REPO=str(self.repo),
                   NEXUS_OPS_CODO=str(self.codo), NEXUS_LANE_HARNESS=str(HERE.parent / "lane_harness.py"))
        self.logs.mkdir(parents=True, exist_ok=True)
        with open(self.logs / f"seat-gate-{name}.out", "ab") as out:
            # Its own session: launchd ending this job must not end the gate.
            process = subprocess.Popen(["/bin/bash", gate, name], cwd=str(self.state), env=env, stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=out, start_new_session=True)
        # Its own session, so its process group is its pid; the start time tells it from a later user of the number.
        started = process_table().get(process.pid, (0, 0, "", ""))[3]
        try:
            write_atomic(self.seat / "gates" / name, f"pid={process.pid}\nstarted={started}\n")
        except OSError as error:
            self.log(f"the check of lane {name} is not recorded, a newer hand-over cannot end it: {error}")

    def end_check(self, lane: str) -> bool:
        """End the check start_gate started for this lane, if that very process still runs. The harness runs its steps in
        sessions of their own and kills them hard when it is stopped, so: freeze the gate's group, let each step group
        (found by parent links) take TERM and remove its test Job, then end the gate. True when a check was ended."""
        record = self.seat / "gates" / lane
        fields = read_fields(record)
        if not fields:
            return False
        pid = int(fields["pid"]) if fields.get("pid", "").isdigit() else 0
        found = process_table().get(pid)
        record.unlink(missing_ok=True)
        if pid <= 1 or not found or not fields.get("started") or found[1] != pid or found[2].startswith("Z") \
                or found[3] != fields["started"] or pid == os.getpgrp():
            return False
        signal_group(pid, signal.SIGSTOP)
        try:
            table = process_table()
            gate = {p for p, row in table.items() if row[1] == pid}
            steps = {row[1] for row in table.values() if row[0] in gate and row[1] != pid and row[1] > 1}
            for group in steps:
                signal_group(group, signal.SIGTERM)
            if not wait_groups_gone(steps, float(os.environ.get("NEXUS_SEAT_END_WAIT_S", "90"))):
                self.log(f"a step of the check of lane {lane} did not end in time")
            signal_group(pid, signal.SIGTERM)
        finally:
            signal_group(pid, signal.SIGCONT)
        if not wait_groups_gone({pid}, 15):
            signal_group(pid, signal.SIGKILL)
        return True

    # ---- where a lane stands -------------------------------------------------------------------------------------------
    def record(self, folder: str, lane: str) -> Path:
        return self.sq / folder / f"{lane}.ship" if folder else self.sq / f"{lane}.ship"

    def successors(self) -> dict[str, list[str]]:
        """lane -> the lanes that carry its work on (port, ship fix, harness repair, containment); read once a command."""
        if self._successors is None:
            found: dict[str, list[str]] = {}
            for folder in ("done", "failed", "reland", "superseded", "held", ""):
                for path in (self.sq / folder).glob("*.ship"):
                    carried = re.search(r"-(?:port|fix)-(\d{8}-\d{4}-G\d+-D\d+-.+)\Z", path.stem)
                    if carried:
                        found.setdefault(carried.group(1), []).append(path.stem)
                    if folder in ("failed", "reland", "superseded"):
                        fields = read_fields(path)
                        nexts = [fields.get("relanded_as", "")]
                        if fields.get("superseded_kind") == "containment":
                            nexts.append(fields.get("superseded_by", ""))
                        found.setdefault(path.stem, []).extend(n.strip() for n in nexts if n.strip())
            for path in self.lq.glob("**/*-harness-repair-*.meta"):
                of = read_fields(path).get("repair_of")
                if of:
                    found.setdefault(of, []).append(path.stem)
            self._successors = found
        return self._successors

    def family(self, lane: str) -> list[str]:
        found = [lane]
        for name in found:
            found += [n for n in dict.fromkeys(self.successors().get(name, [])) if n not in found]
        return found

    def supersede(self, rows: list[dict]) -> None:
        """A newer hand-over of a branch replaces an older one that is checked or waits; an in-flight one is never
        touched."""
        for index, row in enumerate(rows):
            newer = next((r["sha"] for r in rows[index + 1:] if r["branch"] == row["branch"]), "")
            if not newer:
                newer = self.waiting(row["branch"]).get("sha", "")
            if not newer or row["lane"] == "-" or row["answer"] == "live":
                continue
            family = self.family(row["lane"])
            in_flight = any(any(self.sq.glob(f"inflight/*/{lane}.ship")) for lane in family)
            ended = not in_flight and self.end_check(row["lane"])
            moved = False
            for lane in family:
                for folder in ("", "held"):
                    source = self.record(folder, lane)
                    target = self.record("superseded", lane)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        os.replace(source, target)
                    except FileNotFoundError:
                        continue
                    moved = moved or lane == row["lane"]
                    with open(target, "a", encoding="utf-8") as out:
                        out.write(f"superseded_by=handover-{newer[:12]}\nsuperseded_kind=handover\n")
                    self.log(f"superseded lane {lane}: {row['branch']} has a newer hand-over {newer[:12]}")
            if ended:
                if not moved:
                    write_atomic(self.record("superseded", row["lane"]),
                                 f"branch=lane/q-{row['lane']}\nname={row['lane']}\n"
                                 f"superseded_by=handover-{newer[:12]}\nsuperseded_kind=handover\n")
                self.log(f"ended the check of lane {row['lane']}: {row['branch']} has a newer hand-over {newer[:12]}")

    def release_name(self, lane: str) -> str:
        try:
            text = (self.logs / "ship-runner.log").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        found = [ident for ident, names in re.findall(r"SHIPPED batch/(\S+): (.*)", text) if lane in names.split()]
        return found[-1] if found else ""

    def failed_checks(self, record: dict) -> tuple[list[str], list[str]]:
        """(check names, at most MAX_DETAIL_LINES lines of their detail) of the record's harness report."""
        try:
            checks = json.loads(Path(record.get("harness_report", "")).read_text(encoding="utf-8"))["checks"]
            failed = [c for c in checks if c.get("status") in ("fail", "error")]
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return [], []
        detail = []
        for check in failed:
            for line in str(check.get("detail") or "").splitlines():
                # Local paths carry the account name of this computer and stay here.
                line = re.sub(re.escape(str(self.codo)) + r"/nexus-q-[^/\s]+/", "", line)
                line = re.sub(r"/(?:Users|home)/[^/\s]+", "~", line)
                if line.strip():
                    detail.append(f"- {check.get('id', '?')}: {one_line(line, 160)}")
        return [str(c.get("id", "?")) for c in failed], detail[:MAX_DETAIL_LINES]

    def answer_state(self, row: dict) -> None:
        if row["lane"] == "-":
            if row["answer"] == "-":
                names = self.names()
                mb = self.merge_base(row["sha"])
                location = self.name_location(names, mb, row["sha"]) if names and mb else ""
                if location:
                    self.answer_name_hit(row, location)
                elif mb and not self.changed(mb, row["sha"]):
                    if self.answer(row, "info", "no change against main, nothing to do"):
                        row["answer"] = "info"
            return
        family = self.family(row["lane"])
        shipped = next((n for n in family if self.record("done", n).exists()), "")
        returned = next((n for n in family if self.record("returned", n).exists()), "")
        held = read_fields(self.record("held", row["lane"]))
        ported = any(self.record("reland", n).exists() or read_fields(self.record("failed", n)).get("relanded_as")
                     for n in family)
        kind, settled = "", False
        if shipped:
            kind = "live"
        elif returned:
            kind = "returned"
        elif held.get("harness") == "FAIL":
            kind = "returned"
        elif ported:
            kind = "info"
        if not kind or kind == row["answer"]:
            return
        if shipped:
            release = self.release_name(shipped)
            settled = self.answer(row, kind, f"released in {release}" if release else f"released, lane {shipped}")
        elif returned:
            reason = read_fields(self.record("returned", returned)).get("returned_reason", "not released")
            settled = self.answer(row, kind, f"not released; {reason}")
        elif kind == "returned":
            checks, detail = self.failed_checks(held)
            text = f"not released; failed checks: {', '.join(checks) or 'see Ozan, the report is not readable'}"
            settled = self.answer(row, kind, text[:600], "\n".join(detail), short=text[:600])
        else:
            settled = self.answer(row, kind, "it conflicts with main; Ozan's side ports it, nothing to do")
        if settled:
            row["answer"] = kind

    # ---- commands ------------------------------------------------------------------------------------------------------
    def once(self) -> int:
        with self.lock() as got:
            if not got:
                return 0
            rc = 0
            rows = self.rows()
            try:
                self.fetch()
                fetched = True
            except SeatError as error:
                self.log(f"fetch failed: {error}")
                fetched, rc = False, 1
            names = self.names()
            if not names:
                self.log("no real-name list: nothing is taken")
            elif fetched:
                for row in [r for r in rows if r["answer"] in ("new", "stuck")]:
                    self.make_lane(row, rows)
                refs = run_git(self.repo, "for-each-ref", "--format=%(objectname) %(refname)", PEER_REFS).stdout
                for line in refs.splitlines():
                    sha, ref = line.split(" ", 1)
                    try:
                        self.consider(ref[len("refs/remotes/origin/"):], sha, rows, names)
                    except (SeatError, OSError, subprocess.SubprocessError) as error:
                        self.log(f"hand-over {sha[:12]} not handled this pass: {error}")
            self.supersede(rows)
            for row in rows:
                if row["answer"] in ("live", "new", "stuck", "refused"):
                    continue
                try:
                    self.answer_state(row)
                except (SeatError, OSError) as error:
                    self.log(f"state of {row['sha'][:12]} not read this pass: {error}")
                self.save(rows)
            return rc

    def take(self, branch: str, reason: str, sha: str = "") -> int:
        branch = branch[len("origin/"):] if branch.startswith("origin/") else branch
        with self.lock(wait_s=120) as got:
            if not got:
                raise SeatError("another pass holds the lock")
            parts = branch.split("/")
            if len(parts) != 3 or not all(SEGMENT.match(p) for p in parts[1:]) or not self.waiting(branch):
                raise SeatError(f"{branch} does not wait for review")
            if not one_line(reason):
                raise SeatError("--approved needs a reason")
            waiting = self.waiting(branch)
            pinned = waiting.get("sha", "")
            if sha and not pinned.startswith(sha):
                raise SeatError(f"the hand-over that waits is {pinned[:12]}, not {sha}")
            if waiting.get("replaced") and not sha:
                raise SeatError(f"the branch changed while it waited; review {pinned[:12]} and pass --sha {pinned[:12]}")
            if parts[1] not in self.users():
                raise SeatError("the user is not in seat/users")
            names = self.names()
            mb = self.merge_base(pinned)
            if not names or not mb or self.name_location(names, mb, pinned):
                raise SeatError("the text check does not pass (no real-name list, or a real name)")
            rows = self.rows()
            if any(r["branch"] == branch and r["sha"] == pinned for r in rows):
                raise SeatError("taken before")
            row = self.reserve(branch, pinned, rows)
            self.marker(branch).unlink()
            self.log(f"review approved for {branch} at {pinned[:12]}: {one_line(reason)}")
            made = self.make_lane(row, rows, extra=f"approved_run={one_line(reason)}\n")
            self.supersede(rows)
            print(f"{row['lane']} ({pinned[:12]})" + ("" if made else ": not started yet, the next pass tries again"))
            return 0 if made else 1

    def give_back(self, lane: str, reason: str) -> int:
        reason = one_line(reason, 1000)
        with self.lock(wait_s=120) as got:
            if not got:
                raise SeatError("another pass holds the lock")
            rows = self.rows()
            row = next((r for r in reversed(rows) if r["lane"] != "-" and lane in self.family(r["lane"])), None)
            source = self.record("held", lane)
            if row is None:
                raise SeatError(f"{lane} is not a lane of a peer hand-over")
            if not source.exists():
                raise SeatError(f"{lane} has no held record")
            if not reason:
                raise SeatError("a reason is needed")
            self.check_message(f"returned {row['branch']}@{row['sha'][:12]}: not released; {reason}")
            target = self.record("returned", lane)
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(source, target)
            with open(target, "a", encoding="utf-8") as out:
                out.write(f"returned_reason={reason}\n")
            row["answer"] = "-"   # so that a pass posts it if this try fails
            self.save(rows)
            self.log(f"returned lane {lane}")
            if self.answer(row, "returned", f"not released; {reason}"):
                row["answer"] = "returned"
                self.save(rows)
                return 0
            print("held record moved; the answer is not posted yet, the next pass tries again", file=sys.stderr)
            return 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="seat_intake.py", description="Peer branches in, answers out as commits.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("once")
    take = sub.add_parser("take")
    take.add_argument("branch")
    take.add_argument("--approved", required=True)
    take.add_argument("--sha", default="")
    back = sub.add_parser("return")
    back.add_argument("lane")
    back.add_argument("reason")
    post = sub.add_parser("post")
    post.add_argument("line")
    post.add_argument("--body-file", type=Path)
    args = parser.parse_args(argv)
    seat = Seat()
    try:
        if args.command == "once":
            return seat.once()
        if args.command == "take":
            return seat.take(args.branch, args.approved, args.sha)
        if args.command == "return":
            return seat.give_back(args.lane, args.reason)
        body = args.body_file.read_text(encoding="utf-8") if args.body_file else ""
        seat.post(args.line, body)
        return 0
    except Refused as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 2
    except (SeatError, OSError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
