#!/usr/bin/env python3
"""Lane harness v1: the runner-enforced gate between "the agent exited 0" and the ship queue.

Design: docs/design/LANE_HARNESS_V1_2026_11_24.md (DRAFT until the PO session wires it). The ordered check list lives
in tools/delivery/checks.yaml; this file holds the logic a command line cannot express (git, queue and language rules)
and runs the manifest's commands. Every run writes `harness-report.json`, bound to the tree id of the branch it
judged, so a ship pretest can reuse a PASS for that exact tree instead of running the tests again.

  lane_harness.py --worktree DIR [--base origin/main] [--fetch] [--meta FILE] [--queue-dir DIR] [--report FILE]
                  [--profile lane|pretest|quick] [--integration auto|local|hosta|skip] [--carrier hosta|mac]
                  [--reuse-report FILE] [--agent-log FILE --agent-exit N] [--no-commit-derived] [--keep-going]
                  [--allow-paths] [--jobs N] [--pytest-workers N] [--dry-run]

Exit codes (typed, so the runner never has to grep text):
   0 pass            10 a check failed          12 conflict with fresh main     20 held for the Product Owner
A failed check, a conflict or an error wins over `held` (20): the held guarded path stays named in the report.

  30 no change       40 agent permission denied 41 agent infrastructure error   50 harness error (retry; never the lane's fault)

Nothing here pushes, opens a PR or deploys, and it reaches a host only through the repository's own HOST-A test runner
(tools/delivery/hosta_test_run.py); the only commit it makes is a derived-file re-render on the lane's own branch. The
HOST-A hand-off (`--integration hosta`) runs that runner and nothing else.

`--carrier hosta` (PO 2026-11-25, option A: the laptop keeps only agents and runners) carries java_scoped, integration
and frontend_vitest to HOST-A's ui2-test namespace in ONE tools/delivery/hosta_test_run.py call with the scope the Mac
would have used; every other step stays on the Mac. The Mac fallback is gone (PO 2026-12-09: heavy tests never run on
the PO's Mac): a runner error (exit 2/3, no answer, a timeout, a stale image) is retried once on HOST-A and a second
failure ends the phase as INFRA (exit 20, `infra_alert`), so the item waits. Only `--carrier mac` runs on the Mac.

Class 53 (2026-12-11: no check of any kind runs on the PO's Mac): under `--carrier hosta` EVERY test or build execution is a
phase of that one HOST-A run -- java_scoped and project_plan_reader (its :service:test joins the java phase),
frontend_build (`build`), frontend_tsc, frontend_vitest, time_shift (`time_shift`, the changed vitest files with the clock
moved ahead), integration and migration_integration, the governance and budget tests (`governance`), the tooling suite
(`pytest`) and the accept= commands that run a test or a build (accept_route). What stays here is static: git checks,
manifest and derived-file scripts, the privacy and secret scans of the commit. A phase HOST-A was not asked for skips, a
Gradle render of a derived file is not made here, `--integration local` needs `--carrier mac`, and a test that no phase
can carry is held for the PO -- never a Mac run.

Failure class 21 (G1611): the carrier is HOST-A by default (`--carrier hosta`; `NEXUS_HARNESS_CARRIER=mac` or `--carrier
mac` is the deliberate, person-set Mac run; there is no automatic fallback) and a Mac run takes ONE Gradle at a time
(`mac_gradle_slot`, a lock every Mac Gradle command of this harness and of jt.sh takes). A step that dies of
infrastructure -- Gradle daemon gone, OOM kill, evicted pod, unreachable carrier -- is classified INFRA, never a test
failure of the lane: it is retried once on HOST-A (on the Mac for `--carrier mac`), and a second infra death holds the
lane (exit 20, an ALERT naming the carrier in the report's `infra_alert`). Class 23: a lane that adds or changes a
db/migration file runs the PostgreSQL 16 schema tests in every profile (`migration_integration`).

One gate list (G1599): every profile selects its test steps from tools/delivery/pretest_scope.py `gate_list`, the
function the ship pretest uses, so a PASS (quick included) means the pretest's test set passed for this tree. The same
build added the per-lane semgrep + gitleaks scan on HOST-A (security_diff_scan, through tools/security/lane_diff_scan.sh)
and the ship-failure-class checks wall_clock_asserts (8), test_shape_rules (17, 18, advisory), time_shift (1) and
screen_smoke (11). `--dry-run` prints the plan for a tree without running anything."""
from __future__ import annotations

import argparse
import collections
import csv
import contextlib
import dataclasses
import fcntl
import glob
import hashlib
import importlib.util
import io
import json
import math
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - requirements-dev.txt installs it
    yaml = None

REPO = Path(__file__).resolve().parents[2]
MANIFEST = Path(__file__).with_name("checks.yaml")
REPORT_SCHEMA = "lane-harness-report/1"

EXIT_PASS, EXIT_CHECK_FAILED, EXIT_CONFLICT, EXIT_HELD = 0, 10, 12, 20
EXIT_NO_CHANGE, EXIT_AGENT_PERMISSION, EXIT_AGENT_INFRA, EXIT_HARNESS_ERROR = 30, 40, 41, 50
RESULT_NAMES = {EXIT_PASS: "PASS", EXIT_CHECK_FAILED: "CHECK_FAILED", EXIT_CONFLICT: "CONFLICT_WITH_MAIN",
                EXIT_HELD: "HELD_FOR_PO", EXIT_NO_CHANGE: "NO_CHANGE", EXIT_AGENT_PERMISSION: "AGENT_PERMISSION_DENIED",
                EXIT_AGENT_INFRA: "AGENT_INFRA_ERROR", EXIT_HARNESS_ERROR: "HARNESS_ERROR"}
# `cancelled` is a step stopped from outside (another group failed, or SIGTERM); it never carries an exit code itself.
# A step status that stops the run, and the exit code it carries. `warn`, `skipped`, `reused` and `pass` never stop it.
STATUS_EXIT = {"fail": EXIT_CHECK_FAILED, "conflict": EXIT_CONFLICT, "held": EXIT_HELD, "no_change": EXIT_NO_CHANGE,
               "agent_permission": EXIT_AGENT_PERMISSION, "agent_infra": EXIT_AGENT_INFRA, "error": EXIT_HARNESS_ERROR}

TAIL_LINES = 40
TAIL_LINE_CHARS = 300
AGENT_PERMISSION = re.compile(r"permission (?:was )?(?:auto-)?denied", re.I)
AGENT_INFRA = re.compile(r"quota|RESOURCE_EXHAUSTED|rate.?limit|usage limit|credits? (?:exhausted|exceeded)|\b429\b"
                         r"|empty conversation id|failed to start conversation|ECONNRESET|overloaded"
                         r"|(?:authentication|auth) (?:expired|failed)|timed out", re.I)
# Words that mark a test as security-relevant: never retried as flaky, whatever the manifest says (council item 9).
SECURITY_NAME = re.compile(r"security|authz|authoriz|credential|redact|sanitiz|transport|lease|admission|privacy|secret"
                           r"|encrypt|crypto|password|session|csrf|rbac|tls", re.I)


# Failure class 21: what an infrastructure death of a LOCAL (Mac) Gradle or vitest run looks like. A test failure never
# matches these; an exit by SIGKILL (137, -9) counts only when no test failure was listed.
INFRA_LOCAL = re.compile(r"Gradle build daemon disappeared unexpectedly|daemon (?:has )?(?:been )?(?:killed|stopped unexpectedly)"
                         r"|Out of memory: Kill|Killed: 9|Cannot allocate memory|unable to create (?:new )?native thread"
                         r"|There is insufficient memory for the Java Runtime|Could not create the Java Virtual Machine"
                         r"|The node was low on resource|Pod was evicted", re.I)
INFRA_EXIT = (137, -9)
# HOST-A answers (hosta_test_run.py `reason`) that mean the carrier itself could not do the work; the host being
# unable to run this tree at all (exit 3: NOT_CONFIGURED, IMAGE_STALE) is a configuration state, not a death.
HOSTA_EVICTED = ("preempted",)
MAC_GRADLE_LOCK_DEFAULT = "/tmp/nexus-mac-gradle.lock"


def local_infra(text: str, rc: int, failures: int = 0) -> str:
    """The infra kind of a failed local run ("" = a test or build failure of the lane). Only a run with no listed test
    failure can be an infrastructure death."""
    if rc == 0 or failures:
        return ""
    found = INFRA_LOCAL.search(text)
    if found:
        return found.group(0)[:60]
    return "process killed (exit %s)" % rc if rc in INFRA_EXIT else ""


def _lock_stale(path: Path) -> bool:
    try:
        pid = int((path / "pid").read_text().strip())
    except (OSError, ValueError):
        try:
            return time.time() - path.stat().st_mtime > 30      # a lock directory whose owner never wrote its pid
        except OSError:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


@contextlib.contextmanager
def mac_gradle_slot(ctx: "Context"):
    """One Gradle run at a time on the Mac (class 21: eight lanes of Gradle daemons killed each other under memory
    pressure). A `mkdir` lock with the owner's pid, the same protocol as ops_lib.sh `mac_gradle_lock`, so the harness
    and jt.sh exclude each other. Yields the seconds waited."""
    path = Path(os.environ.get("NEXUS_MAC_GRADLE_LOCK") or MAC_GRADLE_LOCK_DEFAULT)
    poll = float(os.environ.get("NEXUS_MAC_GRADLE_POLL_S") or 5)
    waited = 0.0
    while True:
        try:
            path.mkdir()
            (path / "pid").write_text("%d\n" % os.getpid())
            break
        except FileExistsError:
            if _lock_stale(path):
                shutil.rmtree(path, ignore_errors=True)
                continue
            if ctx.stop.is_set():
                raise Cancelled(ctx.stop_reason)
            time.sleep(poll)
            waited += poll
    try:
        yield waited
    finally:
        shutil.rmtree(path, ignore_errors=True)


class HarnessError(Exception):
    """Something the harness itself could not do (missing tool, unreadable manifest); never blamed on the lane."""


# --------------------------------------------------------------------------------------------------------------------
# Small helpers


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def clip(text: str, lines: int = TAIL_LINES) -> str:
    kept = [line[:TAIL_LINE_CHARS] for line in text.splitlines()[-lines:]]
    return "\n".join(kept)


def read_tail(path: Path, size: int = 65536) -> str:
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - size))
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


def strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)


def glob_to_regex(pattern: str) -> re.Pattern:
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        out.append("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c))
        i += 1
    return re.compile("".join(out) + r"\Z")


def path_matches(path: str, pattern: str) -> bool:
    """`dir/` is a directory prefix, a pattern with * ? ** is a glob, anything else is that file or a directory."""
    pattern = pattern.strip()
    if not pattern:
        return False
    if pattern.endswith("/"):
        return path.startswith(pattern)
    if any(ch in pattern for ch in "*?"):
        return glob_to_regex(pattern).match(path) is not None
    return path == pattern or path.startswith(pattern + "/")


def parse_meta(path: Path | None) -> dict:
    """The lane `.meta` (key=value lines, as lane-runner.sh writes it) plus the v1 fields: paths=, area=, backlog_id=,
    accept=. `paths=` takes globs separated by commas/spaces and may repeat; every `accept=` line is one command."""
    meta = {"paths": [], "accept": [], "area": "", "backlog_id": "", "allow_paths": False, "name": "", "raw": {}}
    if path is None:
        return meta
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as error:
        raise HarnessError("cannot read lane meta: %s" % error)
    for line in text.splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        meta["raw"][key] = value
        if key == "paths":
            meta["paths"] += [p for p in re.split(r"[,\s]+", value) if p]
        elif key == "accept" and value:
            meta["accept"].append(value)
        elif key in ("area", "backlog_id", "name"):
            meta[key] = value
        elif key == "allow_paths":
            meta["allow_paths"] = value.lower() in ("1", "true", "yes")
    return meta


def parse_ship_entry(path: Path) -> dict:
    entry = {}
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                entry[key.strip()] = value.strip()
    except OSError:
        pass
    return entry


# --------------------------------------------------------------------------------------------------------------------
# Result types


@dataclasses.dataclass
class Out:
    status: str            # pass | fail | warn | skipped | reused | error | held | conflict | no_change | agent_*
    detail: str = ""
    tail: str = ""
    extra: dict = dataclasses.field(default_factory=dict)
    duration_s: float | None = None     # set when the work ran elsewhere (a HOST-A phase), not while this step waited


@dataclasses.dataclass
class Context:
    worktree: Path
    manifest: dict
    manifest_sha: str
    args: argparse.Namespace
    meta: dict
    base_ref: str
    base_sha: str = ""
    merge_base: str = ""
    head: str = ""
    tree: str = ""
    tested_commit: str = ""
    tested_tree: str = ""
    branch: str = ""
    changed: list = dataclasses.field(default_factory=list)
    tier: str = "A"
    scope: dict | None = None
    affected: dict | None = None
    frontend_built: bool = False
    derived_commits: list = dataclasses.field(default_factory=list)
    notes: list = dataclasses.field(default_factory=list)
    extras: dict = dataclasses.field(default_factory=dict)
    log_dir: Path = Path(".")
    reuse: dict | None = None
    # Concurrency: heavy groups run on threads, each command in its own process group.
    stop: threading.Event = dataclasses.field(default_factory=threading.Event)
    terminated: bool = False
    stop_reason: str = ""
    lock: threading.RLock = dataclasses.field(default_factory=threading.RLock)
    frontend_lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    procs: set = dataclasses.field(default_factory=set)
    snapshot_dir: Path | None = None
    snapshot_tree: str = ""
    concurrent: bool = False
    # --carrier hosta: the one shared HOST-A run, made by whichever carried step needs it first.
    hosta_lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    hosta: dict | None = None

    def say(self, message: str) -> None:
        """A progress line, only when groups run concurrently (the single-stream run stays as quiet as before)."""
        if self.concurrent:
            with self.lock:
                print(message, file=sys.stderr, flush=True)

    def stop_run(self, reason: str, terminated: bool = False) -> None:
        """Cancel the run: running commands are killed (process group), steps not yet started are not run."""
        with self.lock:
            if not self.stop.is_set():
                self.stop_reason = reason
            self.terminated = self.terminated or terminated
            self.stop.set()
            victims = list(self.procs)
        for proc in victims:
            self._kill(proc)

    @staticmethod
    def _kill(proc: subprocess.Popen) -> None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    def pytest_workers(self) -> int:
        """xdist workers for the tooling suite: the workflow's `-n 2` on a lone run is far below a 10-core Mac, so the
        CPU budget is split with the other groups (`--pytest-workers` pins it)."""
        if getattr(self.args, "pytest_workers", 0):
            return self.args.pytest_workers
        cores = os.cpu_count() or 2
        return max(2, min(cores // 2, 6)) if self.args.jobs > 1 else max(2, min(cores - 2, 8))

    def snapshot(self) -> Path:
        """An export of HEAD (what the commit contains, as GitHub's clean checkout sees it); re-exported when HEAD moved."""
        with self.lock:
            if self.snapshot_dir and self.snapshot_tree == self.tree:
                return self.snapshot_dir
            self.close()
            target = Path(tempfile.mkdtemp(prefix="lane-harness-head-"))
            proc = subprocess.Popen(["git", "-C", str(self.worktree), "archive", "--format=tar", "HEAD"],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
                    tar.extractall(target, filter="data")
                err = proc.stderr.read().decode(errors="replace")
                if proc.wait() != 0:
                    raise HarnessError("git archive HEAD failed: " + err.strip()[:160])
            except (tarfile.TarError, OSError) as error:
                proc.kill()
                shutil.rmtree(target, ignore_errors=True)
                raise HarnessError("cannot export HEAD: %s" % str(error)[:160])
            except HarnessError:
                shutil.rmtree(target, ignore_errors=True)
                raise
            self.snapshot_dir, self.snapshot_tree = target, self.tree
            return target

    def close(self) -> None:
        if self.snapshot_dir:
            shutil.rmtree(self.snapshot_dir, ignore_errors=True)
            self.snapshot_dir = None

    def git(self, *argv: str, check: bool = False, input_text: str | None = None) -> subprocess.CompletedProcess:
        result = subprocess.run(["git", "-C", str(self.worktree), *argv], capture_output=True, text=True,
                                input=input_text, timeout=300)
        if check and result.returncode != 0:
            raise HarnessError("git %s failed: %s" % (" ".join(argv[:3]), result.stderr.strip()[:200]))
        return result

    def refresh(self) -> None:
        """Re-read HEAD, its tree id and the changed paths (after a derived-file commit moved the branch)."""
        self.head = self.git("rev-parse", "HEAD", check=True).stdout.strip()
        self.tree = self.git("rev-parse", "HEAD^{tree}", check=True).stdout.strip()
        self.tested_commit = ""
        self.tested_tree = ""
        self.merge_base = self.git("merge-base", self.base_sha, "HEAD").stdout.strip() or self.base_sha
        names = self.git("diff", "--name-only", "--no-renames", "-z", self.merge_base, "HEAD", check=True).stdout
        self.changed = sorted(p for p in names.split("\0") if p)
        self.scope = None
        self.affected = None

    def any_changed(self, when: str, when_not: str | None = None) -> bool:
        pattern, excluded = re.compile(when), re.compile(when_not) if when_not else None
        return any(pattern.search(p) and not (excluded and excluded.search(p)) for p in self.changed)

    def gradle_flags(self) -> list:
        raw = os.environ.get("LANE_HARNESS_GRADLE_FLAGS")
        return raw.split() if raw is not None else ["--no-daemon", "--console=plain"]

    def expand(self, argv: list) -> list:
        out = []
        for item in argv:
            if item == "{gradle_flags}":
                out += self.gradle_flags()
            else:
                text = str(item).replace("{python}", sys.executable).replace("{base}", self.base_ref) \
                    .replace("{worktree}", str(self.worktree)).replace("{pytest_workers}", str(self.pytest_workers())) \
                    .replace("{merge_base}", self.merge_base).replace("{head}", self.head)
                if "{snapshot}" in text:
                    text = text.replace("{snapshot}", str(self.snapshot()))
                out.append(text)
        return out

    def run(self, argv: list, *, step_id: str, cwd: Path | None = None, env: dict | None = None,
            timeout: int = 900) -> tuple:
        """Run one command, output to logs/<step>.log. Returns (returncode, tail, timed_out). Raises Cancelled when the
        run was stopped from outside (another group failed, SIGTERM) while the command was running."""
        if self.stop.is_set():
            raise Cancelled(self.stop_reason)
        if argv and Path(str(argv[0])).name == "gradlew":
            with mac_gradle_slot(self) as waited:
                if waited:
                    with self.lock:
                        self.extras["mac_gradle_wait_s"] = round(self.extras.get("mac_gradle_wait_s", 0) + waited, 1)
                return self._run(argv, step_id=step_id, cwd=cwd, env=env, timeout=timeout)
        return self._run(argv, step_id=step_id, cwd=cwd, env=env, timeout=timeout)

    def step_log(self, step_id: str) -> str:
        """The (ANSI-stripped) tail of a step's log, for the infra classification."""
        return strip_ansi(read_tail(self.log_dir / (re.sub(r"[^A-Za-z0-9_.-]", "_", step_id) + ".log"), 200000))

    def _run(self, argv: list, *, step_id: str, cwd: Path | None, env: dict | None, timeout: int) -> tuple:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        log = self.log_dir / (re.sub(r"[^A-Za-z0-9_.-]", "_", step_id) + ".log")
        full_env = dict(os.environ)
        full_env.update(env or {})
        with open(log, "wb") as handle:
            try:
                proc = subprocess.Popen(argv, cwd=str(cwd or self.worktree), env=full_env, stdout=handle,
                                        stderr=subprocess.STDOUT, start_new_session=True)
            except OSError as error:
                return 127, "cannot start %s: %s" % (argv[0], error), False
            with self.lock:
                self.procs.add(proc)
            if self.stop.is_set():          # stopped between the check above and the registration
                self._kill(proc)
            try:
                rc, timed_out = proc.wait(timeout=timeout), False
            except subprocess.TimeoutExpired:
                self._kill(proc)
                proc.wait()
                rc, timed_out = 124, True
            finally:
                with self.lock:
                    self.procs.discard(proc)
        if self.stop.is_set() and rc != 0:
            raise Cancelled(self.stop_reason)
        return rc, clip(strip_ansi(read_tail(log))), timed_out


class Cancelled(Exception):
    """The run was stopped from outside while a step was running."""


# --------------------------------------------------------------------------------------------------------------------
# Embedded PostgreSQL 16 (no Docker): the Zonky binaries Gradle already caches for other modules


class EmbeddedPostgresError(HarnessError):
    pass


def _platform_key() -> str:
    system, machine = platform.system(), platform.machine().lower()
    if system == "Darwin":
        return "darwin-arm64v8" if machine in ("arm64", "aarch64") else "darwin-amd64"
    if system == "Linux":
        return "linux-arm64v8" if machine in ("arm64", "aarch64") else "linux-amd64"
    raise EmbeddedPostgresError("no embedded PostgreSQL binaries for %s/%s" % (system, machine))


def find_pg_archive() -> Path:
    override = os.environ.get("LANE_HARNESS_PG_ARCHIVE")
    if override:
        if not Path(override).is_file():
            raise EmbeddedPostgresError("LANE_HARNESS_PG_ARCHIVE is not a file")
        return Path(override)
    gradle_home = Path(os.environ.get("GRADLE_USER_HOME") or Path.home() / ".gradle")
    pattern = str(gradle_home / "caches/modules-2/files-2.1/io.zonky.test.postgres" /
                  ("embedded-postgres-binaries-%s" % _platform_key()) / "16.*" / "*" / "*.jar")
    jars = glob.glob(pattern)

    def version(path: str) -> tuple:
        return tuple(int(x) for x in re.findall(r"\d+", Path(path).parents[1].name))

    if not jars:
        raise EmbeddedPostgresError("no cached PostgreSQL 16 binaries (io.zonky.test.postgres) under the Gradle cache; "
                                    "run an integration build once or use --integration hosta")
    return Path(max(jars, key=version))


def provision_pg(cache_root: Path | None = None) -> Path:
    """Unpack the cached PostgreSQL 16 archive once into a shared directory and return its bin/ directory."""
    archive = find_pg_archive()
    cache_root = cache_root or Path(os.environ.get("LANE_HARNESS_CACHE") or Path.home() / ".cache/nexus-lane-harness")
    cache_root.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(str(archive).encode()).hexdigest()[:10]
    target = cache_root / ("pg16-%s" % key)
    marker = target / ".complete"
    with open(cache_root / ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not marker.exists():
            shutil.rmtree(target, ignore_errors=True)
            target.mkdir(parents=True)
            payload = archive
            holder = None
            if archive.suffix == ".jar":
                with zipfile.ZipFile(archive) as jar:
                    names = [n for n in jar.namelist() if n.endswith((".txz", ".tar.xz"))]
                    if not names:
                        raise EmbeddedPostgresError("the PostgreSQL archive holds no .txz payload")
                    holder = tempfile.TemporaryDirectory(prefix="lhpg-x-")
                    payload = Path(jar.extract(names[0], holder.name))
            try:
                with tarfile.open(payload, mode="r:xz") as tar:
                    tar.extractall(target, filter="data")
            finally:
                if holder:
                    holder.cleanup()
            marker.write_text("ok\n")
    if not (target / "bin" / "initdb").is_file():
        raise EmbeddedPostgresError("the unpacked PostgreSQL has no bin/initdb")
    return target / "bin"


class EmbeddedPostgres:
    """A throwaway PostgreSQL 16 on 127.0.0.1 with trust auth, started from the cached binaries. Same server settings
    as the workflow's container (max_connections=200, fsync off)."""

    def __init__(self, bin_dir: Path | None = None):
        self.bin_dir = bin_dir
        self.root: Path | None = None
        self.port = 0

    def __enter__(self) -> "EmbeddedPostgres":
        self.bin_dir = self.bin_dir or provision_pg()
        self.root = Path(tempfile.mkdtemp(prefix="lhpg-", dir="/tmp"))   # short path: unix socket limit
        data = self.root / "data"
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        init = subprocess.run([str(self.bin_dir / "initdb"), "-D", str(data), "-U", "postgres", "-A", "trust",
                               "-E", "UTF8", "--no-sync"], capture_output=True, text=True, timeout=180)
        if init.returncode != 0:
            self._cleanup()
            raise EmbeddedPostgresError("initdb failed: " + clip(init.stderr or init.stdout, 5))
        options = ("-p %d -c listen_addresses=127.0.0.1 -c unix_socket_directories=%s -c max_connections=200 "
                   "-c fsync=off -c synchronous_commit=off -c full_page_writes=off" % (self.port, self.root))
        start = subprocess.run([str(self.bin_dir / "pg_ctl"), "-D", str(data), "-o", options, "-l",
                                str(self.root / "pg.log"), "-w", "-t", "60", "start"],
                               capture_output=True, text=True, timeout=120)
        if start.returncode != 0:
            tail = clip(read_tail(self.root / "pg.log"), 8)
            self._cleanup()
            raise EmbeddedPostgresError("pg_ctl start failed: " + tail)
        return self

    @property
    def jdbc_url(self) -> str:
        return "jdbc:postgresql://127.0.0.1:%d/postgres?user=postgres" % self.port

    def _cleanup(self) -> None:
        if self.root:
            shutil.rmtree(self.root, ignore_errors=True)
            self.root = None

    def __exit__(self, *exc) -> None:
        if self.root and self.bin_dir:
            subprocess.run([str(self.bin_dir / "pg_ctl"), "-D", str(self.root / "data"), "-m", "immediate", "-w", "stop"],
                           capture_output=True, text=True, timeout=120)
        self._cleanup()


# --------------------------------------------------------------------------------------------------------------------
# Steps. Each takes (ctx, step) and returns Out.


def step_agent_outcome(ctx: Context, step: dict) -> Out:
    log_path, agent_exit = ctx.args.agent_log, ctx.args.agent_exit
    if log_path is None and agent_exit is None:
        return Out("skipped", "no agent log or exit code given")
    text = read_tail(Path(log_path), 200000) if log_path else ""
    ahead = int(ctx.git("rev-list", "--count", "%s..HEAD" % ctx.merge_base).stdout.strip() or 0)
    failed_run = agent_exit not in (None, 0, 3) or ahead == 0
    if failed_run and AGENT_PERMISSION.search(text):
        return Out("agent_permission", "the agent's permission request was auto-denied; extend its permissions and re-queue",
                   clip(text, 8))
    if failed_run and AGENT_INFRA.search(text):
        return Out("agent_infra", "quota, timeout or start error in the agent run; retry once or switch engine", clip(text, 8))
    if agent_exit not in (None, 0, 3):
        return Out("agent_infra", "the agent exited with status %s and no recognised marker" % agent_exit, clip(text, 8))
    return Out("pass", "agent exit %s" % agent_exit)


def step_preconditions(ctx: Context, step: dict) -> Out:
    ahead = int(ctx.git("rev-list", "--count", "%s..HEAD" % ctx.merge_base).stdout.strip() or 0)
    if ahead == 0 or not ctx.changed:
        return Out("no_change", "no commit or an empty diff against %s" % ctx.base_ref)
    dirty = [line for line in ctx.git("status", "--porcelain").stdout.splitlines() if line.strip()]
    if dirty:
        return Out("fail", "the working tree is not clean (%d entries): %s" % (len(dirty), "; ".join(dirty[:10])))
    bodies = ctx.git("log", "--format=%H%x00%B%x01", "%s..HEAD" % ctx.merge_base).stdout.split("\x01")
    missing = [b.split("\0", 1)[0][:10] for b in bodies if b.strip() and "Co-Authored-By:" not in b]
    extra = {"commits_without_trailer": missing} if missing else {}
    return Out("pass", "%d commit(s), %d changed path(s), clean tree" % (ahead, len(ctx.changed)), extra=extra)


def step_main_conflict(ctx: Context, step: dict) -> Out:
    result = ctx.git("merge-tree", "--write-tree", "--name-only", "--no-messages", ctx.base_sha, "HEAD")
    if result.returncode == 0:
        return Out("pass", "merges cleanly with %s" % ctx.base_ref)
    if result.returncode != 1:
        return Out("error", "git merge-tree failed (git >= 2.38 needed): " + clip(result.stderr, 3))
    lines = result.stdout.splitlines()[1:]
    files = []
    for line in lines:
        if not line.strip():
            break
        files.append(line.strip())
    generated = re.compile(ctx.manifest["generated_paths"])
    merged = re.compile(ctx.manifest.get("runner_merged_paths") or r"(?!)")
    real = [f for f in files if not generated.search(f) and not merged.search(f)]
    if files and not real:
        return Out("pass", "only rendered or runner-merged files differ from %s; the ship runner re-renders or merges "
                   "them by item id" % ctx.base_ref, extra={"rendered_conflicts": files})
    return Out("conflict", "%d file(s) conflict with %s: %s" % (len(real), ctx.base_ref, ", ".join(real[:10])),
               extra={"conflict_files": real[:50]})


def step_guarded_paths(ctx: Context, step: dict) -> Out:
    guarded = re.compile(ctx.manifest["guarded_paths"])
    hits = [p for p in ctx.changed if guarded.search(p)]
    tier_b, excl = re.compile(ctx.manifest["tier_b_paths"]), re.compile(ctx.manifest["tier_b_exclude"])
    if hits:
        ctx.tier = "C"
    elif any(tier_b.search(p) and not excl.search(p) for p in ctx.changed):
        ctx.tier = "B"
    else:
        ctx.tier = "A"
    if hits and not (ctx.meta["allow_paths"] or ctx.args.allow_paths):
        return Out("held", "tier C: %d guarded path(s) need a person: %s" % (len(hits), ", ".join(hits[:8])),
                   extra={"guarded": hits[:50]})
    note = " (allow_paths set)" if hits else ""
    return Out("pass", "tier %s%s" % (ctx.tier, note), extra={"guarded": hits[:50]} if hits else {})


def step_declared_paths(ctx: Context, step: dict) -> Out:
    declared = ctx.meta["paths"]
    if not declared:
        return Out("warn" if ctx.args.require_declared else "skipped",
                   "no paths= declared in the lane meta" + ("; required" if ctx.args.require_declared else ""))
    implicit = [p for d in ctx.manifest.get("derived", []) for p in d.get("add", [])]
    outside = [p for p in ctx.changed if not any(path_matches(p, pat) for pat in declared + implicit)]
    if outside:
        return Out("fail", "%d changed path(s) outside the declared paths=: %s" % (len(outside), ", ".join(outside[:10])),
                   extra={"outside_declared": outside[:50]})
    return Out("pass", "all %d changed path(s) inside paths=%s" % (len(ctx.changed), ",".join(declared)))


# -- derived files -----------------------------------------------------------------------------------------------------

INVENTORY = "docs/repo_inventory.csv"
INVENTORY_ROW = ("tests/{name},false,true,true,file,LIVE_TOOLING,tools/tests/{name},live-test; discovery,"
                 ".github/workflows/validation.yml:375,Tests live Java delivery/governance or a retained tool; "
                 "retain coverage outside history.")


def repo_inventory_plan(root: Path) -> tuple:
    """(new_text or None, added names, removed names): one LIVE_TOOLING row per tools/tests/test_*.py, as
    test_live_tooling_discovery requires. Other rows are kept byte for byte."""
    path = root / INVENTORY
    if not path.is_file():
        return None, [], []
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    rows = list(csv.reader(io.StringIO(text)))
    if len(rows) != len(lines):
        raise HarnessError("docs/repo_inventory.csv has multi-line rows; the harness cannot edit it safely")
    on_disk = {p.name for p in (root / "tools/tests").glob("test_*.py")}
    header = rows[0]
    col = {name: i for i, name in enumerate(header)}
    live_rows = {}
    for index, row in enumerate(rows[1:], start=1):
        if row and row[col["path"]].startswith("tests/test_") and row[col["classification"]] == "LIVE_TOOLING":
            live_rows[Path(row[col["path"]]).name] = index
    # test_live_tooling_discovery pins these three without a row.
    pinned = {"test_gov_po_3_ci_privacy_gate_baseline.py", "test_live_project_governance.py", "test_live_tooling_discovery.py"}
    added = sorted(on_disk - set(live_rows) - pinned)
    removed = sorted(n for n in set(live_rows) - on_disk
                     if rows[live_rows[n]][col["proposed_destination"]].startswith("tools/tests/"))
    if not added and not removed:
        return None, [], []
    keep = [line for i, line in enumerate(lines) if not any(live_rows[n] == i for n in removed)]
    for name in added:
        new = INVENTORY_ROW.format(name=name)
        at = None
        for i, line in enumerate(keep):
            first = line.split(",", 1)[0]
            if first.startswith("tests/test_") and first <= "tests/" + name:
                at = i + 1
        if at is None:
            at = next((i for i, line in enumerate(keep) if line.startswith("tests/")), len(keep))
        keep.insert(at, new)
    return "\n".join(keep) + "\n", added, removed


def _porcelain_paths(ctx: Context) -> list:
    out = ctx.git("status", "--porcelain", "-z").stdout
    return [entry[3:] for entry in out.split("\0") if len(entry) > 3]


def _gradle_argv(argv: list) -> bool:
    return bool(argv) and Path(str(argv[0])).name in ("gradlew", "gradle")


def step_derived_files(ctx: Context, step: dict) -> Out:
    try:
        from tools.delivery import rendered_files as rf
    except ImportError:
        import rendered_files as rf

    if set(ctx.changed) & set(rf.RENDERED_PATHS):
        violations = rf.check_hand_edited_rendered_files(ctx.worktree, base_ref=ctx.merge_base, head_ref="HEAD")
        if violations:
            return Out("fail", violations[0], "\n".join(violations), extra={"violations": violations})
    done, stale_check_only, skipped, not_here = [], [], [], []
    for entry in ctx.manifest.get("derived", []):
        if entry.get("when") and not ctx.any_changed(entry["when"]):
            continue
        ident = entry["id"]
        if entry.get("builtin") == "repo_inventory":
            new_text, added, removed = repo_inventory_plan(ctx.worktree)
            if new_text is None:
                continue
            if ctx.args.no_commit_derived:
                stale_check_only.append(ident)
                continue
            (ctx.worktree / INVENTORY).write_text(new_text, encoding="utf-8")
        else:
            if entry.get("check"):
                rc, _, _ = ctx.run(ctx.expand(entry["check"]), step_id="derived-%s-check" % ident, timeout=300)
                if rc == 0:
                    continue
            elif ctx.args.no_commit_derived:
                skipped.append(ident)
                continue
            if _gradle_argv(entry["render"]) and getattr(ctx.args, "carrier", "hosta") == "hosta":
                # Class 53: a Gradle render is a test run in record mode; it never runs on this machine. The scoped Java
                # run on HOST-A still fails a stale file, and the author re-renders it there.
                not_here.append(ident)
                continue
            if ctx.args.no_commit_derived:
                stale_check_only.append(ident)
                continue
            env = {k: ctx.expand([v])[0] for k, v in (entry.get("render_env") or {}).items()}
            cwd = ctx.worktree / entry["render_cwd"] if entry.get("render_cwd") else None
            rc, tail, _ = ctx.run(ctx.expand(entry["render"]), step_id="derived-%s-render" % ident, cwd=cwd, env=env,
                                  timeout=1800)
            if rc == 0 and entry.get("after"):
                rc, tail, _ = ctx.run(ctx.expand(entry["after"]), step_id="derived-%s-after" % ident, timeout=300)
            if rc != 0:
                return Out("error", "re-rendering %s failed (exit %s)" % (ident, rc), tail)
        add = entry.get("add", [])
        dirty = _porcelain_paths(ctx)
        unexpected = [p for p in dirty if p not in add]
        if unexpected:
            return Out("error", "re-rendering %s touched unexpected paths: %s" % (ident, ", ".join(unexpected[:8])))
        if not dirty:
            continue
        ctx.git("add", "--", *add, check=True)
        identity = []
        if not ctx.git("config", "user.name").stdout.strip():
            identity = ["-c", "user.name=lane-harness", "-c", "user.email=lane-harness@" + "localhost.invalid"]
        trailer = "Co-Authored-By: %s <noreply@%s>" % (ctx.manifest["commit_trailer_model"], "anthropic" + ".com")
        message = "%s on the current main\n\n%s\n" % (entry["message"], trailer)
        ctx.git(*identity, "commit", "-q", "--no-verify", "-m", message, check=True)
        done.append(ident)
    ctx.refresh()
    ctx.derived_commits += done
    if stale_check_only:
        return Out("fail", "derived files are stale (check-only run): %s" % ", ".join(stale_check_only),
                   extra={"stale": stale_check_only})
    detail = "re-rendered and committed: %s" % ", ".join(done) if done else "all derived files current"
    if skipped:
        detail += "; not checkable without rendering: %s" % ", ".join(skipped)
    if not_here:
        detail += ("; not re-rendered here (a Gradle render never runs on this machine under --carrier hosta, class 53; "
                   "the HOST-A java phase fails a stale one): %s" % ", ".join(not_here))
    return Out("pass", detail, extra={"committed": done, "not_rendered": not_here} if not_here else {"committed": done})


# -- static checks -----------------------------------------------------------------------------------------------------


def step_whitespace(ctx: Context, step: dict) -> Out:
    result = ctx.git("diff", "--check", ctx.merge_base, "HEAD")
    if result.returncode == 0:
        return Out("pass", "git diff --check clean")
    return Out("fail", "whitespace or conflict-marker findings", clip(result.stdout, 12))


def _secret_patterns() -> list:
    """High-signal shapes only, assembled at runtime so this file is not itself a finding."""
    return [("private key block", re.compile("-----BEGIN " + r"(?:[A-Z]+ )?PRIVATE " + "KEY-----")),
            ("cloud access key id", re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b")),
            ("source-host token", re.compile(r"\bgh[pousr]_" + r"[A-Za-z0-9]{36,}\b")),
            ("chat token", re.compile(r"\bxox[baprs]-" + r"[A-Za-z0-9-]{10,}"))]


def added_lines(ctx: Context, paths: list | None = None) -> list:
    """(path, line number, text) of every line the lane adds, binary files excluded."""
    argv = ["diff", "--unified=0", "--no-renames", "--no-color", ctx.merge_base, "HEAD"]
    if paths:
        argv += ["--", *paths]
    out, path, line_no, rows = ctx.git(*argv).stdout, None, 0, []
    for raw in out.splitlines():
        if raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else None
        elif raw.startswith("@@"):
            match = re.search(r"\+(\d+)", raw)
            line_no = int(match.group(1)) if match else 0
        elif raw.startswith("+") and path:
            rows.append((path, line_no, raw[1:]))
            line_no += 1
    return rows


# The gitleaks `generic-api-key` rule, run on the lines a lane adds. gitleaks is not installed on the lane carrier, and
# two ship batches on 2026-12-01 failed the HOST-A pre-merge gate on secret-shaped test literals this built-in scan did
# not know. The rule data (regex, entropy 3.5, keywords, the four rule allowlists with their stopword list, and the
# global allowlist) is copied verbatim from the gitleaks default config, tag v8.30.1 (config/gitleaks.toml; v8.30.0 is
# identical), into gitleaks_generic_api_key.json. gitleaks' own detect order is kept: keyword prefilter, regex, secret =
# capture group 1, entropy <= threshold skips, then the allowlists (OR by default, AND where the config says so; target
# secret/match/line). The repository's own `.gitleaks.toml` [[allowlists]] naming this rule are honoured as the gate does.
# Limits: line by line (gitleaks scans a whole patch, so a match that spans two lines is not seen) and RE2 -> Python
# regex dialect (translated in _re2_to_python); the deploy gate stays the authority.
GENERIC_KEY_RULE_FILE = Path(__file__).with_name("gitleaks_generic_api_key.json")
GENERIC_KEY_RULE_ID = "generic-api-key"


def _re2_to_python(pattern: str) -> str:
    """The two RE2 spellings Python rejects: `\\z` (end of text) and a mid-pattern `(?i)` (applies to the rest)."""
    pattern = pattern.replace("\\z", "\\Z")
    at = pattern.find("(?i)", 1)
    if at > 0:
        pattern = pattern[:at] + "(?i:" + pattern[at + 4:] + ")"
    return pattern


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in collections.Counter(text).values())


@dataclasses.dataclass
class _Allow:
    """One gitleaks allowlist: criteria are OR-ed unless `condition` is AND (then every criterion given must hold)."""
    condition: str = "OR"
    target: str = "secret"
    paths: tuple = ()
    regexes: tuple = ()
    stopwords: tuple = ()

    @classmethod
    def build(cls, raw: dict) -> "_Allow":
        return cls(condition=str(raw.get("condition", "OR")).upper(), target=str(raw.get("regexTarget") or "secret"),
                   paths=tuple(re.compile(_re2_to_python(p), re.ASCII) for p in raw.get("paths", [])),
                   regexes=tuple(re.compile(_re2_to_python(p), re.ASCII) for p in raw.get("regexes", [])),
                   stopwords=tuple(w.lower() for w in raw.get("stopwords", [])))

    def allows(self, path: str, secret: str, match: str, line: str) -> bool:
        subject = {"match": match, "line": line}.get(self.target, secret)
        lowered = secret.lower()
        checks = []
        if self.paths:
            checks.append(any(p.search(path) for p in self.paths))
        if self.regexes:
            checks.append(any(r.search(subject) for r in self.regexes))
        if self.stopwords:
            checks.append(any(w in lowered for w in self.stopwords))
        if not checks:
            return False
        return all(checks) if self.condition == "AND" else any(checks)


@dataclasses.dataclass
class GenericKeyRule:
    regex: re.Pattern
    entropy: float
    keywords: tuple
    allowlists: tuple     # rule allowlists, then the global one, then the repository's own for this rule

    @classmethod
    def load(cls, repo_config: Path | None = None) -> "GenericKeyRule":
        data = json.loads(GENERIC_KEY_RULE_FILE.read_text(encoding="utf-8"))
        rule, allowlists = data["rule"], [_Allow.build(a) for a in data["rule"]["allowlists"]]
        allowlists.append(_Allow.build(data["global_allowlist"]))
        if repo_config is not None and repo_config.is_file():
            try:
                import tomllib
                extra = tomllib.loads(repo_config.read_text(encoding="utf-8")).get("allowlists", [])
            except (ImportError, ValueError):   # no tomllib or an unreadable file: fewer exemptions, never more
                extra = []
            allowlists += [_Allow.build(a) for a in extra if not a.get("targetRules") or GENERIC_KEY_RULE_ID in a["targetRules"]]
        return cls(regex=re.compile(_re2_to_python(rule["regex"]), re.ASCII), entropy=float(rule["entropy"]),
                   keywords=tuple(rule["keywords"]), allowlists=tuple(allowlists))

    def matches(self, path: str, text: str) -> bool:
        """True when gitleaks' generic-api-key rule would report this added line (the value is never returned)."""
        line = text + "\n"                      # a real file line ends in a newline, which the rule's terminator accepts
        lowered = line.lower()
        if not any(word in lowered for word in self.keywords):
            return False
        for found in self.regex.finditer(line):
            secret = found.group(1)
            if not secret or _shannon_entropy(secret) <= self.entropy:
                continue
            if any(a.allows(path, secret, found.group(0), text) for a in self.allowlists):
                continue
            return True
        return False


def generic_key_findings(rule: GenericKeyRule, lines: list) -> list:
    """`path:line` of each added line that is a generic-api-key finding; the matched value is never reported."""
    return ["%s:%d" % (path, line_no) for path, line_no, text in lines if rule.matches(path, text)]


def step_secret_scan(ctx: Context, step: dict) -> Out:
    findings, lines = [], added_lines(ctx)
    flagged = set()
    for label, pattern in _secret_patterns():
        for path, line_no, text in lines:
            if pattern.search(text):
                findings.append("%s:%d (%s)" % (path, line_no, label))
                flagged.add("%s:%d" % (path, line_no))
    rule = GenericKeyRule.load(ctx.worktree / ".gitleaks.toml")
    for where in generic_key_findings(rule, lines):
        if where not in flagged:
            findings.append("%s (%s)" % (where, GENERIC_KEY_RULE_ID))
    if findings:
        return Out("fail", "secret-shaped content added (file:line, value withheld): " + "; ".join(findings[:10]),
                   extra={"findings": findings[:50]})
    scanner = shutil.which("gitleaks")
    if scanner is None:
        return Out("pass", "built-in scan and generic-api-key check clean; gitleaks is not installed here (the deploy gate runs it)",
                   extra={"gitleaks": "unavailable"})
    config = ctx.worktree / ".gitleaks.toml"
    argv = [scanner, "git", "--redact=100", "--no-banner", "--log-opts=%s..HEAD" % ctx.merge_base]
    if config.is_file():
        argv += ["--config", str(config)]
    rc, tail, _ = ctx.run(argv + ["."], step_id="gitleaks", timeout=600)
    if rc != 0:
        return Out("fail", "gitleaks reported a finding or failed; run it locally for the location", "", {"gitleaks": "fail"})
    return Out("pass", "built-in scan and gitleaks clean", extra={"gitleaks": "pass"})


def step_forbidden_tokens(ctx: Context, step: dict) -> Out:
    manifest = ctx.manifest
    tokens = ["".join(parts) for parts in manifest["forbidden_tokens_under_ui2"]]
    exclude = manifest["forbidden_tokens_exclude_dirs"]
    skip_suffix = tuple(manifest["forbidden_tokens_skip_suffixes"])
    exempt = {"ui2/Containerfile", "ui2/Containerfile.script-exec"}   # Ui2ArchitectureTest keeps its own exemptions
    names = ctx.git("diff", "--name-only", "--diff-filter=ACMR", "--no-renames", "-z", ctx.merge_base, "HEAD").stdout
    hits = []
    for path in sorted(p for p in names.split("\0") if p.startswith("ui2/")):
        if path in exempt or path.endswith(skip_suffix) or any("/%s/" % d in "/" + path for d in exclude):
            continue
        try:
            content = (ctx.worktree / path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        hits += ['%s contains "%s"' % (path, t) for t in tokens if t in content]
    if hits:
        return Out("fail", "words the architecture test forbids under ui2/ (DIR-10): " + "; ".join(hits[:8]),
                   extra={"hits": hits[:50]})
    return Out("pass", "no forbidden word in the changed ui2/ files")


# -- migration number rule ---------------------------------------------------------------------------------------------


def _versions(names: list, pattern: re.Pattern) -> dict:
    out = {}
    for name in names:
        match = pattern.match(Path(name).name)
        if match:
            out.setdefault(int(match.group(1)), []).append(Path(name).name)
    return out


def queue_entries(ctx: Context) -> list | None:
    """The queued and in-flight ship entries other than this lane: [{name, branch, inflight, versions}]; None when no
    queue directory was given."""
    qdir = ctx.args.queue_dir
    if not qdir:
        return None
    qdir = Path(qdir)
    own = {ctx.meta["name"], ctx.args.lane_name or "", ctx.branch}
    own.discard("")
    mig = ctx.manifest["migrations"]
    pattern = re.compile(mig["pattern"])
    entries = []
    for inflight, files in ((False, sorted(qdir.glob("*.ship"))), (True, sorted(qdir.glob("inflight/*/*.ship")))):
        for file in files:
            entry = parse_ship_entry(file)
            branch, name = entry.get("branch", ""), entry.get("name", file.stem)
            if not branch or name in own or branch in own:
                continue
            added = ctx.git("diff", "--name-only", "--diff-filter=A", "%s...%s" % (ctx.base_sha, branch), "--", mig["dir"])
            versions = _versions(added.stdout.splitlines(), pattern) if added.returncode == 0 else {}
            entries.append({"name": name, "branch": branch, "inflight": inflight,
                            "versions": sorted(versions), "readable": added.returncode == 0})
    return entries


def step_migration_rule(ctx: Context, step: dict) -> Out:
    mig = ctx.manifest["migrations"]
    pattern = re.compile(mig["pattern"])
    touched = ctx.git("diff", "--name-status", "--no-renames", ctx.merge_base, "HEAD", "--", mig["dir"]).stdout.splitlines()
    added = [l.split("\t", 1)[1] for l in touched if l.startswith("A\t")]
    altered = [l.split("\t", 1)[1] for l in touched if l[:1] in ("M", "D")]
    if altered:
        return Out("fail", "an existing migration was edited or deleted (Flyway checksum would refuse it): "
                   + ", ".join(Path(p).name for p in altered[:8]))
    mine = _versions(added, pattern)
    stray = [Path(p).name for p in added if not pattern.match(Path(p).name)]
    if stray:
        return Out("fail", "migration file name does not follow V<version>__<description>.sql: " + ", ".join(stray[:5]))
    if not mine:
        return Out("skipped", "no new migration")
    duplicated = {v: n for v, n in mine.items() if len(n) > 1}
    if duplicated:
        return Out("fail", "two new migrations share a version: %s" % sorted(duplicated))
    listing = ctx.git("ls-tree", "--name-only", ctx.base_sha, mig["dir"] + "/").stdout.splitlines()
    main_versions = _versions(listing, pattern)
    main_max = max(main_versions, default=0)
    low = sorted(v for v in mine if v <= main_max)
    if low:
        return Out("fail", "new migration version(s) %s not above main's V%d (Flyway refuses an older one)"
                   % (", ".join("V%d" % v for v in low), main_max))
    entries = queue_entries(ctx)
    extra = {"new_versions": sorted(mine), "main_max": main_max}
    if entries is None:
        ctx.extras["migration"] = extra
        return Out("pass", "new %s above main's V%d; queue not given, order unchecked"
                   % (", ".join("V%d" % v for v in sorted(mine)), main_max), extra=extra)
    unreadable = [e["name"] for e in entries if not e["readable"]]
    order = [{"version": v, "entry": "(this lane)"} for v in sorted(mine)]
    taken = set(main_versions) | set(mine)
    for entry in entries:
        for version in entry["versions"]:
            order.append({"version": version, "entry": entry["name"], "inflight": entry["inflight"]})
            taken.add(version)
    clash = sorted((v, e["name"]) for e in entries for v in e["versions"] if v in mine)
    if clash:
        return Out("fail", "version clash with a queued entry: " + "; ".join("V%d in %s" % c for c in clash[:5]),
                   extra=extra)
    behind = sorted((v, e["name"]) for e in entries if e["inflight"] for v in e["versions"] if v > min(mine))
    if behind:
        return Out("fail", "an in-flight ship already carries a higher version (%s); this lane's V%d would merge out of order"
                   % ("; ".join("V%d in %s" % b for b in behind[:4]), min(mine)), extra=extra)
    order.sort(key=lambda item: item["version"])
    extra.update({"required_order": order, "unreadable_entries": unreadable})
    ctx.extras["migration"] = extra
    notes = []
    queued_other = [o for o in order if o["entry"] != "(this lane)"]
    if queued_other:
        notes.append("Flyway outOfOrder is off, so entries must merge in ascending version order: "
                     + " -> ".join("V%d(%s)" % (o["version"], o["entry"]) for o in order))
    gap = [v for v in range(main_max + 1, max(mine)) if v not in taken]
    if gap:
        notes.append("gap: V%s unused below this lane's V%d" % (",".join(map(str, gap[:5])), max(mine)))
        if mig.get("gap_policy") == "block":
            return Out("fail", notes[-1], extra=extra)
    if unreadable:
        notes.append("queue entries with a missing branch were not compared: " + ", ".join(unreadable[:5]))
    return Out("warn" if notes else "pass", "; ".join(notes) or "new %s in order after main's V%d"
               % (", ".join("V%d" % v for v in sorted(mine)), main_max), extra=extra)


# -- advisory checks ---------------------------------------------------------------------------------------------------

TEST_PATH = re.compile(r"(^|/)(tests?|__tests__)/|\.test\.[jt]sx?$|Test\.java$|(^|/)test_[^/]+\.py$")
ASSERT_LINE = re.compile(r"^\s*(assert\w*\(|assert |expect\(|verify\(|@Test\b|it\(|test\()")
SKIP_LINE = re.compile(r"@Disabled|@Ignore\b|\.skip\(|\bxit\(|\bxdescribe\(|it\.todo|pytest\.mark\.skip|pytest\.skip\(")


def step_test_integrity(ctx: Context, step: dict) -> Out:
    tests = [p for p in ctx.changed if TEST_PATH.search(p)]
    notes = []
    deleted = ctx.git("diff", "--name-only", "--diff-filter=D", "--no-renames", ctx.merge_base, "HEAD").stdout.split()
    gone = [p for p in deleted if TEST_PATH.search(p)]
    if gone:
        notes.append("deleted test file(s): " + ", ".join(gone[:5]))
    if tests:
        removed = added_skips = 0
        patch = ctx.git("diff", "--unified=0", "--no-renames", "--no-color", ctx.merge_base, "HEAD", "--", *tests).stdout
        for raw in patch.splitlines():
            if raw.startswith("-") and not raw.startswith("---") and ASSERT_LINE.match(raw[1:]):
                removed += 1
            elif raw.startswith("+") and not raw.startswith("+++") and SKIP_LINE.search(raw):
                added_skips += 1
        if removed:
            notes.append("%d assertion/test line(s) removed" % removed)
        if added_skips:
            notes.append("%d skip marker(s) added" % added_skips)
    production = [p for p in ctx.changed if re.search(r"^ui2/[^/]+/src/main/|^ui2/frontend/src/", p) and not TEST_PATH.search(p)]
    if production and not tests:
        notes.append("production code changed without a test change (%d file(s))" % len(production))
    if notes:
        return Out("fail", "; ".join(notes), extra={"deleted_tests": gone[:20]})
    return Out("pass", "no deleted test, removed assertion or new skip")


def step_queue_overlap(ctx: Context, step: dict) -> Out:
    entries = queue_entries(ctx)
    if entries is None:
        return Out("skipped", "no queue directory given")
    mine = set(ctx.changed)
    findings = []
    for entry in entries[:30]:
        diff = ctx.git("diff", "--name-only", "--no-renames", "%s...%s" % (ctx.base_sha, entry["branch"]))
        if diff.returncode != 0:
            continue
        shared = sorted(mine & set(diff.stdout.split()))
        if not shared:
            continue
        clash = ctx.git("merge-tree", "--write-tree", "--no-messages", entry["branch"], "HEAD").returncode == 1
        findings.append({"entry": entry["name"], "files": shared[:5], "conflicts": clash})
    if findings:
        ctx.extras["queue_overlap"] = findings
        return Out("fail", "overlaps with queued work (suggest after=<entry>): " + "; ".join(
            "%s on %d file(s)%s" % (f["entry"], len(f["files"]), ", conflicts" if f["conflicts"] else "") for f in findings[:5]),
            extra={"overlaps": findings})
    return Out("pass", "no overlap with %d queued or in-flight entr%s" % (len(entries), "y" if len(entries) == 1 else "ies"))


# -- tests -------------------------------------------------------------------------------------------------------------


def get_scope(ctx: Context) -> dict:
    with ctx.lock:
        return _get_scope(ctx)


def _get_scope(ctx: Context) -> dict:
    if ctx.scope is None:
        try:
            # The related selection reads every Java source and asks GitHub for the nightly: minutes on a loaded host.
            result = subprocess.run([sys.executable, "tools/delivery/pretest_scope.py", "--repo", str(ctx.worktree),
                                     "--base", ctx.base_sha, "--branch", "HEAD"], cwd=str(ctx.worktree),
                                    capture_output=True, text=True, timeout=600)
            ctx.scope = json.loads(result.stdout.strip().splitlines()[-1])
            if ctx.scope.get("scope") not in ("full", "scoped"):
                raise ValueError("unknown scope")
        except (ValueError, IndexError, subprocess.TimeoutExpired):
            ctx.scope = {"scope": "full", "gradle_tasks": [], "frontend": True, "modules": [],
                         "why": "pretest_scope.py gave no usable answer; full suite", "project_plan_reader": True}
        # The pretest set this harness run selected its test steps from (one gate list), readable in the report.
        ctx.extras["gate_list"] = {k: ctx.scope.get(k) for k in ("scope", "gradle_tasks", "frontend", "why",
                                                                   "tool_tests", "project_plan_reader")}
        _record_selection(ctx)
    return ctx.scope


def related_of(ctx: Context) -> dict:
    """The scope's related selection (PO 2026-12-25) when it is on and this run is carried by HOST-A, else {} (wide). The
    deliberate `--carrier mac` run stays wide."""
    related = get_scope(ctx).get("related") or {}
    return related if related.get("on") and getattr(ctx.args, "carrier", "hosta") == "hosta" else {}


def _record_selection(ctx: Context) -> None:
    """The report says which selection ran and why (related_scope.py answers under `related`)."""
    related = ctx.scope.get("related")
    if not isinstance(related, dict):
        return
    ctx.extras["test_selection"] = {"mode": "related" if related.get("on") else "wide", "why": related.get("why", ""),
                                    "nightly": related.get("nightly", ""),
                                    "test_classes": related.get("test_classes"),
                                    "frontend_files": len(related.get("vitest_files") or related.get("vitest_related") or [])}
    line = "test selection: %s: %s | %s" % (ctx.extras["test_selection"]["mode"], related.get("why", ""),
                                            related.get("nightly", ""))
    ctx.notes.append(line)
    ctx.say(line)


def parse_junit(root: Path, pattern: str = "*/build/test-results/test/*.xml") -> tuple:
    """(tests, [(module, class, name, message)]) from Gradle's XML results under `root`."""
    total, failures = 0, []
    for path in sorted(root.glob(pattern)):
        try:
            suite = ET.parse(path).getroot()
        except (ET.ParseError, OSError):
            continue
        total += int(suite.get("tests", 0))
        module = path.relative_to(root).parts[0]
        for case in suite.iter("testcase"):
            for bad in list(case.findall("failure")) + list(case.findall("error")):
                failures.append((module, case.get("classname", ""), case.get("name", ""), (bad.get("message") or "")[:200]))
    return total, failures


def _flaky_ok(manifest: dict, cls: str) -> bool:
    return cls.split(".")[-1] in set(manifest.get("flaky_allowlist") or []) and not SECURITY_NAME.search(cls)


def step_java_scoped(ctx: Context, step: dict) -> Out:
    ui2 = ctx.worktree / "ui2"
    if not (ui2 / "gradlew").exists():
        return Out("skipped", "no ui2/gradlew in this tree")
    scope = get_scope(ctx)
    prebuilt, problem = _gradle_frontend_flags(ctx)
    if problem:
        return problem
    flags = ctx.gradle_flags() + prebuilt
    for stale in ui2.glob("*/build/test-results/test/*.xml"):
        stale.unlink(missing_ok=True)
    if scope["scope"] == "scoped":
        argv = ["./gradlew", *flags, *scope["gradle_tasks"], "--continue", "-q"]
    else:
        argv = ["./gradlew", *flags, "test", "--continue", "-q", "-x", ":integration-tests:test"]
    rc, tail, timed_out = ctx.run(argv, step_id="java", cwd=ui2, timeout=step.get("timeout_s", 3000))
    total, failures = parse_junit(ui2)
    dead = local_infra(ctx.step_log("java"), rc, len(failures))
    if dead:
        return Out("infra", "Gradle died of infrastructure on the Mac (%s); %d tests had run" % (dead, total), tail,
                   {"infra": {"kind": dead, "carrier": "mac", "tests": total}})
    flaky = []
    if rc != 0 and not timed_out and failures and len(failures) <= 5 and all(_flaky_ok(ctx.manifest, c) for _, c, _, _ in failures):
        for module, cls in sorted({(m, c) for m, c, _, _ in failures}):
            again, _, _ = ctx.run(["./gradlew", *flags, ":%s:test" % module, "--tests", cls, "-q"], step_id="java-rerun",
                                  cwd=ui2, timeout=900)
            if again == 0:
                flaky.append(cls)
        if len(flaky) == len({c for _, c, _, _ in failures}):
            rc, failures = 0, []
    summary = "%s scope (%s): %d tests, %d failure(s)" % (scope["scope"], scope.get("why", ""), total, len(failures))
    if flaky:
        summary += "; re-run once and passed (allowlisted): " + ", ".join(sorted(set(flaky)))
    if rc == 0:
        return Out("pass", summary, extra={"tests": total, "scope": scope["scope"]})
    listing = "\n".join("FAIL %s.%s | %s" % (c.split(".")[-1], n, m) for _, c, n, m in failures[:30])
    why = "timed out" if timed_out else "gradle exit %s" % rc
    return Out("fail", "%s; %s" % (why, summary), listing or tail, {"tests": total, "scope": scope["scope"]})


def _frontend(ctx: Context) -> Path | None:
    path = ctx.worktree / "ui2/frontend"
    return path if (path / "package.json").is_file() else None


def _frontend_needed(ctx: Context) -> bool:
    return bool(get_scope(ctx).get("frontend"))


def _ensure_modules(ctx: Context, front: Path) -> Out | None:
    with ctx.frontend_lock:     # two groups never install into ui2/frontend at the same time
        if (front / "node_modules").is_dir():
            return None
        rc, tail, _ = ctx.run(["npm", "ci", "--silent"], step_id="npm-ci", cwd=front, timeout=900)
        return None if rc == 0 else Out("error", "npm ci failed (exit %s)" % rc, tail)


def step_frontend_tsc_local(ctx: Context, step: dict) -> Out:
    front = _frontend(ctx)
    if front is None or not _frontend_needed(ctx):
        return Out("skipped", "no frontend change in scope")
    problem = _ensure_modules(ctx, front)
    if problem:
        return problem
    rc, tail, timed_out = ctx.run(["npx", "tsc", "--noEmit", "-p", "."], step_id="tsc", cwd=front,
                                  timeout=step.get("timeout_s", 900))
    return Out("pass", "tsc clean") if rc == 0 else Out("fail", "tsc %s" % ("timed out" if timed_out else "failed"), tail)


def step_frontend_vitest(ctx: Context, step: dict) -> Out:
    front = _frontend(ctx)
    if front is None or not _frontend_needed(ctx):
        return Out("skipped", "no frontend change in scope")
    problem = _ensure_modules(ctx, front)
    if problem:
        return problem
    rc, tail, timed_out = ctx.run(["npx", "vitest", "run"], step_id="vitest", cwd=front, timeout=step.get("timeout_s", 1800))
    text = strip_ansi(read_tail(ctx.log_dir / "vitest.log", 200000))
    failed_files = sorted(set(re.findall(r"^ FAIL  (tests/\S+)", text, re.M)))
    dead = local_infra(text, rc, len(failed_files))
    if dead and not timed_out:
        return Out("infra", "vitest died of infrastructure on the Mac (%s)" % dead, tail,
                   {"infra": {"kind": dead, "carrier": "mac"}})
    summary = re.findall(r"^\s*(?:Test Files|Tests)\s+.*$", text, re.M)
    # Fail closed: a non-zero exit is a failure even when no "FAIL tests/..." line was printed (a crash before the
    # list), and a zero exit without a vitest summary is not a pass either.
    if rc != 0:
        reason = "timed out" if timed_out else "exit %s" % rc
        if not failed_files:
            reason += "; no failing test file listed (crash before the report)"
        return Out("fail", "vitest %s" % reason, "\n".join(["FAIL " + f for f in failed_files[:20]]) or tail,
                   {"failed_files": failed_files[:50]})
    if not any("Test Files" in line and "passed" in line for line in summary):
        return Out("fail", "vitest exited 0 without a passing Test Files summary", tail)
    return Out("pass", " | ".join(s.strip() for s in summary[:2]))


def step_frontend_build(ctx: Context, step: dict) -> Out:
    front = _frontend(ctx)
    if front is None or not _frontend_needed(ctx):
        return Out("skipped", "no frontend change in scope")
    return _build_frontend(ctx, front, step.get("timeout_s", 900))


def _build_frontend(ctx: Context, front: Path, timeout: int) -> Out:
    problem = _ensure_modules(ctx, front)
    if problem:
        return problem
    with ctx.frontend_lock:     # one production build; the Java group waits for it instead of building a second one
        if ctx.frontend_built:
            return Out("pass", "production bundle already built in this run")
        rc, tail, timed_out = ctx.run(["npm", "run", "build"], step_id="npm-build", cwd=front, timeout=timeout)
        if rc != 0:
            return Out("fail", "npm run build %s" % ("timed out" if timed_out else "failed"), tail)
        ctx.frontend_built = True
    return Out("pass", "production bundle builds")


def _gradle_frontend_flags(ctx: Context) -> tuple:
    """(flags, problem). While the frontend group runs next to Gradle, both would drive `npm ci` / `npm run build` in
    ui2/frontend (Gradle's frontendBuild is a dependency of :service:processResources). The harness builds the bundle
    once and tells Gradle it is prebuilt, the way the integration job does."""
    front = _frontend(ctx)
    if not ctx.concurrent or front is None or not _frontend_needed(ctx):
        return [], None
    built = _build_frontend(ctx, front, 900)
    if built.status != "pass":
        return [], built
    return ["-PfrontendPrebuilt=true"], None


def step_integration(ctx: Context, step: dict) -> Out:
    mode = ctx.args.integration
    if mode == "skip":
        return Out("skipped", "skipped by --integration skip; this report is not complete", extra={"skipped_by_flag": True})
    if mode == "hosta" and ctx.args.carrier == "hosta":
        return on_carrier(ctx, step, "integration", _integration_local)
    if mode == "hosta":
        argv = ctx.expand(step["hosta_cmd"])
        rc, tail, timed_out = ctx.run(argv, step_id="integration-hosta",
                                      timeout=step.get("timeout_s", 3000) + _queue_wait_max_s())
        if rc == 0:
            return Out("pass", "HOST-A integration job passed", extra={"carrier": "hosta"})
        if rc in (2, 3) or timed_out:  # 3: the host cannot run this tree yet (no image, image stale)
            return Out("error", "HOST-A integration runner failed to run (exit %s); not a test result" % rc, tail)
        return Out("fail", "HOST-A integration job reported test failures", tail, {"carrier": "hosta"})
    return _local_with_retry(ctx, step, "integration", _integration_local)


def _integration_local(ctx: Context, step: dict) -> Out:
    front = _frontend(ctx)
    if front is not None and not ctx.frontend_built:
        built = _build_frontend(ctx, front, 900)
        if built.status != "pass":
            return built
    try:
        with EmbeddedPostgres() as database:
            argv = ["./gradlew", *ctx.gradle_flags(), *step["gradle_args"]]
            rc, tail, timed_out = ctx.run(argv, step_id="integration", cwd=ctx.worktree / "ui2",
                                          env={"UI2_TEST_JDBC_URL": database.jdbc_url}, timeout=step.get("timeout_s", 3000))
    except EmbeddedPostgresError as error:
        return Out("error", "no PostgreSQL 16 carrier: %s" % error)
    total, failures = parse_junit(ctx.worktree / "ui2", "integration-tests/build/test-results/test/*.xml")
    dead = local_infra(ctx.step_log("integration"), rc, len(failures))
    if dead:
        return Out("infra", "Gradle died of infrastructure on the Mac (%s); %d integration tests had run" % (dead, total), tail,
                   {"infra": {"kind": dead, "carrier": "mac", "tests": total}})
    summary = "%d tests, %d failure(s), embedded PostgreSQL 16" % (total, len(failures))
    if rc == 0:
        return Out("pass", summary, extra={"carrier": "embedded", "tests": total})
    listing = "\n".join("FAIL %s.%s | %s" % (c.split(".")[-1], n, m) for _, c, n, m in failures[:30])
    return Out("fail", ("timed out; " if timed_out else "gradle exit %s; " % rc) + summary, listing or tail,
               {"carrier": "embedded", "tests": total})


# Class 53 (2026-12-11): an accept= command that runs a test or a build is never run on this machine under --carrier hosta.
# accept_route maps it onto the phases of the one HOST-A run (a whole-task or whole-suite superset of the command's own
# filter); what no phase can carry is held for the Product Owner. Anything else (grep, a static script) runs here.
ACCEPT_GRADLE = re.compile(r"(?:^|[\s/;&|(])gradlew?(?=[\s;&|)]|$)")
ACCEPT_GRADLE_TASK = re.compile(r"(?<![\w:-]):([a-z0-9-]+):test(?![\w:-])")
ACCEPT_UNCARRIED = re.compile(r"\b(?:psql|pg_ctl|initdb|postgres|playwright)\b")
ACCEPT_PHASES = (("pytest", re.compile(r"\bpytest\b")),
                 ("vitest", re.compile(r"\bvitest\b|\bnpm\s+(?:run\s+)?test\b")),
                 ("tsc", re.compile(r"(?<![\w-])tsc\b")),
                 ("build", re.compile(r"\bnpm\s+run\s+build\b|\bvite\s+build\b")))
ACCEPT_PY_FILE = re.compile(r"(?<![\w/.-])((?:[\w.-]+/)*test_[\w-]+\.py)\b")
GOVERNANCE_TEST_FILES = ("tools/tests/test_live_project_governance.py", "tools/tests/test_project_files_budget.py",
                         "tools/tests/test_cold_start_budget.py")
BROWSER_TEST_FILE = "tools/tests/test_orchestrator_dashboard_browser.py"


def accept_route(command: str, frontend: bool = True) -> dict:
    """{"kind": "local"} | {"kind": "hosta", "phases": [...], "tasks": [...]} | {"kind": "uncarried", "why": ...} for one
    accept= command. Gradle `:<module>:test` tasks join the java phase (:integration-tests:test is the integration phase);
    pytest is the pytest phase (governance for the governance files, which that phase leaves out); vitest, tsc and the
    production build are the frontend phases."""
    if ACCEPT_UNCARRIED.search(command):
        return {"kind": "uncarried", "why": "runs %s, which no HOST-A phase carries" % ACCEPT_UNCARRIED.search(command).group(0)}
    phases, tasks = [], []
    if ACCEPT_GRADLE.search(command):
        for module in ACCEPT_GRADLE_TASK.findall(command):
            if module == "integration-tests":
                phases.append("integration")
            elif ":%s:test" % module not in tasks:
                tasks.append(":%s:test" % module)
        if not tasks and not phases:
            return {"kind": "uncarried", "why": "runs Gradle without a :<module>:test task a HOST-A phase can carry"}
        if tasks:
            phases.insert(0, "java")
    for name, pattern in ACCEPT_PHASES:
        if pattern.search(command) and name not in phases:
            if name != "pytest" and not frontend:
                return {"kind": "uncarried", "why": "runs %s but this tree has no ui2/frontend" % name}
            phases.append(name)
    if "pytest" in phases:
        files = ACCEPT_PY_FILE.findall(command)
        if BROWSER_TEST_FILE in files:
            return {"kind": "uncarried", "why": "runs the browser test, which the HOST-A pytest phase leaves out"}
        if any(not f.startswith("tools/tests/") for f in files):
            return {"kind": "uncarried", "why": "runs a pytest file outside tools/tests, which the HOST-A pytest phase does not collect"}
        governance = [f for f in files if f in GOVERNANCE_TEST_FILES]
        if governance:
            phases.append("governance")
            if len(governance) == len(files):
                phases.remove("pytest")
    if not phases:
        return {"kind": "local"}
    return {"kind": "hosta", "phases": phases, "tasks": tasks}


def accept_needs(ctx: Context) -> dict:
    """What the accept commands ask of the one HOST-A run: {"phases": set, "tasks": [...]} (nothing unless the accept step
    runs in this profile under --carrier hosta)."""
    needs = {"phases": set(), "tasks": []}
    if getattr(ctx.args, "carrier", "hosta") != "hosta":
        return needs
    if not any(s.get("builtin") == "accept" and step_selected(ctx, s, ctx.args.profile) is None for s in ctx.manifest["steps"]):
        return needs
    frontend = _frontend(ctx) is not None
    for command in (ctx.meta or {}).get("accept") or []:
        route = accept_route(command, frontend)
        if route["kind"] == "hosta":
            needs["phases"].update(route["phases"])
            needs["tasks"] += [t for t in route["tasks"] if t not in needs["tasks"]]
    return needs


def _accept_on_hosta(ctx: Context, step: dict, index: int, route: dict) -> tuple:
    """(status, detail) of one carried accept command from the shared HOST-A run's phases."""
    outs = []
    for phase_name in route["phases"]:
        phase, run, out = carried_phase(ctx, step, phase_name)
        if phase is None:
            if out.status == "skipped":      # never asked: the run's plan did not hold this phase
                why = "the HOST-A run was not asked for its %s phase" % phase_name
                _record_infra(ctx, "hosta", why, 2)
                out = _infra_hold(ctx, step, "hosta", [why])
            return out.status, "#%d %s" % (index, out.detail)
        outs.append((phase_name, phase))
    bad = [(n, p) for n, p in outs if p["status"] != "PASS"]
    covered = ", ".join(n + (" (%s)" % ",".join(route["tasks"]) if n == "java" else "") for n, _ in outs)
    if bad:
        names = [str(x) for _, p in bad for x in p.get("failed") or []]
        return "fail", "#%d failed on HOST-A in phase(s) %s%s" % (index, ", ".join(n for n, _ in bad),
                                                                  ": " + ", ".join(names[:8]) if names else "")
    return "pass", "#%d passed on HOST-A (phase(s) %s; whole tasks, a superset of the command's own filter)" % (index, covered)


def step_accept(ctx: Context, step: dict) -> Out:
    commands = ctx.meta["accept"]
    if not commands:
        return Out("skipped", "no accept= commands in the lane meta")
    hosta = getattr(ctx.args, "carrier", "hosta") == "hosta"
    frontend = _frontend(ctx) is not None
    results, failed, held, carried = [], [], [], []
    for index, command in enumerate(commands, start=1):
        route = accept_route(command, frontend) if hosta else {"kind": "local"}
        if route["kind"] == "uncarried":
            results.append({"n": index, "carrier": "none", "held": True})
            held.append("#%d %s" % (index, route["why"]))
            continue
        if route["kind"] == "hosta":
            status, detail = _accept_on_hosta(ctx, step, index, route)
            results.append({"n": index, "carrier": "hosta", "phases": route["phases"], "status": status})
            carried.append(detail)
            if status == "held":
                held.append(detail)
            elif status != "pass":
                failed.append((index, detail))
            continue
        rc, tail, timed_out = ctx.run(["/bin/bash", "-c", command], step_id="accept-%d" % index,
                                      timeout=step.get("timeout_s", 1800))
        results.append({"n": index, "exit": rc, "timed_out": timed_out})
        if rc != 0:
            failed.append((index, tail))
    if failed:
        return Out("fail", "accept command(s) failed: %s" % ", ".join("#%d" % n for n, _ in failed), failed[0][1],
                   {"accept": results})
    if held:
        return Out("held", "ALERT class 53: accept command(s) not run -- a test or build that HOST-A cannot carry never runs "
                   "on this machine; held for the PO: %s" % "; ".join(held), extra={"accept": results})
    detail = "%d accept command(s) passed" % len(commands)
    if carried:
        detail += "; " + "; ".join(carried)
    return Out("pass", detail, extra={"accept": results})


# -- the HOST-A carrier (--carrier hosta) ------------------------------------------------------------------------------

# builtin -> the hosta_test_run.py phase that carries it. A `cmd` step carries a phase by naming it in `hosta_phase` (PO
# 2026-12-03: live_tooling_regression -> pytest, the project-state and budget checks -> governance); its `cmd` is what the
# Mac runs when HOST-A could not.
# Class 53 (2026-12-11: no check of any kind runs on the Mac): project_plan_reader rides in the java phase (its
# :service:test task joins the scoped task list), frontend_build is the pod's `build` phase and time_shift its `time_shift`
# phase; the accept commands of the lane meta are routed by accept_route.
CARRIED = {"java_scoped": "java", "project_plan_reader": "java", "integration": "integration",
           "migration_integration": "integration", "frontend_vitest": "vitest", "frontend_tsc": "tsc",
           "frontend_build": "build", "time_shift": "time_shift", "integration_affected": "integration"}
CMD_PHASES = ("pytest", "governance")
# Phases that need only the flag, no scope logic of their own (tsc and build also need the frontend to be in scope).
FLAG_PHASES = ("build", "tsc", "pytest", "governance")
# The Gradle task that holds ProjectPlanReaderTest; the pod runs whole test tasks only (a superset of the --tests filter).
PROJECT_PLAN_READER_TASK = ":service:test"
PROJECT_PLAN_READER_CLASS = "com.securityexpert.nexus.ui2.service.projectplan.ProjectPlanReaderTest"
HOSTA_CARRIER_CMD = ["{python}", "tools/delivery/hosta_test_run.py", "--repo", "{worktree}"]
HOSTA_EXIT = {"PASS": 0, "FAIL": 1, "ERROR": 2, "TIMEOUT": 2, "NOT_CONFIGURED": 3, "IMAGE_STALE": 3}
# hosta_test_run.py reasons that mean the work on HOST-A died (a pod lost, never started or ended without a verdict): the
# host was reached. Every other answerless or erroring run is "unreachable".
HOSTA_DEATH_REASONS = ("preempted", "pod_not_started", "runner_ended_early", "no_summary", "deadline", "session_deadline")
IMAGE_STALE_MAIN_NOTE = "IMAGE_STALE on current main: rebuild with hosta_test_runner_image.py on HOST-A"
# Ship failure class 41: a lane whose own dependency files differ from the image gets a lane test image built on HOST-A
# (hosta_test_run_remote.py). Only when that build is impossible does the run answer IMAGE_STALE with one of these reasons.
LANE_IMAGE_PREFIX = "lane_image_"
HEX40 = re.compile(r"[0-9a-f]{40}")
# Both HOST-A tries of one harness run share this file (hosta_test_run.py --passed-shards): a shard that passed is not run
# again when another one died.
PASSED_SHARDS_FILE = "hosta-passed-shards.json"


def _queue_wait_max_s() -> int:
    """How long a hosta_test_run.py call may wait for a pod on top of its own time limit (hosta_test_run_remote.py, the
    one constant both its sides use). A kill bound around such a call adds it, or it ends a run that only waits."""
    spec = importlib.util.spec_from_file_location("harness_hosta_remote", Path(__file__).with_name("hosta_test_run_remote.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.QUEUE_WAIT_MAX_S


def _hosta_merge_commit(ctx: Context) -> tuple[str, str, bool]:
    """(commit_sha, tree_sha, on_current_main) for a HOST-A run, without touching the worktree (ship failure class 28).

    When base_sha (refs/harness/<lane> under --fetch) has commits that HEAD does not, build a temporary merge commit
    of (base_sha, HEAD) via `git merge-tree --write-tree` + `git commit-tree` so HOST-A tests the lane merged onto
    current main (e.g. picking up dependency-file changes on main instead of getting IMAGE_STALE). When base_sha is
    already an ancestor of HEAD, HEAD already carries current main. On a merge conflict (e.g. --keep-going after
    main_conflict, or a rendered-file conflict), fall back to HEAD with on_current_main=False.
    """
    if ctx.base_sha == ctx.merge_base:
        return ctx.head, ctx.tree, True
    merged = ctx.git("merge-tree", "--write-tree", "--no-messages", ctx.base_sha, ctx.head)
    if merged.returncode != 0:
        return ctx.head, ctx.tree, False
    tree_sha = merged.stdout.splitlines()[0].strip() if merged.stdout.strip() else ""
    if not HEX40.fullmatch(tree_sha):
        return ctx.head, ctx.tree, False
    identity = []
    if not ctx.git("config", "user.name").stdout.strip() or not ctx.git("config", "user.email").stdout.strip():
        identity = ["-c", "user.name=lane-harness", "-c", "user.email=lane-harness@" + "localhost.invalid"]
    message = "Temporary merge of %s onto %s for HOST-A test run\n" % (ctx.head[:12], ctx.base_ref)
    committed = ctx.git(*identity, "commit-tree", tree_sha, "-p", ctx.base_sha, "-p", ctx.head, "-m", message)
    if committed.returncode != 0:
        return ctx.head, ctx.tree, False
    merge_sha = committed.stdout.strip()
    if not HEX40.fullmatch(merge_sha):
        return ctx.head, ctx.tree, False
    return merge_sha, tree_sha, True


def _reusable(ctx: Context, step: dict) -> dict | None:
    """The PASS record a report for the same tree holds for this step, when the step may reuse it."""
    if not (ctx.reuse and step.get("tree_bound")):
        return None
    return next((c for c in ctx.reuse.get("checks", []) if c["id"] == step["id"] and c["status"] in ("pass", "reused")),
                None)


def hosta_plan(ctx: Context) -> dict:
    """The phases the Mac would run itself, as hosta_test_run.py flags: Java scoped or full exactly as pretest_scope.py
    says (the host recomputes the same tasks from the same base), integration when its path rule selects it and
    `--integration` hands it over, vitest only when the frontend changed. A step not selected or reused is not asked.
    Class 53: a scoped Java run gets :service:test added for project_plan_reader and the `:<module>:test` tasks of the
    accept commands (explicit tasks then); the production build and the clock-shifted vitest run are phases of their own."""
    by_phase: dict = {}
    for step in ctx.manifest["steps"]:
        phase_name = CARRIED.get(step.get("builtin")) or (step.get("hosta_phase") if step.get("cmd") else None)
        if phase_name:
            by_phase.setdefault(phase_name, []).append(step)

    def wanted_steps(phase_name: str) -> list:
        return [s for s in by_phase.get(phase_name, [])
                if step_selected(ctx, s, ctx.args.profile) is None and not _reusable(ctx, s)]

    def wanted(phase_name: str) -> bool:
        return bool(wanted_steps(phase_name))

    accept = accept_needs(ctx)
    java_steps = wanted_steps("java")
    extra_tasks = [PROJECT_PLAN_READER_TASK] if any(s.get("builtin") == "project_plan_reader" for s in java_steps) else []
    extra_tasks += [t for t in accept["tasks"] if t not in extra_tasks]
    java, tasks = "none", []
    test_filters, compile_tasks, vitest_files, vitest_related = {}, [], [], []
    if (ctx.worktree / "ui2" / "gradlew").exists():
        if any(s.get("builtin") != "project_plan_reader" for s in java_steps) and related_of(ctx):
            java = "scoped"
            tasks, test_filters, compile_tasks = related_java(related_of(ctx), extra_tasks, accept["tasks"])
        elif any(s.get("builtin") != "project_plan_reader" for s in java_steps):
            java = "scoped" if get_scope(ctx)["scope"] == "scoped" else "full"
            scoped_tasks = list(get_scope(ctx).get("gradle_tasks") or [])
            if java == "scoped" and [t for t in extra_tasks if t not in scoped_tasks]:
                tasks = scoped_tasks + [t for t in extra_tasks if t not in scoped_tasks]
        elif extra_tasks:
            java, tasks = "scoped", extra_tasks
    integration = (wanted("integration") or "integration" in accept["phases"]) and ctx.args.integration == "hosta"
    # Only the affected classes when nothing else asks for the integration phase (a whole-suite asker covers them).
    narrowed = []
    if integration and "integration" not in accept["phases"] \
            and all(s.get("builtin") == "integration_affected" for s in wanted_steps("integration")):
        narrowed = list(affected_integration(ctx)["classes"])
    front = _frontend(ctx) is not None and _frontend_needed(ctx)
    shift = None
    if wanted("time_shift") and _frontend(ctx) is not None:
        files = time_shift_files(ctx)
        if files:
            shift = {"days": int(wanted_steps("time_shift")[0].get("shift_days", 30)), "files": files}
    # An accept command that runs vitest asks for the whole suite.
    if wanted("vitest") and front and "vitest" not in accept["phases"] and related_of(ctx):
        vitest_files = list(related_of(ctx).get("vitest_files") or [])
        vitest_related = list(related_of(ctx).get("vitest_related") or [])
    return {"java": java, "integration": integration, "integration_tests": narrowed, "tasks": tasks,
            "test_filters": test_filters, "compile": compile_tasks, "vitest_related": vitest_related,
            "vitest_files": vitest_files,
            "vitest": (wanted("vitest") and front) or "vitest" in accept["phases"],
            "build": (wanted("build") and front) or "build" in accept["phases"],
            "tsc": (wanted("tsc") and front) or "tsc" in accept["phases"],
            "pytest": wanted("pytest") or "pytest" in accept["phases"],
            "governance": wanted("governance") or "governance" in accept["phases"], "time_shift": shift}


def related_java(related: dict, extra_tasks: list, accept_tasks: list) -> tuple:
    """(tasks, test_filters, compile) of a related java phase. An accept command's task runs whole, as it asked;
    ProjectPlanReaderTest joins its task's filter, or is the filter of a task the selection did not hold."""
    tasks = list(related["tasks"])
    filters = {task: list(names) for task, names in (related.get("test_filters") or {}).items()}
    for task in extra_tasks:
        if task in accept_tasks:
            filters.pop(task, None)
        elif task in filters:
            filters[task] += [PROJECT_PLAN_READER_CLASS] if PROJECT_PLAN_READER_CLASS not in filters[task] else []
        elif task not in tasks:
            filters[task] = [PROJECT_PLAN_READER_CLASS]
        if task not in tasks:
            tasks.append(task)
    return tasks, filters, list(related.get("compile") or [])


def _last_json(text: str) -> dict | None:
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            return value if isinstance(value, dict) else None
    return None


def _hosta_infra(rc: int, result: dict, timed_out: bool) -> dict | None:
    """Class 21: {"kind": "death" | "unreachable" | "unavailable", "detail"} when a failed HOST-A call is an infrastructure
    problem. "unavailable" is the host being unable to run this tree (exit 3: NOT_CONFIGURED, IMAGE_STALE); like every
    other kind it is retried once and then held -- there is no Mac fallback (PO 2026-12-09)."""
    status, reason = result.get("status"), str(result.get("reason") or "")
    summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
    if rc == 3 or status in ("NOT_CONFIGURED", "IMAGE_STALE"):
        return {"kind": "unavailable", "detail": "HOST-A cannot run this tree (%s/%s)" % (status or "exit 3", reason or "-")}
    errored = [str(p.get("name")) for p in summary.get("phases") or [] if isinstance(p, dict) and p.get("status") == "ERROR"]
    if errored:
        return {"kind": "death", "detail": "HOST-A phase %s ended in ERROR (%s)" % (", ".join(errored), reason or "-")}
    if reason in HOSTA_DEATH_REASONS and not timed_out:
        return {"kind": "death", "detail": "HOST-A run died (%s)" % ("pod evicted: " + reason if reason in HOSTA_EVICTED else reason)}
    if reason == "queue_timeout" and not timed_out:
        return {"kind": "queue", "detail": "HOST-A had no free test pod within the wait bound (queue_timeout)"}
    why = "timed out" if timed_out else "exit %s, %s/%s" % (rc, status or "no answer", reason or "-")
    return {"kind": "unreachable", "detail": "HOST-A unreachable or its runner failed (%s)" % why}


def _call_hosta(ctx: Context, only: list | None = None) -> dict:
    plan = hosta_plan(ctx)
    if only is not None:           # a retry of the phases a Mac death left open
        if "java" not in only:
            plan.update(java="none", tasks=[], test_filters={}, compile=[])
        plan["integration"] = plan["integration"] and "integration" in only
        plan["integration_tests"] = plan["integration_tests"] if plan["integration"] else []
        plan["vitest"] = plan["vitest"] and "vitest" in only
        plan["vitest_files"] = plan["vitest_files"] if plan["vitest"] else []
        plan["vitest_related"] = plan["vitest_related"] if plan["vitest"] else []
        for name in FLAG_PHASES:
            plan[name] = plan[name] and name in only
        plan["time_shift"] = plan["time_shift"] if "time_shift" in only else None
    asked = [name for name, on in (("java", plan["java"] != "none"), ("integration", plan["integration"]),
                                   ("vitest", plan["vitest"]), ("build", plan["build"]), ("tsc", plan["tsc"]),
                                   ("pytest", plan["pytest"]), ("governance", plan["governance"]),
                                   ("time_shift", bool(plan["time_shift"]))) if on]
    run = {"plan": plan, "asked": asked, "used": "none", "reason": "", "phases": {}}
    if not asked:
        return run
    tested_commit, tested_tree, merged_with_base = _hosta_merge_commit(ctx)
    run.update({"tested_commit": tested_commit, "tested_tree": tested_tree, "lane_head": ctx.head,
                "merged_with_base": merged_with_base})
    timeout = int(ctx.manifest.get("hosta_carrier_timeout_s", 2700))
    argv = ctx.expand(ctx.manifest.get("hosta_carrier_cmd") or HOSTA_CARRIER_CMD)
    argv += ["--commit", tested_commit, "--base", ctx.base_sha, "--java", plan["java"], "--timeout", str(timeout)]
    argv += ["--tasks", ",".join(plan["tasks"])] if plan["tasks"] else []
    argv += ["--integration"] if plan["integration"] else []
    argv += ["--integration-tests", ",".join(plan["integration_tests"])] if plan["integration_tests"] else []
    argv += ["--vitest"] if plan["vitest"] else []
    if plan["test_filters"]:
        argv += ["--test-classes", ",".join("%s=%s" % (task, name)
                                            for task, names in plan["test_filters"].items() for name in names)]
    argv += ["--compile", ",".join(plan["compile"])] if plan["compile"] else []
    argv += ["--vitest-files", ",".join(plan["vitest_files"])] if plan["vitest_files"] else []
    argv += ["--vitest-related", ",".join(plan["vitest_related"])] if plan["vitest_related"] else []
    argv += ["--" + name for name in FLAG_PHASES if plan[name]]
    if plan["time_shift"]:
        argv += ["--time-shift", ",".join(plan["time_shift"]["files"]), "--time-shift-days", str(plan["time_shift"]["days"])]
    argv += ["--passed-shards", str(ctx.log_dir / PASSED_SHARDS_FILE)]
    ctx.say("[carrier] HOST-A run: %s" % ", ".join(asked))
    bound = timeout + _queue_wait_max_s() + 120
    rc, tail, timed_out = ctx.run(argv, step_id="hosta-tests", timeout=bound)
    result = _last_json(read_tail(ctx.log_dir / "hosta-tests.log", 1 << 20)) or {}
    status = result.get("status")
    summary = result.get("summary") if isinstance(result.get("summary"), dict) else None
    run.update({"exit": rc, "status": status, "run": result.get("run", ""), "wall_s": result.get("wall_s"),
                "host_reason": str(result.get("reason") or "")})
    if timed_out:
        run["reason"] = "the HOST-A run timed out after %ss" % bound
    elif rc not in (0, 1):
        run["reason"] = "HOST-A runner exit %s (%s/%s)" % (rc, status or "no answer", result.get("reason") or "-")
    elif summary is None or not isinstance(summary.get("phases"), list) or HOSTA_EXIT.get(status) != rc:
        run["reason"] = "HOST-A runner exit %s without a matching JSON summary" % rc
    if run["reason"]:
        run["used"] = "hosta-failed"
        run["tail"] = tail
        run["infra"] = _hosta_infra(rc, result, timed_out)
        return run
    run["used"] = "hosta"
    run["phases"] = {p.get("name"): p for p in summary["phases"] if isinstance(p, dict)}
    host_scope = result.get("scope") or {}
    if plan["java"] == "scoped":
        expected = plan["tasks"] or list(get_scope(ctx).get("gradle_tasks") or [])
        run["scope_tasks_match"] = host_scope.get("tasks") == expected
    return run


def _record_infra(ctx: Context, carrier: str, detail: str, attempt: int) -> None:
    with ctx.lock:
        ctx.extras.setdefault("infra", []).append({"carrier": carrier, "detail": detail, "attempt": attempt})
        ctx.notes.append("infra (%s, attempt %d): %s; not a test failure of the lane" % (carrier, attempt, detail))


def _infra_hold(ctx: Context, step: dict, carriers: str, details: list) -> Out:
    """Two infrastructure deaths in a row: the lane is held (exit 20) with an ALERT that names the carrier. Never a test
    failure of the lane, never a repair turn."""
    message = "ALERT infra: %s died of infrastructure twice in a row (%s); carrier=%s; held, not a test failure of the lane" % (
        step["id"], "; ".join(details), carriers)
    with ctx.lock:
        ctx.extras["infra_alert"] = (ctx.extras.get("infra_alert", "") + " | " if ctx.extras.get("infra_alert") else "") + message
    return Out("held", message, extra={"infra": {"carrier": carriers, "details": details}})


def hosta_run(ctx: Context) -> dict:
    """The one shared HOST-A run of this harness run (made on first use; a cancelled call is not remembered). A run that
    that did not answer (death, unreachable, stale image) is made once more; a second failure sets `hold` and the steps
    end as INFRA (exit 20). There is no Mac fallback (PO 2026-12-09)."""
    with ctx.hosta_lock:
        if ctx.hosta is None:
            ctx.log_dir.mkdir(parents=True, exist_ok=True)
            (ctx.log_dir / PASSED_SHARDS_FILE).unlink(missing_ok=True)  # nothing of an earlier harness run is taken over
            run = _call_hosta(ctx)
            run["attempts"] = []
            if run.get("infra"):
                first = run["infra"]
                _record_infra(ctx, "hosta", first["detail"], 1)
                ctx.say("[carrier] HOST-A infrastructure problem (%s); one more try on HOST-A" % first["detail"])
                again = _call_hosta(ctx)
                again["attempts"] = [first["detail"]]
                if again.get("infra"):
                    _record_infra(ctx, "hosta", again["infra"]["detail"], 2)
                    again["attempts"].append(again["infra"]["detail"])
                    again["hold"] = {"carrier": "hosta", "details": list(again["attempts"])}
                run = again
            ctx.hosta = run
            if run.get("tested_commit"):
                ctx.tested_commit = run["tested_commit"]
                ctx.tested_tree = run.get("tested_tree", "")
            ctx.extras["carrier"] = "mac" if run["used"] == "none" else ("hosta" if run["used"] == "hosta-failed" else run["used"])
            ctx.extras["hosta_run"] = {k: v for k, v in run.items() if k not in ("phases", "tail")}
            if run["used"] == "hosta-failed":
                ctx.notes.append("carrier=hosta failed twice: %s; %s held as INFRA, nothing ran on the Mac (PO 2026-12-09)" % (
                    run["reason"], ", ".join(run["asked"])))
                if run.get("status") == "IMAGE_STALE" and run.get("host_reason", "").startswith(LANE_IMAGE_PREFIX):
                    ctx.notes.append("class 41: no HOST-A lane test image for this tree's dependency files (%s); "
                                     "the phases are held (reason is in lane-image.log on HOST-A)" % run["host_reason"])
                elif run.get("status") == "IMAGE_STALE" and run.get("merged_with_base"):
                    ctx.notes.append(IMAGE_STALE_MAIN_NOTE)
        return ctx.hosta


def _record_flaky(ctx: Context, phase_name: str, names: list) -> None:
    """Test cases that failed once and passed on the pod's single re-run (PO 2026-12-03): a warn note in the report and one
    line each in flaky-tests.log (NEXUS_FLAKY_LOG, else the ops state directory), where the flaky allowlist's evidence lives."""
    with ctx.lock:
        ctx.notes.append("warn: flaky on HOST-A (%s phase, failed once, passed on the single re-run): %s" % (phase_name, ", ".join(names)))
    try:
        path = Path(os.environ.get("NEXUS_FLAKY_LOG") or Path.home() / "Codo" / "ops-scripts" / "flaky-tests.log")
        with open(path, "a", encoding="utf-8") as log:
            for name in names:
                log.write("%s %s hosta-%s %s | passed on the single re-run in the HOST-A pod\n" % (
                    time.strftime("%F %T"), ctx.worktree.name, phase_name, name))
    except OSError:
        pass


def _phase_out(name: str, phase: dict, run: dict, ctx: Context | None = None) -> Out:
    counts = "%d tests, %d failure(s), %d error(s), %d skipped" % (phase["tests"], phase["failures"], phase["errors"],
                                                                   phase["skipped"])
    if name in ("tsc", "build"):
        counts = "%d type error(s)" % phase["failures"] if name == "tsc" else "npm run build"   # one check, never a test
    if name == "java":
        if run["plan"].get("test_filters") or run["plan"].get("compile"):
            counts = "related tests (%d task(s), %d class filter(s)): %s" % (
                len(run["plan"]["tasks"]), sum(map(len, run["plan"]["test_filters"].values())), counts)
        else:
            counts = ("module tests (%s): %s" % (", ".join(run["plan"]["tasks"]), counts) if run["plan"]["tasks"]
                      else "%s scope: %s" % (run["plan"]["java"], counts))
    if name == "vitest" and (run["plan"].get("vitest_files") or run["plan"].get("vitest_related")):
        counts = "related tests: " + counts
    extra = {"carrier": "hosta", "run": run.get("run", ""), "tests": phase["tests"], "phase_reason": phase["reason"]}
    if name == "java" and "scope_tasks_match" in run:
        extra["scope_tasks_match"] = run["scope_tasks_match"]
    duration = float(phase.get("duration_s") or 0)
    if phase["status"] == "PASS":
        flaky = [str(n) for n in phase.get("flaky") or []]
        suffix = ""
        if flaky:
            extra["flaky"] = flaky
            suffix = "; flaky, passed on the single re-run: " + ", ".join(flaky)
            if ctx is not None:
                _record_flaky(ctx, name, flaky)
        clean = {"tsc": "tsc clean", "build": "production bundle builds"}.get(name, counts)
        return Out("pass", "HOST-A %s phase: %s%s" % (name, clean, suffix), extra=extra, duration_s=duration)
    failed = [str(n) for n in phase.get("failed") or []]
    extra["failed"] = failed
    detail = "HOST-A %s phase failed (%s): %s" % (name, phase["reason"], counts)
    if failed:
        detail += "; failed: " + ", ".join(failed[:10]) + (" (+%d more)" % (len(failed) - 10) if len(failed) > 10 else "")
    else:
        detail += "; no %s named (exit %s: a compile or task failure)" % ("diagnostic" if name == "tsc" else "test",
                                                                          phase.get("exit_code"))
    if name == "build":
        detail += "; the compiler output stays in the HOST-A pod: run `npm run build` there (hosta_test_run.py --build)"
    return Out("fail", detail, "\n".join("FAIL " + n for n in failed[:30]), extra, duration)


def _local_with_retry(ctx: Context, step: dict, phase_name: str, local) -> Out:
    """Run `local` on the Mac -- only the deliberate `--carrier mac` run, or a step with nothing to carry. An infrastructure
    death there (Out status "infra") is retried once on the Mac; a second death holds the lane. Never a HOST-A fallback
    target and never reached from a failed HOST-A call (PO 2026-12-09)."""
    out = local(ctx, step)
    if out.status != "infra":
        return out
    first = out.extra["infra"]
    detail = "%s on the Mac: %s" % (step["id"], first["kind"])
    _record_infra(ctx, "mac", detail, 1)
    ctx.say("[carrier] %s; retrying once on the Mac" % detail)
    second = local(ctx, step)
    if second.status != "infra":
        second.extra = dict(second.extra, retried_after_infra=first["kind"])
        second.detail = "retried on the Mac after an infrastructure death (%s): %s" % (first["kind"], second.detail)
        return second
    again = "%s on the Mac: %s" % (step["id"], second.extra["infra"]["kind"])
    _record_infra(ctx, "mac", again, 2)
    return _infra_hold(ctx, step, "mac", [detail, again])


NOTHING_TO_CARRY = ("nothing for HOST-A to carry: no %s phase in this tree's scope; nothing runs on this machine "
                    "(class 53)")


def carried_phase(ctx: Context, step: dict, phase_name: str) -> tuple:
    """(phase, run, None) when the shared HOST-A run answered this phase with PASS or FAIL, else (None, run, Out) with the
    step's answer: skipped (no such phase asked), cancelled (the build phase failed first, so the pod ran nothing that
    needs the bundle) or INFRA held. Never a Mac run (class 53)."""
    run = hosta_run(ctx)
    if phase_name not in run["asked"]:
        return None, run, Out("skipped", NOTHING_TO_CARRY % phase_name)
    if run.get("hold"):
        return None, run, _infra_hold(ctx, step, run["hold"]["carrier"], run["hold"]["details"])
    phase = run["phases"].get(phase_name)
    if run["used"] == "hosta" and phase is not None and phase.get("status") in ("PASS", "FAIL"):
        return phase, run, None
    build = run["phases"].get("build") if run["used"] == "hosta" else None
    if phase is None and build is not None and build.get("status") == "FAIL":
        return None, run, Out("cancelled", "not run on HOST-A: the frontend production build failed first (frontend_build "
                                           "names it)", extra={"carrier": "hosta"})
    why = run["reason"] if run["used"] == "hosta-failed" else "the HOST-A run reported no %s phase" % phase_name
    _record_infra(ctx, "hosta", why, 2)
    return None, run, _infra_hold(ctx, step, "hosta", [why])


def on_carrier(ctx: Context, step: dict, phase_name: str, local) -> Out:
    """Satisfy a carried step from the shared HOST-A run. When HOST-A could not (after its one retry) the step ends as INFRA
    (held, exit 20); `local` (the Mac) runs only under an explicit `--carrier mac` (PO 2026-12-09: no Mac fallback; class
    53: a phase HOST-A was not asked for skips, it never runs here either)."""
    if ctx.args.carrier != "hosta":
        return _local_with_retry(ctx, step, phase_name, local)
    phase, run, out = carried_phase(ctx, step, phase_name)
    return out if phase is None else _phase_out(phase_name, phase, run, ctx)


def step_java(ctx: Context, step: dict) -> Out:
    return on_carrier(ctx, step, "java", step_java_scoped)


def step_project_plan_reader(ctx: Context, step: dict) -> Out:
    """ProjectPlanReaderTest for a project/ change: under --carrier hosta its :service:test task rides in the java phase
    of the one HOST-A run (a whole-task superset of the `cmd` filter); the `cmd` runs only under --carrier mac."""
    out = on_carrier(ctx, step, "java", step_command)
    if ctx.args.carrier == "hosta" and out.status in ("pass", "fail"):
        out.detail = "%s in the java phase: %s" % (PROJECT_PLAN_READER_TASK, out.detail)
    return out


def step_frontend_build_carried(ctx: Context, step: dict) -> Out:
    """The frontend production build: the `build` phase of the one HOST-A run; on this machine only under --carrier mac."""
    return on_carrier(ctx, step, "build", step_frontend_build)


def step_vitest(ctx: Context, step: dict) -> Out:
    return on_carrier(ctx, step, "vitest", step_frontend_vitest)


def step_frontend_tsc(ctx: Context, step: dict) -> Out:
    """The type check on HOST-A's pod (`tsc --noEmit -p .`, phase tsc); the Mac runs it only when HOST-A could not."""
    return on_carrier(ctx, step, "tsc", step_frontend_tsc_local)


def step_command_on_carrier(ctx: Context, step: dict) -> Out:
    """A `cmd` step that names a `hosta_phase` (pytest, governance): HOST-A runs that phase of the one shared run; its own
    `cmd` runs on the Mac only when HOST-A could not (or under --carrier mac)."""
    return on_carrier(ctx, step, step["hosta_phase"], step_command)


# -- ship failure class 23: a migration meets the PostgreSQL 16 schema tests before it ships ------------------------------
# A lane that adds or changes a db/migration file runs, in every profile (the quick profile leaves the full integration
# suite to the ship, which is how G1553 reached main with a migration the audit tests rejected), the schema tests that
# read the migrated database: AuditRedactionPolicyTest, AuditPresentationAllowlistMatchesLiveSchemaTest, MigrationLint
# and the Flyway apply tests. On HOST-A they are part of the integration phase (the runner's scope allows only whole
# `:integration-tests:test`, a superset); on the Mac they are selected by name against the local Zonky PostgreSQL 16.
MIGRATION_TESTS = ("*AuditRedactionPolicyTest", "*AuditPresentationAllowlistMatchesLiveSchemaTest", "*MigrationLint*",
                   "*Flyway*")


def _migration_local(ctx: Context, step: dict) -> Out:
    integration = next((s for s in ctx.manifest["steps"] if s.get("builtin") == "integration"), None)
    if integration is not None and step_selected(ctx, integration, ctx.args.profile) is None:
        return Out("skipped", "covered: the integration step of this profile runs the whole PostgreSQL 16 suite")
    return _named_integration_local(ctx, step, step.get("tests") or MIGRATION_TESTS, "migration-tests",
                                    "migration schema tests")


def _named_integration_local(ctx: Context, step: dict, names, log_id: str, label: str) -> Out:
    """:integration-tests:test --tests <names> against the local embedded PostgreSQL 16 (--carrier mac only)."""
    front = _frontend(ctx)
    if front is not None and not ctx.frontend_built:
        built = _build_frontend(ctx, front, 900)
        if built.status != "pass":
            return built
    tests = [arg for name in names for arg in ("--tests", name)]
    try:
        with EmbeddedPostgres() as database:
            argv = ["./gradlew", *ctx.gradle_flags(), "-PfrontendPrebuilt=true", ":integration-tests:test", *tests]
            rc, tail, timed_out = ctx.run(argv, step_id=log_id, cwd=ctx.worktree / "ui2",
                                          env={"UI2_TEST_JDBC_URL": database.jdbc_url}, timeout=step.get("timeout_s", 3000))
    except EmbeddedPostgresError as error:
        return Out("error", "no PostgreSQL 16 carrier: %s" % error)
    total, failures = parse_junit(ctx.worktree / "ui2", "integration-tests/build/test-results/test/*.xml")
    dead = local_infra(ctx.step_log(log_id), rc, len(failures))
    if dead:
        return Out("infra", "Gradle died of infrastructure on the Mac (%s)" % dead, tail,
                   {"infra": {"kind": dead, "carrier": "mac", "tests": total}})
    summary = "%d %s, %d failure(s), embedded PostgreSQL 16" % (total, label, len(failures))
    if rc == 0 and total:
        return Out("pass", summary, extra={"carrier": "embedded", "tests": total})
    listing = "\n".join("FAIL %s.%s | %s" % (c.split(".")[-1], n, m) for _, c, n, m in failures[:30])
    why = "timed out; " if timed_out else ("gradle exit %s; " % rc if rc else "no test ran; ")
    return Out("fail", why + summary, listing or tail, {"carrier": "embedded", "tests": total})


def step_migration_integration(ctx: Context, step: dict) -> Out:
    mode = ctx.args.integration
    if mode == "skip":
        return Out("skipped", "skipped by --integration skip; this report is not complete", extra={"skipped_by_flag": True})
    if mode == "hosta" and ctx.args.carrier == "hosta":
        return on_carrier(ctx, step, "integration", _migration_local)
    return _local_with_retry(ctx, step, "integration", _migration_local)


# -- the integration classes a lane can break (2026-12-23: DEFINITION_VERSION 1 -> 2 reached main with them failing) ------
def step_integration_affected(ctx: Context, step: dict) -> Out:
    if ctx.args.integration == "skip":
        return Out("skipped", "skipped by --integration skip; this report is not complete", extra={"skipped_by_flag": True})
    found = affected_integration(ctx)

    def local(context: Context, this: dict) -> Out:
        return _named_integration_local(context, this, found["classes"], "integration-affected",
                                        "tests of the affected integration classes")

    if ctx.args.integration == "hosta" and ctx.args.carrier == "hosta":
        out = on_carrier(ctx, step, "integration", local)
    else:
        out = _local_with_retry(ctx, step, "integration", local)
    if out.status == "pass" and not out.extra.get("tests"):
        out.status = "fail"
        out.detail = "no test ran although classes were selected; " + out.detail
    out.detail = "%s; %s" % (found["why"], out.detail)
    out.extra = dict(out.extra, classes=found["classes"])
    return out


# -- ship failure classes 1, 8, 11, 17, 18 and the per-lane security scan (G1599) ---------------------------------------
# The ship-failure class list (SHIP_FAILURE_CLASSES.md in the ops state directory) names one general control per class
# that failed a ship batch; these are the harness-side ones. Each looks at what THIS lane adds, never at code on main.

TIME_SOURCE = re.compile(r"System\.(?:currentTimeMillis|nanoTime)\(\)|Instant\.now\(\)|Duration\.between\(|performance\.now\(\)"
                         r"|Date\.now\(\)|new Date\(\)\.getTime\(\)|\btime\.(?:time|monotonic|perf_counter)(?:_ns)?\(\)"
                         r"|\b\w*(?:[Ee]lapsed|[Tt]ook|[Ww]all[Cc]lock|wall_clock)\w*\b|\b(?:millis|nanos|duration\w*|\w+Duration)\b")
# An UPPER bound against a literal or an ALL_CAPS constant (`elapsed < 20000`, `isLessThan(LIMIT_MS)`, `toBeLessThan(500)`):
# a load spike only ever makes a measured duration longer, so a lower bound (`duration > 0`) is not this class.
CONSTANT = r"(?:Duration\.of\w+\(\s*)?(?:[0-9][0-9_]*(?:\.[0-9]+)?[lLfFdD]?|[A-Z][A-Z0-9_]{2,})\b"
BOUND = re.compile(r"<=?\s*" + CONSTANT + r"|\b" + CONSTANT + r"\s*>=?|(?:isLessThan|isLessThanOrEqualTo|isAtMost|isBetween"
                   r"|isShorterThan|toBeLessThan|toBeLessThanOrEqual|lessThan|lessThanOrEqualTo)\(\s*(?:[\w.]+\s*,\s*)?" + CONSTANT)
ASSERTION = re.compile(r"\bassert\w*\b|\bexpect\(|\bassertThat\(|\bcheck\(|\brequire\(")
TIMEOUT_ASSERT = re.compile(r"\bassertTimeout(?:Preemptively)?\(\s*Duration\.of\w+\(\s*[0-9]")


def added_test_lines(ctx: Context) -> list:
    """(path, line, text) of every line the lane adds to a test file."""
    tests = [p for p in ctx.changed if TEST_PATH.search(p)]
    return added_lines(ctx, tests) if tests else []


def wall_clock_findings(rows: list) -> list:
    """Class 8 (G1541 harness: assertTrue(millis < 20000) flaked under load): an ADDED assertion that compares a measured
    duration with a constant. A bound built by a scaled helper (class 12, `-Dui2.test.timeScale`) is not one."""
    found = []
    for path, line_no, text in rows:
        code = text.split("//")[0] if not path.endswith(".py") else text.split("#")[0]
        if re.search(r"scale|cpu", code, re.I):       # a scaled bound (class 12) or thread CPU time is not wall clock
            continue
        if TIMEOUT_ASSERT.search(code) or (ASSERTION.search(code) and TIME_SOURCE.search(code) and BOUND.search(code)):
            found.append("%s:%d" % (path, line_no))
    return found


def step_wall_clock_asserts(ctx: Context, step: dict) -> Out:
    findings = wall_clock_findings(added_test_lines(ctx))
    if findings:
        return Out("fail", "a new wall-clock duration assertion (elapsed time against a constant flakes under load, ship "
                   "failure class 8): bound an operation count instead, or use the scaled timeout helper: "
                   + "; ".join(findings[:10]) + (" (+%d more)" % (len(findings) - 10) if len(findings) > 10 else ""),
                   extra={"findings": findings[:50]})
    return Out("pass", "no new wall-clock duration assertion in the changed tests")


LATEST_MIGRATION = re.compile(r"(?i)(?=.*\b(?:migration|flyway)\w*)(?=.*(?:\blatest\b|\bnewest\b|\blast\w*\(|max\(|\.size\(\)\s*-\s*1"
                              r"|\[-1\]|\.at\(-1\)|reversed\(|Comparator\.reverseOrder))")
COUNT_LITERAL = re.compile(r"(?:assertEquals\(\s*[0-9][0-9\s+*-]*,|hasSize\(\s*[0-9][0-9\s+*-]*\)|toHaveLength\(\s*[0-9]"
                           r"|toHaveCount\(\s*[0-9]|assert\s+len\(.*\)\s*==\s*[0-9])")
# A tally of literals (`8 + 5 + 1`) is the shape of a shared-registry count; otherwise the line must name a registry.
LITERAL_TALLY = re.compile(r"(?:assertEquals|hasSize|toHaveLength)\(\s*[0-9]+(?:\s*\+\s*[0-9]+)+\s*[,)]")
REGISTRY_WORD = re.compile(r"\b(?:[Rr]outes?|ROUTES|\w*Registry|registry|\w*Allowlist|ACTIONS|actions\(\)|capabilities)\b")


def step_test_shape_rules(ctx: Context, step: dict) -> Out:
    """Classes 17 and 18 (advisory): a new test that computes "the newest migration" breaks when another lane adds one; a
    count literal over a shared registry breaks when two lanes each add an entry. Membership in an explicit set does not."""
    notes = []
    rows = added_test_lines(ctx)
    latest = ["%s:%d" % (p, n) for p, n, t in rows if LATEST_MIGRATION.search(t)]
    counts = ["%s:%d" % (p, n) for p, n, t in rows
              if LITERAL_TALLY.search(t) or (COUNT_LITERAL.search(t) and REGISTRY_WORD.search(t))]
    if latest:
        notes.append("computes the latest migration (class 17: target your own version explicitly): " + "; ".join(latest[:5]))
    if counts:
        notes.append("count literal over a shared registry (class 18: assert membership in an explicit set): "
                     + "; ".join(counts[:5]))
    if notes:
        return Out("fail", " | ".join(notes), extra={"latest_migration": latest[:20], "registry_counts": counts[:20]})
    return Out("pass", "no latest-migration computation or registry count literal added")


# Per-lane semgrep + gitleaks on HOST-A (PO 2026-12-02 01:10: these leave the pre-merge pregate; trivy stays at deploy).
SECURITY_SCAN_CMD = ["bash", "tools/security/lane_diff_scan.sh", "--repo", "{worktree}", "--base", "{merge_base}",
                     "--commit", "{head}"]


def step_security_diff_scan(ctx: Context, step: dict) -> Out:
    """The host gate's semgrep rule packs and gitleaks configuration over the files this lane changed, run on HOST-A by
    tools/security/lane_diff_scan.sh. Findings are file:line and rule id only; the matched value never crosses."""
    if not [p for p in ctx.changed if (ctx.worktree / p).is_file()]:
        return Out("skipped", "no changed file left in the tree")
    argv = ctx.expand(ctx.manifest.get("security_scan_cmd") or SECURITY_SCAN_CMD)
    rc, tail, timed_out = ctx.run(argv, step_id="security-diff-scan", timeout=step.get("timeout_s", 900))
    answer = _last_json(read_tail(ctx.log_dir / "security-diff-scan.log", 1 << 20)) or {}
    status = answer.get("status")
    if timed_out:
        return Out("error", "the HOST-A security scan timed out; not a finding")
    if status == "PASS" and rc == 0:
        return Out("pass", "semgrep + gitleaks on HOST-A: no blocking finding in %s changed file(s)" % answer.get("files", "?"),
                   extra={"counts": answer.get("counts", {})})
    if status == "FAIL" and rc == 1:
        rows = [f for f in answer.get("findings") or [] if isinstance(f, dict)]
        listed = ["%s %s (%s)" % (re.sub(r"[^A-Za-z0-9._/:@+-]", "_", str(f.get("location", "?")))[:160],
                                  re.sub(r"[^A-Za-z0-9._:-]", "_", str(f.get("rule", "?")))[:80], f.get("tool", "?"))
                  for f in rows]
        return Out("fail", "semgrep/gitleaks blocking finding(s) on HOST-A (file:line, value withheld): " + "; ".join(listed[:10])
                   + (" (+%d more)" % (len(listed) - 10) if len(listed) > 10 else ""), "\n".join(listed[:40]),
                   {"findings": listed[:50], "counts": answer.get("counts", {})})
    if status in ("NOT_CONFIGURED", "UNAVAILABLE") and rc == 3:
        return Out("warn", "HOST-A security scan %s (%s): not run for this lane; the deploy gate still scans"
                   % (status, str(answer.get("reason", ""))[:80]), extra={"scan": status})
    return Out("error", "HOST-A security scan gave no usable verdict (exit %s, %s); not a finding" % (rc, status or "no answer"),
               clip(tail, 8))


# Class 1 (12-01 D-02, D-15: a fixture date fell out of "the last 7 days"): the lane's changed and added vitest files run
# today and with the clock moved forward; a test that passes today and fails shifted is a time bomb.
VITEST_FILE = re.compile(r"^ui2/frontend/(tests/.+\.test\.tsx?)$")
CLOCK_SHIFT_ENV = "NEXUS_TEST_CLOCK_SHIFT_DAYS"


def _vitest_results(ctx: Context, front: Path, files: list, step_id: str, env: dict, timeout: int) -> dict | None:
    """{(file, full name): status} from vitest's JSON reporter, None when it wrote no report."""
    out = ctx.log_dir / (step_id + ".json")
    out.unlink(missing_ok=True)
    ctx.run(["npx", "vitest", "run", "--reporter=json", "--outputFile=" + str(out), *files], step_id=step_id, cwd=front,
            env=env, timeout=timeout)
    try:
        data = json.loads(out.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    results = {}
    for suite in data.get("testResults") or []:
        name = str(suite.get("name", ""))
        rel = os.path.relpath(name, str(front)) if os.path.isabs(name) else name
        for case in suite.get("assertionResults") or []:
            results[(rel, str(case.get("fullName") or case.get("title") or ""))] = case.get("status")
    return results


def time_shift_files(ctx: Context) -> list:
    """The lane's changed and added vitest files, relative to ui2/frontend."""
    added = ctx.git("diff", "--name-only", "--diff-filter=AM", "--no-renames", "-z", ctx.merge_base, "HEAD").stdout
    return sorted(m.group(1) for m in map(VITEST_FILE.match, added.split("\0")) if m)


def _time_bombs_out(bombs: list, days: int, extra: dict) -> Out:
    return Out("fail", "%d test(s) pass today and fail with the clock +%d days (date-bound fixture, ship failure class 1;"
               " build dates relative to the test's clock or pin it with vi.setSystemTime): %s"
               % (len(bombs), days, "; ".join(bombs[:8]) + (" (+%d more)" % (len(bombs) - 8) if len(bombs) > 8 else "")),
               "\n".join(bombs[:30]), dict(extra, failed=bombs[:50]))


def step_time_shift(ctx: Context, step: dict) -> Out:
    """Class 1: the changed vitest files once more with the clock moved ahead. Under --carrier hosta (class 53) that is the
    `time_shift` phase of the one HOST-A run, judged against the same run's vitest phase; on this machine only under
    --carrier mac."""
    if ctx.args.carrier != "hosta":
        return _time_shift_local(ctx, step)
    if _frontend(ctx) is None or not time_shift_files(ctx):
        return Out("skipped", "no changed or added vitest file")
    phase, run, out = carried_phase(ctx, step, "time_shift")
    if phase is None:
        return out
    days, files = run["plan"]["time_shift"]["days"], run["plan"]["time_shift"]["files"]
    extra = {"carrier": "hosta", "run": run.get("run", ""), "files": files, "shift_days": days, "tests": phase["tests"]}
    duration = float(phase.get("duration_s") or 0)
    if phase["status"] == "PASS":
        return Out("pass", "HOST-A time_shift phase: %d test(s) in %d changed vitest file(s) also pass with the clock +%d days"
                   % (phase["tests"], len(files), days), extra=extra, duration_s=duration)
    shifted = [str(n) for n in phase.get("failed") or []]
    today = run["phases"].get("vitest")
    failing_today = {str(n) for n in (today or {}).get("failed") or []}
    bombs = [n for n in shifted if n not in failing_today]
    if bombs:
        out = _time_bombs_out(bombs, days, extra)
        if today is None:
            out.detail += " (this HOST-A run has no vitest phase to compare with: every shifted failure is listed)"
        out.duration_s = duration
        return out
    if shifted:
        return Out("pass", "HOST-A time_shift phase: the %d shifted failure(s) fail today too (frontend_vitest names them); "
                   "no date-bound test" % len(shifted), extra=dict(extra, also_failing_today=shifted[:50]), duration_s=duration)
    return Out("fail", "HOST-A time_shift phase failed with no test named (exit %s): the shifted vitest run itself broke"
               % phase.get("exit_code"), extra=extra, duration_s=duration)


def _time_shift_local(ctx: Context, step: dict) -> Out:
    front = _frontend(ctx)
    files = time_shift_files(ctx)
    if front is None or not files:
        return Out("skipped", "no changed or added vitest file")
    problem = _ensure_modules(ctx, front)
    if problem:
        return problem
    days = int(step.get("shift_days", 30))
    timeout = step.get("timeout_s", 900)
    today = _vitest_results(ctx, front, files, "time-shift-today", {}, timeout)
    shifted = _vitest_results(ctx, front, files, "time-shift-shifted", {CLOCK_SHIFT_ENV: str(days)}, timeout)
    if today is None or shifted is None:
        return Out("error", "vitest wrote no JSON report for the %s run" % ("today" if today is None else "shifted"))
    bombs = sorted("%s > %s" % key for key, status in today.items() if status == "passed" and shifted.get(key) != "passed")
    extra = {"files": files, "shift_days": days, "tests": len(today)}
    if bombs:
        return _time_bombs_out(bombs, days, extra)
    return Out("pass", "%d test(s) in %d changed vitest file(s) also pass with the clock +%d days" % (len(today), len(files), days),
               extra=extra)


# Class 11 (D20261201-40: the preview e2e failed on a changed screen): every screen route a lane's src/screens/ change
# reaches is rendered once in a headless browser before the ship.
SCREEN_PATH = re.compile(r"^ui2/frontend/(src/screens/.+\.tsx?)$")
LAZY_SCREEN = re.compile(r'const\s+(\w+)\s*=\s*lazyNamed\(\(\)\s*=>\s*import\("\./([^"]+)"\)')
IMPORT_SPEC = re.compile(r'(?:\bfrom\s+|\bimport\s*\(\s*|^\s*import\s+)"(\.{1,2}/[^"]+)"', re.M)
SCREEN_SMOKE_GAP = ("no screen smoke runs against a local build: e2e/screens.spec.ts logs in with a machine session to a "
                    "deployed preview and asserts golden-database data, so it cannot run here; the preview e2e still runs it")


def _resolve_import(src: Path, base: Path, spec: str) -> Path | None:
    target = (base.parent / spec).resolve()
    for candidate in (target, *(target.with_name(target.name + ext) for ext in (".ts", ".tsx")),
                      target / "index.ts", target / "index.tsx"):
        if candidate.is_file() and src in candidate.parents:
            return candidate
    return None


def affected_screens(front: Path, changed: list) -> tuple:
    """([screen ids], why): the product screens of src/App.tsx whose module graph contains a changed src/screens/ file.
    App.tsx unreadable or the mapping not found -> every screen id the file names (fail closed)."""
    touched = {front / m.group(1) for m in map(SCREEN_PATH.match, changed) if m}
    if not touched:
        return [], "no src/screens/ change"
    src = (front / "src").resolve()
    try:
        app = (front / "src/App.tsx").read_text(encoding="utf-8")
    except OSError:
        return [], "src/App.tsx unreadable"
    modules = {name: path for name, path in LAZY_SCREEN.findall(app)}
    block = re.search(r"const PRODUCT_SCREENS[^{]*\{(.*?)\n\};", app, re.S)
    pairs = re.findall(r"^\s*(\w+):\s*(\w+),", block.group(1), re.M) if block else []
    if not pairs:
        return [], "no PRODUCT_SCREENS map in src/App.tsx"
    graph: dict = {}

    def deps(path: Path) -> set:
        if path not in graph:
            try:
                text = path.read_text(encoding="utf-8")
            except OSError:
                text = ""
            graph[path] = {r for r in (_resolve_import(src, path, spec) for spec in IMPORT_SPEC.findall(text)) if r}
        return graph[path]

    touched = {p.resolve() for p in touched}
    hit = []
    for screen, component in pairs:
        root = _resolve_import(src, src / "App.tsx", "./" + modules[component]) if component in modules else None
        if root is None:
            hit.append(screen)          # a screen this parser cannot follow is rendered rather than guessed clean
            continue
        seen, todo = set(), [root]
        while todo:
            node = todo.pop()
            if node in seen:
                continue
            seen.add(node)
            todo.extend(deps(node) - seen)
        if seen & touched:
            hit.append(screen)
    return hit, "%d changed screen file(s)" % len(touched)


def step_screen_smoke(ctx: Context, step: dict) -> Out:
    front = _frontend(ctx)
    if front is None:
        return Out("skipped", "no ui2/frontend in this tree")
    screens, why = affected_screens(front, ctx.changed)
    if not screens:
        return Out("skipped", why)
    extra = {"screens": screens}
    ctx.extras["screen_smoke"] = {"screens": screens}
    command = ctx.manifest.get("screen_smoke_cmd")
    if not command:
        ctx.extras["screen_smoke"]["gap"] = SCREEN_SMOKE_GAP
        return Out("warn", "changed screen route(s) %s NOT rendered here: %s" % (", ".join(screens), SCREEN_SMOKE_GAP),
                   extra=dict(extra, gap=True))
    if getattr(ctx.args, "carrier", "hosta") == "hosta":
        return Out("warn", "changed screen route(s) %s NOT rendered: the screen smoke has no HOST-A carrier and never runs "
                   "on this machine under --carrier hosta (class 53); the preview e2e still runs it" % ", ".join(screens),
                   extra=dict(extra, gap=True))
    built = _build_frontend(ctx, front, 900)
    if built.status != "pass":
        return built
    rc, tail, timed_out = ctx.run(ctx.expand(command), step_id="screen-smoke", cwd=front,
                                  env={"SCREEN_SMOKE_SCREENS": ",".join(screens)}, timeout=step.get("timeout_s", 900))
    if rc == 0:
        return Out("pass", "rendered %d changed screen route(s) in a headless browser: %s" % (len(screens), ", ".join(screens)),
                   extra=extra)
    return Out("fail", "screen render smoke %s for %s" % ("timed out" if timed_out else "failed (exit %s)" % rc,
                                                           ", ".join(screens)), tail, extra)


BUILTINS = {
    "agent_outcome": step_agent_outcome, "preconditions": step_preconditions, "main_conflict": step_main_conflict,
    "guarded_paths": step_guarded_paths, "declared_paths": step_declared_paths, "derived_files": step_derived_files,
    "whitespace": step_whitespace, "secret_scan": step_secret_scan, "forbidden_tokens": step_forbidden_tokens,
    "migration_rule": step_migration_rule, "test_integrity": step_test_integrity, "queue_overlap": step_queue_overlap,
    "java_scoped": step_java, "frontend_tsc": step_frontend_tsc, "frontend_vitest": step_vitest,
    "frontend_build": step_frontend_build_carried, "integration": step_integration, "accept": step_accept,
    "project_plan_reader": step_project_plan_reader,
    "migration_integration": step_migration_integration, "integration_affected": step_integration_affected,
    "wall_clock_asserts": step_wall_clock_asserts, "test_shape_rules": step_test_shape_rules,
    "security_diff_scan": step_security_diff_scan, "time_shift": step_time_shift, "screen_smoke": step_screen_smoke,
}


TEST_RUNNERS = ("gradlew", "gradle", "npx", "npm", "vitest", "tsc", "pytest", "psql", "playwright")


def test_argv(argv: list) -> str:
    """The test or build runner a manifest `cmd` starts ("" for a static command): class 53 keeps these off the Mac."""
    words = [str(a) for a in argv]
    if not words:
        return ""
    if Path(words[0]).name in TEST_RUNNERS:
        return Path(words[0]).name
    if "-m" in words[:-1] and words[words.index("-m") + 1] in ("pytest", "unittest"):
        return "-m " + words[words.index("-m") + 1]
    return ""


def step_command(ctx: Context, step: dict) -> Out:
    cwd = ctx.worktree / step["cwd"] if step.get("cwd") else None
    argv = ctx.expand(step["cmd"])
    if "{gradle_flags}" in step["cmd"]:
        prebuilt, problem = _gradle_frontend_flags(ctx)
        if problem:
            return problem
        argv[1:1] = prebuilt
    rc, tail, timed_out = ctx.run(argv, step_id=step["id"], cwd=cwd, timeout=step.get("timeout_s", 900))
    if rc != 0 and Path(str(argv[0])).name == "gradlew":
        dead = local_infra(ctx.step_log(step["id"]), rc)
        if dead:        # class 21: one more run, then the lane is held; a Gradle command has no HOST-A twin here
            first = "%s on the Mac: %s" % (step["id"], dead)
            _record_infra(ctx, "mac", first, 1)
            rc, tail, timed_out = ctx.run(argv, step_id=step["id"], cwd=cwd, timeout=step.get("timeout_s", 900))
            again = local_infra(ctx.step_log(step["id"]), rc)
            if again:
                _record_infra(ctx, "mac", "%s on the Mac: %s" % (step["id"], again), 2)
                return _infra_hold(ctx, step, "mac", [first, "%s on the Mac: %s" % (step["id"], again)])
    if rc == 0:
        return Out("pass", "exit 0")
    return Out("fail", "timed out after %ss" % step.get("timeout_s", 900) if timed_out else "exit %s" % rc, tail)


# --------------------------------------------------------------------------------------------------------------------
# Manifest, report reuse, the run loop


def load_manifest(path: Path) -> tuple:
    if yaml is None:
        raise HarnessError("PyYAML is not installed (pip install -r requirements-dev.txt)")
    try:
        manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise HarnessError("cannot read the check manifest: %s" % str(error)[:160])
    if not isinstance(manifest, dict) or manifest.get("version") != 1 or not isinstance(manifest.get("steps"), list):
        raise HarnessError("the check manifest is not version 1 with a steps list")
    ids = [s.get("id") for s in manifest["steps"]]
    if len(ids) != len(set(ids)) or not all(ids):
        raise HarnessError("check manifest step ids must be unique and present")
    for step in manifest["steps"]:
        if not (step.get("builtin") or step.get("cmd")):
            raise HarnessError("step %s has neither builtin nor cmd" % step["id"])
        if step.get("builtin") and step["builtin"] not in BUILTINS:
            raise HarnessError("step %s names an unknown builtin" % step["id"])
        if step.get("hosta_phase") and (step.get("builtin") or step["hosta_phase"] not in CMD_PHASES):
            raise HarnessError("step %s names a hosta_phase a cmd step cannot carry" % step["id"])
    return manifest, sha256_file(path)


def load_reuse(path: str | None, ctx: Context) -> dict | None:
    """A PASS report is reusable only for the exact tree, the same manifest and a matching profile coverage."""
    if not path:
        return None
    try:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if report.get("schema") != REPORT_SCHEMA or report.get("exit_code") != EXIT_PASS:
        return None
    if report.get("tree_id") != ctx.tree or report.get("manifest_sha256") != ctx.manifest_sha:
        return None
    return report


# --profile quick (PO 2026-11-25): the lane profile without the steps that are not part of the ship pretest's test set.
# One gate list (G1599, ship failure class 3): the pretest's set -- tooling checks, ProjectPlanReaderTest, the Gradle tasks
# and frontend tests of pretest_scope.gate_list -- runs in every profile, quick included, so a harness PASS means the
# pretest set already passed for this tree. Only the production bundle build (Gradle builds it when the service is in
# scope) and the whole PostgreSQL integration suite stay out of quick. The ship does not run that suite either before the
# merge, so quick runs the integration classes that name a changed class (step integration_affected).
QUICK_SKIPPED = ("frontend_build", "integration")


def step_selected(ctx: Context, step: dict, profile: str) -> str | None:
    """None when the step runs, else the reason it is skipped."""
    if profile == "quick":
        if "quick" in step.get("profiles", ()):         # a step written for the quick profile only
            profile = "quick"
        elif step["id"] in QUICK_SKIPPED or step.get("builtin") in QUICK_SKIPPED:
            return "not in the pretest test set: the quick profile does not run it"
        else:
            profile = "lane"
    if profile not in step.get("profiles", ["lane"]):
        return "not in profile %s" % profile
    if step.get("when") and not ctx.any_changed(step["when"], step.get("when_not")):
        return "no changed path matches its `when`"
    if step.get("builtin") == "integration_affected":
        return _affected_skip(ctx)
    return None


def _pretest_scope():
    """The pretest_scope.py beside this harness (the module map and the affected-integration selection)."""
    spec = importlib.util.spec_from_file_location("harness_pretest_scope", Path(__file__).with_name("pretest_scope.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def affected_integration(ctx: Context) -> dict:
    """pretest_scope.affected_integration_tests of this lane's changed paths, computed once per tree."""
    with ctx.lock:
        if ctx.affected is None:
            pretest = _pretest_scope()
            constants = pretest.changed_constants(ctx.worktree, ctx.merge_base, ctx.head, ctx.changed)
            if constants is None:
                ctx.affected = {"run": False, "classes": [], "why": "cannot be determined: the diff could not be read"}
            else:
                ctx.affected = pretest.affected_integration_tests(ctx.changed, ctx.worktree, constants)
        return ctx.affected


def _affected_skip(ctx: Context) -> str | None:
    """Why integration_affected does not run (None: it runs). The reason is the report line, and a note when integration
    classes could break and were not run."""
    for step in ctx.manifest["steps"]:
        if step.get("builtin") in ("integration", "migration_integration") and step_selected(ctx, step, ctx.args.profile) is None:
            return "covered: the %s step runs the whole PostgreSQL 16 suite" % step["id"]
    found = affected_integration(ctx)
    if found["run"]:
        return None
    if found["classes"] or "cannot be determined" in found["why"] or "not determined" in found["why"]:
        note = "warn: integration tests NOT run: %s" % found["why"]
        with ctx.lock:
            if note not in ctx.notes:
                ctx.notes.append(note)
    return "not run: " + found["why"]


def execute_step(ctx: Context, step: dict) -> dict:
    """Run one selected step and return its report record (`status` is the Out status)."""
    record = {"id": step["id"], "status": "skipped", "detail": "", "duration_s": 0.0}
    reused = _reusable(ctx, step)
    started = time.time()
    if reused:
        out = Out("reused", "PASS reused from a report for the same tree (%s)" % ctx.reuse.get("finished_at", "?"))
    else:
        try:
            if step.get("builtin"):
                out = BUILTINS[step["builtin"]](ctx, step)
            elif step.get("hosta_phase"):
                out = step_command_on_carrier(ctx, step)
            elif getattr(ctx.args, "carrier", "hosta") == "hosta" and test_argv(step["cmd"]):
                out = Out("held", "ALERT class 53: %s runs a test or build (%s) and names no hosta_phase; it never runs on "
                          "this machine under --carrier hosta; held for the PO" % (step["id"], test_argv(step["cmd"])))
            else:
                out = step_command(ctx, step)
        except Cancelled as error:
            out = Out("cancelled", "stopped while running: %s" % (str(error) or ctx.stop_reason))
        except HarnessError as error:
            out = Out("error", str(error)[:300])
        except subprocess.TimeoutExpired as error:
            out = Out("error", "a git or helper command timed out: %s" % str(error)[:120])
    if out.status == "infra":       # an infrastructure death no retry path handled: never a lane failure, never a pass
        out = Out("error", "infrastructure death not retried: %s" % out.detail, out.tail, out.extra)
    if step.get("severity") == "warn" and out.status == "fail":
        out.status = "warn"
    waited = round(time.time() - started, 2)
    record.update({"status": out.status, "detail": out.detail,
                   "duration_s": waited if out.duration_s is None else round(out.duration_s, 2)})
    if out.duration_s is not None:
        out.extra = dict(out.extra, waited_s=waited)
    if out.tail and out.status in ("fail", "error", "warn", "held", "conflict", "agent_permission", "agent_infra"):
        record["output_tail"] = out.tail
    if out.extra:
        record["extra"] = out.extra
    if step.get("ci_twin"):
        record["ci_twin"] = step["ci_twin"]
    if step.get("tree_bound") is not None:
        record["tree_bound"] = bool(step["tree_bound"])
    if step.get("group"):
        record["group"] = step["group"]
    return record


def _run_group(ctx: Context, steps: list, records: dict, name: str | None) -> None:
    """Run `steps` in order on this thread. A stopping failure ends the run for every group unless --keep-going."""
    for step in steps:
        if ctx.stop.is_set():
            why = "terminated (%s)" % ctx.stop_reason if ctx.terminated else "stopped by %s" % ctx.stop_reason
            records[step["id"]] = {"id": step["id"], "status": "cancelled" if ctx.terminated else "skipped",
                                   "detail": "not run: " + why, "duration_s": 0.0}
            continue
        ctx.say("[%s] start  %s" % (name or "seq", step["id"]))
        record = execute_step(ctx, step)
        records[step["id"]] = record
        ctx.say("[%s] %-6s %s (%.0fs)" % (name or "seq", record["status"], step["id"], record["duration_s"]))
        if name:
            with ctx.lock:
                ctx.log_dir.mkdir(parents=True, exist_ok=True)
                with open(ctx.log_dir / ("group-%s.log" % name), "a", encoding="utf-8") as handle:
                    handle.write("%s %-9s %-26s %7.1fs  %s\n" % (now(), record["status"], step["id"], record["duration_s"],
                                                                record["detail"][:200]))
        if record["status"] in STATUS_EXIT and not ctx.args.keep_going:
            ctx.stop_run(step["id"])


WAITING_GROUPS = ("security",)


def _blocks(steps: list, jobs: int) -> list:
    """[("seq", [step]), ("par", {group: [steps]})]: consecutive grouped steps form one parallel block, and any ungrouped
    step is a barrier. One job means the plain manifest order."""
    blocks = []
    for step in steps:
        group = step.get("group")
        if jobs <= 1 or not group:
            blocks.append(("seq", [step]))
        elif blocks and blocks[-1][0] == "par":
            blocks[-1][1].setdefault(group, []).append(step)
        else:
            blocks.append(("par", {group: [step]}))
    return blocks


def run_steps(ctx: Context) -> tuple:
    profile = ctx.args.profile
    steps = ctx.manifest["steps"]
    records, selected, started = {}, [], time.time()
    for step in steps:
        skip = step_selected(ctx, step, profile)
        if skip:
            records[step["id"]] = {"id": step["id"], "status": "skipped", "detail": skip, "duration_s": 0.0}
        else:
            selected.append(step)
    groups = {}
    for kind, payload in _blocks(selected, ctx.args.jobs):
        if kind == "seq":
            _run_group(ctx, payload, records, None)
            continue
        if len(payload) == 1:       # nothing to overlap with
            (name, group_steps), = payload.items()
            _run_group(ctx, group_steps, records, name)
            continue
        ctx.concurrent = True
        begun = time.time()
        # A group that only waits on a host (the HOST-A security scan) does not take one of the --jobs CPU slots.
        workers = ctx.args.jobs + sum(1 for name in payload if name in WAITING_GROUPS)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {name: pool.submit(_run_group, ctx, group_steps, records, name) for name, group_steps in payload.items()}
            try:
                for future in futures.values():
                    future.result()
            except BaseException:       # the main thread was interrupted: take the commands down with it
                ctx.stop_run("interrupted")
                raise
        for name, group_steps in payload.items():
            groups[name] = {"steps": [s["id"] for s in group_steps],
                            "busy_s": round(sum(records[s["id"]]["duration_s"] for s in group_steps), 1)}
        groups["_block_wall_s"] = round(time.time() - begun, 1)
    results = [records[s["id"]] for s in steps]
    exit_code = overall_exit(results)
    if ctx.terminated:
        exit_code = EXIT_HARNESS_ERROR
    ctx.extras["parallel"] = {"jobs": ctx.args.jobs, "pytest_workers": ctx.pytest_workers(), "cpu_count": os.cpu_count(),
                              "concurrent": ctx.concurrent, "groups": groups, "wall_s": round(time.time() - started, 1)}
    return results, exit_code


def overall_exit(results: list) -> int:
    """The run's exit code: the first stopping step in manifest order, except that a `fail`, `conflict` or `error` anywhere
    wins over `held` -- a tree with a failed check is never only waiting for a person's approval (2026-12-26)."""
    stopping = [r["status"] for r in results if r["status"] in STATUS_EXIT]
    if not stopping:
        return EXIT_PASS
    if stopping[0] == "held":
        return STATUS_EXIT[next((s for s in stopping if s in ("fail", "conflict", "error")), "held")]
    return STATUS_EXIT[stopping[0]]


def dry_run_plan(ctx: Context) -> dict:
    """What a run of this tree would do, without doing it: the selected steps in manifest order (with group), the skipped
    ones with their reason, the pretest gate list the test steps follow and the screen routes screen_smoke would render."""
    selected, skipped = [], {}
    for step in ctx.manifest["steps"]:
        why = step_selected(ctx, step, ctx.args.profile)
        if why:
            skipped[step["id"]] = why
        else:
            selected.append({"id": step["id"], "group": step.get("group") or ""})
    front = _frontend(ctx)
    screens = affected_screens(front, ctx.changed)[0] if front is not None else []
    return {"dry_run": True, "profile": ctx.args.profile, "tree_id": ctx.tree, "changed_paths": len(ctx.changed),
            "selected": selected, "skipped": skipped, "gate_list": get_scope(ctx), "screens": screens}


def repair_hint(results: list) -> str:
    """A bounded failure summary for the one repair turn the runner may give the author lane."""
    lines = []
    for record in results:
        if record["status"] in STATUS_EXIT:
            lines.append("[%s] %s" % (record["id"], record["detail"]))
            lines += (record.get("output_tail") or "").splitlines()[-12:]
    return "\n".join(lines[:80])


def build_report(ctx: Context, results: list, exit_code: int, started: float, error: str = "") -> dict:
    statuses = {r["id"]: r["status"] for r in results}
    skipped_flag = any((r.get("extra") or {}).get("skipped_by_flag") for r in results)
    report = {
        "schema": REPORT_SCHEMA, "result": RESULT_NAMES.get(exit_code, "UNKNOWN"), "exit_code": exit_code,
        "lane": ctx.meta["name"] or ctx.args.lane_name or ctx.branch, "branch": ctx.branch, "area": ctx.meta["area"],
        "backlog_id": ctx.meta["backlog_id"], "profile": ctx.args.profile, "tier": ctx.tier,
        "tree_id": ctx.tree, "head": ctx.head, "lane_head": ctx.head,
        "tested_commit": ctx.tested_commit or ctx.head, "base_ref": ctx.base_ref, "base_sha": ctx.base_sha,
        "merge_base": ctx.merge_base, "manifest_sha256": ctx.manifest_sha, "started_at": time.strftime(
            "%Y-%m-%dT%H:%M:%S%z", time.localtime(started)), "finished_at": now(),
        "duration_s": round(time.time() - started, 1), "changed_paths": len(ctx.changed),
        "changed_files": ctx.changed[:200], "derived_commits": ctx.derived_commits,
        "complete": exit_code == EXIT_PASS and not skipped_flag and not any(s == "error" for s in statuses.values()),
        "checks": results, "notes": ctx.notes,
    }
    report.update({k: v for k, v in ctx.extras.items()})
    if exit_code != EXIT_PASS:
        report["repair_hint"] = repair_hint(results)
    if error:
        report["error"] = error
    return report


def write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def fetch_base(worktree: Path, remote: str, branch: str, tag: str) -> str:
    """Fetch main into an isolated ref of this run (never origin/main, which other fetches race on)."""
    ref = "refs/harness/%s" % re.sub(r"[^A-Za-z0-9_.-]", "_", tag)
    last = ""
    for attempt in range(3):
        result = subprocess.run(["git", "-C", str(worktree), "fetch", "-q", "--refmap=", remote,
                                 "+refs/heads/%s:%s" % (branch, ref)], capture_output=True, text=True, timeout=300)
        if result.returncode == 0:
            return ref
        last = result.stderr.strip()
        time.sleep(2 * (attempt + 1))
    raise HarnessError("could not fetch %s/%s: %s" % (remote, branch, last[:160]))


def parse_args(argv: list | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--worktree", type=Path, default=Path.cwd())
    parser.add_argument("--base", default="origin/main", help="ref to compare with (default origin/main)")
    parser.add_argument("--fetch", action="store_true", help="fetch main into refs/harness/<lane> and use that as the base")
    parser.add_argument("--remote", default="origin")
    parser.add_argument("--fetch-branch", default="main")
    parser.add_argument("--meta", type=Path)
    parser.add_argument("--lane-name", default="")
    parser.add_argument("--queue-dir", type=Path, help="ship-queue directory (queued and in-flight *.ship entries)")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--log-dir", type=Path)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--profile", choices=("lane", "pretest", "quick"), default="lane")
    parser.add_argument("--integration", choices=("auto", "local", "hosta", "skip"), default="auto",
                        help="auto: hosta with --carrier hosta, else local (local needs --carrier mac: class 53)")
    parser.add_argument("--carrier", choices=("mac", "hosta"), default=os.environ.get("NEXUS_HARNESS_CARRIER") or "hosta",
                        help="hosta (default; PO 2026-11-25: HOST-A carries all test load): java_scoped, integration and "
                        "frontend_vitest run in one HOST-A ui2-test pod; an unreachable HOST-A is retried once, then the phase ends INFRA (no Mac fallback, PO 2026-12-09). mac: the deliberate Mac run "
                        "(NEXUS_HARNESS_CARRIER=mac sets the default)")
    parser.add_argument("--reuse-report", help="a harness-report.json whose PASS may be reused for the exact same tree")
    parser.add_argument("--agent-log", type=Path)
    parser.add_argument("--agent-exit", type=int)
    parser.add_argument("--allow-paths", action="store_true", help="the Product Owner approved guarded paths for this lane")
    parser.add_argument("--require-declared", action="store_true", help="a missing paths= declaration is a warning")
    parser.add_argument("--no-commit-derived", action="store_true", help="check derived files, never write or commit")
    parser.add_argument("--keep-going", action="store_true", help="run every step even after one stops the run; with "
                        "--jobs > 1 a failure in one group does not cancel the others")
    parser.add_argument("--jobs", type=int, default=3, help="CPU budget: how many heavy step groups (tooling tests, Java, "
                        "frontend) run at once; 1 is the plain manifest order (default 3)")
    parser.add_argument("--pytest-workers", type=int, default=0, help="xdist workers for the tooling suite (default: derived "
                        "from the CPU count and --jobs)")
    parser.add_argument("--list", action="store_true", help="print the manifest's steps and exit")
    parser.add_argument("--dry-run", action="store_true", help="print which steps this tree and profile select (and why the "
                        "others are skipped), the pretest gate list and the changed screens; run nothing, write no report")
    args = parser.parse_args(argv)
    if args.carrier not in ("mac", "hosta"):
        args.carrier = "hosta"
    args.integration_coerced = args.integration == "local" and args.carrier == "hosta"
    if args.integration == "auto" or args.integration_coerced:
        # Class 53: the embedded PostgreSQL run is a Mac test run; only `--carrier mac` may ask for it.
        args.integration = "hosta" if args.carrier == "hosta" else "local"
    args.jobs = max(1, args.jobs)
    return args


def main(argv: list | None = None) -> int:
    args = parse_args(argv)
    started = time.time()
    worktree = args.worktree.resolve()
    ctx = None
    holder = {"ctx": None, "term": False}

    def on_term(signum, _frame):
        holder["term"] = True
        if holder["ctx"] is not None:
            holder["ctx"].stop_run("signal %d" % signum, terminated=True)
        else:
            raise HarnessError("terminated by signal %d before the run started" % signum)

    previous = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGTERM, signal.SIGINT):
            previous[sig] = signal.signal(sig, on_term)
    try:
        manifest, manifest_sha = load_manifest(args.manifest)
        if args.list:
            for step in manifest["steps"]:
                print("%-26s %-9s %s" % (step["id"], ",".join(step.get("profiles", ["lane"])), step.get("ci_twin", "")))
            return EXIT_PASS
        meta = parse_meta(args.meta)
        ctx = Context(worktree=worktree, manifest=manifest, manifest_sha=manifest_sha, args=args, meta=meta, base_ref=args.base)
        holder["ctx"] = ctx
        ctx.extras["carrier"] = "mac"
        if getattr(args, "integration_coerced", False):
            ctx.notes.append("--integration local needs --carrier mac (class 53: no test on this machine); the integration "
                             "suite runs on HOST-A")
        report_path = args.report or worktree / ".." / ("harness-report-%s.json" % worktree.name)
        report_path = Path(os.path.abspath(report_path))
        ctx.log_dir = args.log_dir or report_path.with_suffix("").with_name(report_path.stem + "-logs")
        ctx.branch = ctx.git("rev-parse", "--abbrev-ref", "HEAD", check=True).stdout.strip()
        if args.fetch:
            ctx.base_ref = fetch_base(worktree, args.remote, args.fetch_branch, meta["name"] or args.lane_name or worktree.name)
        resolved = ctx.git("rev-parse", "--verify", "-q", ctx.base_ref + "^{commit}")
        if resolved.returncode != 0:
            raise HarnessError("base ref %s does not resolve" % ctx.base_ref)
        ctx.base_sha = resolved.stdout.strip()
        ctx.refresh()
        if args.dry_run:
            print(json.dumps(dry_run_plan(ctx)))
            return EXIT_PASS
        ctx.reuse = load_reuse(args.reuse_report, ctx)
        if ctx.reuse:
            ctx.notes.append("reusing a PASS report for tree %s" % ctx.tree[:12])
        results, exit_code = run_steps(ctx)
        report = build_report(ctx, results, exit_code, started,
                              "terminated (%s); running commands were killed" % ctx.stop_reason if ctx.terminated else "")
    except Exception as error:  # HarnessError or anything unforeseen: a typed exit, never a bare traceback
        if ctx is None:
            ctx = Context(worktree=worktree, manifest={}, manifest_sha="", args=args, meta=parse_meta(None), base_ref=args.base)
            report_path = Path(os.path.abspath(args.report or worktree / ".." / ("harness-report-%s.json" % worktree.name)))
        message = ("%s: %s" % (type(error).__name__, error))[:300]
        report = build_report(ctx, [{"id": "harness", "status": "error", "detail": message, "duration_s": 0}],
                              EXIT_HARNESS_ERROR, started, message)
        exit_code = EXIT_HARNESS_ERROR
    finally:
        if ctx is not None:
            ctx.close()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    write_report(report_path, report)
    reused = sum(1 for r in report["checks"] if r["status"] == "reused")
    print("%s exit=%d tree=%s report=%s%s" % (report["result"], exit_code, (report.get("tree_id") or "")[:12], report_path,
                                              " (%d step(s) reused)" % reused if reused else ""))
    for record in report["checks"]:
        if record["status"] in STATUS_EXIT or record["status"] == "warn":
            print("  %-7s %-24s %s" % (record["status"].upper(), record["id"], record["detail"][:200]))
    for note in report.get("notes") or []:
        if note == IMAGE_STALE_MAIN_NOTE:
            print(note)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
