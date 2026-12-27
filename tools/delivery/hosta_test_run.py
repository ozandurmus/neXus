#!/usr/bin/env python3
"""Run a lane's heavy tests on HOST-A's ui2-test namespace instead of the Mac (PO 2026-11-24).

docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md (DRAFT). From the Mac: stream the candidate's Git history to HOST-A
over the existing SSH path, exactly as the security pre-gate does (tools/security/hosta_security_pregate.sh), and let
the host side (hosta_test_run_remote.py, sent from THIS checkout as the ssh command text) run one Job in ui2-test from
the prebuilt test-runner image: Java scoped by pretest_scope.py (or full), :integration-tests:test against a PostgreSQL
16 sidecar, optional vitest. Prints exactly one JSON line (status, counts, failed test names, durations) and exits:

Shards (docs/design/TEST_SPEED_2026_12_02.md): a run with more than one unit of work is split by test_shards.py into
several Jobs side by side -- the Java tasks and the integration phase packed longest-first into N Java pods
(NEXUS_TEST_SHARDS, default 3, never more than the ui2-test quota fits for one run), vitest in a pod of its own
(NEXUS_TEST_VITEST_POD, default 1) -- one ssh session each, and their summaries merge into the one JSON line below with
the same contract (status, counts, failed names); `shards` and `shard_plan` add per-pod timings.
NEXUS_TEST_SHARDS=1 NEXUS_TEST_VITEST_POD=0 is the former one-Job run.
A whole-suite integration phase is itself split into parts by test class when two or more pods with a database fit
(NEXUS_TEST_INTEGRATION_PARTS, 1 = off); a PASS that lacks a report for a planned class is ERROR class_missing.

  0 PASS   1 FAIL (a test or compile failure in the candidate)   2 ERROR / TIMEOUT (runner, host or transport)
  3 NOT_CONFIGURED / IMAGE_STALE (the host cannot run this tree yet: run the same scope on the Mac instead)

  hosta_test_run.py --repo <worktree> [--commit SHA] [--base origin/main] [--java scoped|full|none]
                    [--tasks :<module>:test,...] [--integration] [--integration-tests a.b.FooTest,...] [--vitest] [--tsc] [--pytest] [--governance]
                    [--compile :<module>:testClasses,...] [--test-classes :<module>:test=a.b.FooTest,...]
                    [--vitest-files tests/a.test.tsx,...] [--vitest-related src/a.tsx,...]
                    [--build] [--time-shift tests/a.test.tsx,... [--time-shift-days 30]]
                    [--timeout 2700] [--origin lane|harness|pretest] [--passed-shards FILE]

Narrow run (PO 2026-12-25, the ship's partial pretest; all three need --tasks): `--compile` adds compile-only Gradle tasks,
`--test-classes` runs only the named classes of a `--tasks` task (a task not named there runs whole), `--vitest-files`
runs only those vitest files (implies --vitest), `--vitest-related` runs `vitest related` over those files.

Related selection (PO 2026-12-25): `--java scoped` without any of these takes pretest_scope.py's related selection when it
is on (the narrow keys above), else the wide one.

Origin (ship failure class 52, 2026-12-10): `--origin` (or NEXUS_TEST_ORIGIN; default `lane`) labels every Job of the run
`nexus-test/origin=<origin>` so the pods in use can be counted by who asked. `pretest` (the ship pretest, jt_hosta.py) runs
at the higher PriorityClass `ui2-test-ship` and may use every pod of the quota; `lane` and `harness` keep `ui2-test` and
hold two pods, more only while the host has room and no pretest runs (hosta_test_run_remote.py lane_slot_free), so a pretest never starves behind them.
A lane or harness run is also planned for those two pods, not for the whole quota.

The phases beyond Java, integration and vitest (PO 2026-12-03: no heavy suite on the Mac): `--tsc` the frontend type check
(`tsc --noEmit -p .`), `--pytest` the Python tooling regression (checks.yaml live_tooling_regression), `--governance` the
project-state, size-budget and cold-start budget tests. Each answers as its own phase of the one JSON line (`tsc`, `pytest`,
`governance`); a failed tsc phase names `file > TSnnnn`, a failed pytest phase `module > function`, never a message. They
ride in the vitest pod of a sharded run (or the first Java pod when vitest has none): the namespace quota has no room for
a pod of their own.

Class 53 (2026-12-11: no check of any kind runs on the Mac, the lane harness's builds included): `--build` the frontend
production build (`npm run build`, the harness's frontend_build) as phase `build`; `--time-shift FILES` (ui2/frontend
relative vitest files, comma-separated) with `--time-shift-days N` (default 30) runs those files once more with the clock N
days ahead (NEXUS_TEST_CLOCK_SHIFT_DAYS, the harness's time_shift, ship failure class 1) as phase `time_shift`, whose failed
names use the vitest phase's `file > test` form so the caller can tell a time bomb from a test that fails today too.

Bounded: --timeout (300..3600 s) counts from the creation of the Job and then ends the session; the host side has its own
deadline 60 s earlier and the Job its own activeDeadlineSeconds. Waiting for a pod does not use that time: it has its own
bound (hosta_test_run_remote.QUEUE_WAIT_MAX_S, 90 minutes, `queue_timeout`), and while it waits the caller prints the place
in line and the minutes waited on stderr, at once and then at least every minute. A lane or harness run cut while it waits
keeps its place for 10 minutes: the same call again (origin, tree, scope) takes it over (`taken_over_s`). On HUP/INT/TERM,
a timeout or a missing answer the session is closed (the host side deletes its Job when its next heartbeat write fails) and
one more bounded ssh call deletes the Job by name; the temporary ref is always removed. Nothing is ever applied to the
cluster beyond the one Job.

--passed-shards FILE (the lane harness, both tries of one run): a shard that passed is written there, and a later call for
the same tree and shard scope takes that result over (with its run name) instead of running it again, for up to 2 hours.
"""
import argparse
import base64
import functools
import json
import os
from pathlib import Path
import queue
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
import uuid
import zlib

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
import hosta_ssh  # noqa: E402
import hosta_test_run_remote as remote  # noqa: E402
import pretest_scope  # noqa: E402
import test_shards  # noqa: E402

JOB_TEMPLATE = REPO / "deploy" / "ui2-test" / "40-test-run-job.yaml"
EXIT = {"PASS": 0, "FAIL": 1, "ERROR": 2, "TIMEOUT": 2, "NOT_CONFIGURED": 3, "IMAGE_STALE": 3}
SSH_OPTIONS = ["-T", "-o", "BatchMode=yes", *hosta_ssh.HOSTA_SSH_OPTIONS]
MIN_TIMEOUT_S, MAX_TIMEOUT_S, HOST_MARGIN_S = 300, 3600, 60
CLEANUP_TIMEOUT_S = 45
NOTICE_S = 50  # a waiting run prints its place again after this long: never more than a minute apart
PASSED_MAX_AGE_S = 2 * 3600


class Stop(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def host_name():
    host = os.environ.get("NEXUS_HOST", "")
    if not host:
        try:
            host = (Path.home() / ".config" / "nexus" / "hosta").read_text().splitlines()[0].strip()
        except (OSError, IndexError):
            host = ""
    return host


def git(repo, *args, **kwargs):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=120, **kwargs)


def tell(line):
    """Progress for a person or a log, on stderr: stdout carries the one JSON line and nothing else."""
    try:
        sys.stderr.write(line + "\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


class RunLimit:
    """How long a session may still take, from the host's STARTED and WAIT lines. The run's limit (`timeout_s`) counts from
    the creation of its Job and stands still while a later Job of the run waits; waiting has its own bound, which the host
    side ends first (HOST_MARGIN_S). Before the host says anything the limit counts from the start of the call, so a
    session that hangs while it sends the candidate is bounded as before."""

    def __init__(self, name, timeout_s, now):
        self.name, self.timeout_s = name, timeout_s
        self.deadline = now + timeout_s
        self.since = None  # when the present wait began
        self.waited = 0.0  # this call's earlier waits
        self.counting = False
        self.place, self.host_waited, self.heard, self.printed = 0, 0, now, None

    def host_line(self, line, now):
        """True when the line was one of the two this class reads."""
        match = remote.WAIT_LINE.fullmatch(line)
        if match:
            if self.since is None:
                self.since, self.printed = now, None
            self.place, self.host_waited, self.heard = int(match.group(1)), int(match.group(2)), now
            return True
        if line != remote.STARTED:
            return False
        waited = 0.0 if self.since is None else now - self.since
        if self.counting:
            self.deadline += waited
        else:
            self.deadline, self.counting = now + self.timeout_s, True
        self.waited += waited
        self.since = None
        return True

    def left(self, now):
        if self.since is None:
            return self.deadline - now
        return self.since + remote.QUEUE_WAIT_MAX_S - self.waited + HOST_MARGIN_S - now

    def reason(self):
        return "session_deadline" if self.since is None else "queue_timeout"

    def notice(self, now):
        """The line to print now, or None: at once when a wait begins, then every NOTICE_S."""
        if self.since is None or (self.printed is not None and now - self.printed < NOTICE_S):
            return None
        self.printed = now
        place = "place %d in line" % self.place if self.place else "no free pod in the quota"
        return "[hosta-test] %s waiting for a test pod: %s, %d min waited" % (
            self.name, place, (self.host_waited + now - self.heard) // 60)


class PassedShards:
    """The shards that passed in an earlier try (--passed-shards FILE). Only a PASS of the same tree and shard scope, at
    most PASSED_MAX_AGE_S old, is taken over. A file that cannot be read or written only means the shard runs."""

    def __init__(self, path, tree, now=time.time):
        self.path, self.tree, self.now = Path(path), tree, now
        self.lock = threading.Lock()

    def _fresh(self):
        try:
            records = json.loads(self.path.read_text())
            return [r for r in records if 0 <= self.now() - r["at"] <= PASSED_MAX_AGE_S]
        except (OSError, ValueError, KeyError, TypeError):
            return []

    def find(self, scope):
        for record in self._fresh():
            try:
                result = record["result"]
                if record["tree"] != self.tree or record["scope"] != scope or result["status"] != "PASS" \
                        or not remote.RUN.fullmatch(result["run"]) \
                        or remote.validate_summary(result["summary"])["status"] != "PASS":
                    continue
                return dict(result, taken_over=True)
            except (KeyError, TypeError, ValueError):
                continue
        return None

    def add(self, scope, result):
        if result.get("status") != "PASS":
            return
        with self.lock:
            records = [r for r in self._fresh() if (r.get("tree"), r.get("scope")) != (self.tree, scope)]
            records.append({"tree": self.tree, "scope": scope, "at": self.now(), "result": result})
            try:
                temporary = self.path.with_name(self.path.name + ".tmp")
                temporary.write_text(json.dumps(records))
                temporary.replace(self.path)
            except OSError:
                pass


def build_scope(repo, base, java, integration, vitest, scope_of=None, tasks=None, tsc=False, pytest_phase=False,
                governance=False, build=False, time_shift=None, pytest_targets=None, integration_tests=None,
               compile_tasks=None, test_classes=None, vitest_files=None, vitest_related=None):
    """The host-side scope object. `java scoped` follows pretest_scope.py and falls back to full exactly as it says;
    its frontend verdict turns vitest on (never off). `tasks` (the lane harness's module_tests check) names the Gradle
    test tasks outright: pretest_scope.py is not asked and the scope check below still refuses anything but
    `:<module>:test` and `:integration-tests:test`. `tsc`, `pytest_phase` and `governance` are never derived: the caller
    asks for them, and a scope without them keeps exactly its former four keys; so are `build` and `time_shift`
    ({"days", "files"}, class 53). A `java scoped` call without explicit tasks or narrow arguments takes the related
    selection when pretest_scope.related_of offers one (PO 2026-12-25)."""
    task_scope = None
    if java == "scoped" and scope_of is None and not (tasks or compile_tasks or test_classes or vitest_files or vitest_related):
        paths = pretest_scope.changed_paths(Path(repo), base, "HEAD")
        wide = pretest_scope.full("git diff failed") if paths is None else pretest_scope.scope_for(paths, Path(repo))
        related = pretest_scope.related_of(wide, Path(repo), base) if paths is not None else {"on": False}
        scope_of = lambda _repo, _base: wide  # noqa: E731 -- computed once
        if related.get("on"):
            tell("[hosta-test] test selection: %s | %s" % (related["why"], related.get("nightly", "")))
            tasks, compile_tasks = related["tasks"], related["compile"]
            test_classes = ["%s=%s" % (task, name) for task, names in related["test_filters"].items() for name in names]
            vitest = vitest or bool(wide.get("frontend"))
            if wide.get("frontend"):
                vitest_files, vitest_related = related.get("vitest_files"), related.get("vitest_related")
    extras = {k: True for k, on in (("tsc", tsc), ("pytest", pytest_phase), ("governance", governance), ("build", build))
              if on}
    if pytest_targets:
        extras["pytest_targets"] = list(pytest_targets)
    if integration_tests:
        integration = True
        extras[remote.INTEGRATION_TESTS_KEY] = list(integration_tests)
    if time_shift:
        extras[remote.TIME_SHIFT_KEY] = time_shift
    if (compile_tasks or test_classes) and not tasks:
        raise ValueError("a narrow java run needs explicit tasks")
    if compile_tasks:
        extras[remote.COMPILE_KEY] = list(compile_tasks)
    if test_classes:
        filters = {}
        for entry in test_classes:
            task, _, name = entry.partition("=")
            filters.setdefault(task, []).append(name)
        extras[remote.TEST_FILTERS_KEY] = filters
    if vitest_files:
        vitest = True
        extras[remote.VITEST_FILES_KEY] = list(vitest_files)
    if vitest_related:
        vitest = True
        extras[remote.VITEST_RELATED_KEY] = list(vitest_related)
    if tasks:
        if java != "scoped":
            raise ValueError("explicit tasks need a scoped java run")
        return remote.validate_scope({"java": "scoped", "tasks": list(tasks), "integration": bool(integration),
                                      "vitest": bool(vitest), **extras}), "explicit tasks"
    if java == "scoped":
        if scope_of is None:
            paths = pretest_scope.changed_paths(Path(repo), base, "HEAD")
            task_scope = pretest_scope.full("git diff failed") if paths is None else pretest_scope.scope_for(paths, Path(repo))
        else:
            task_scope = scope_of(repo, base)
        if task_scope.get("scope") != "scoped":
            java = "full"
        else:
            vitest = vitest or bool(task_scope.get("frontend"))
    tasks = list(task_scope["gradle_tasks"]) if java == "scoped" else []
    scope = {"java": java, "tasks": tasks, "integration": bool(integration), "vitest": bool(vitest), **extras}
    return remote.validate_scope(scope), (task_scope or {}).get("why", "")


def time_shift_of(files, days):
    """The scope's time_shift entry for a comma-separated file list (None when empty); a bad entry is a ValueError."""
    names = [f for f in (files or "").split(",") if f]
    return remote.validate_time_shift({"days": days, "files": names}) if names else None


def origin_of(value=None, env=None):
    """The run's origin: the argument, else NEXUS_TEST_ORIGIN, else `lane`; anything else is a ValueError."""
    env = os.environ if env is None else env
    return remote.validate_origin(value or env.get("NEXUS_TEST_ORIGIN") or "lane")


def payload(scope, origin="lane"):
    import yaml  # the repository's test and tooling dependency (requirements-dev.txt)
    job, = [d for d in yaml.safe_load_all(JOB_TEMPLATE.read_text()) if d]
    files = {name: (HERE / name).read_text() for name in remote.RUNNER_FILES}
    text = json.dumps({"job": job, "files": files, "scope": scope, "origin": remote.validate_origin(origin)})
    # Compressed: the whole command is one argument of at most 128 KiB, and a related selection names many classes.
    return base64.b64encode(zlib.compress(text.encode(), 9)).decode()


def host_code():
    """The host side's source without its comment-only lines: the whole command is one argument of at most 128 KiB."""
    source = (HERE / "hosta_test_run_remote.py").read_text()
    return "".join(line for line in source.splitlines(True) if not line.lstrip().startswith("#"))


def remote_command(name, commit, tree, deadline_s, data):
    code = host_code()
    return " ".join(shlex.quote(p) for p in ("python3", "-I", "-c", code, name, commit, tree, str(deadline_s), data))


TIME_KEYS = ("queued_s", "host_s", "taken_over_s")


def parse_result(lines, name, commit, tree):
    """The host's one RESULT line, checked; ERROR when it is missing, duplicated or does not fit this run."""
    results = [line[len("RESULT "):] for line in lines if line.startswith("RESULT ")]
    if len(results) != 1:
        return {"status": "ERROR", "reason": "no_host_result"}
    try:
        result = json.loads(results[0])
        if not isinstance(result, dict) or (result.get("run"), result.get("commit"), result.get("tree")) != (name, commit, tree):
            raise ValueError("result does not belong to this run")
        status = result.get("status")
        if status not in EXIT or not isinstance(result.get("reason"), str) or not remote.REASON.fullmatch(result["reason"]):
            raise ValueError("status")
        if "summary" in result:
            summary = remote.validate_summary(result["summary"])
            if summary["status"] != status:
                raise ValueError("status contradicts the summary")
        elif status in ("PASS", "FAIL", "IMAGE_STALE"):
            raise ValueError("a test verdict needs its summary")
        for key in TIME_KEYS:
            if key in result and (type(result[key]) is not int or result[key] < 0):
                raise ValueError(key)
        extra = set(result) - {"status", "reason", "summary", "run", "commit", "tree", *TIME_KEYS}
        if extra:
            raise ValueError("unknown keys")
        return result
    except (ValueError, TypeError):
        return {"status": "ERROR", "reason": "invalid_host_result"}


def delete_job(host, name):
    """Best effort, bounded: the host side normally deletes its own Job; this covers a session that died first."""
    if not remote.RUN.fullmatch(name):
        return
    command = ("export KUBECONFIG=$HOME/.kube/config; kubectl -n %s delete job %s --ignore-not-found --wait=false"
               % (remote.NAMESPACE, name))
    try:
        subprocess.run(["ssh", *SSH_OPTIONS, host, command], stdin=subprocess.DEVNULL, capture_output=True,
                       timeout=CLEANUP_TIMEOUT_S)
    except (subprocess.SubprocessError, OSError):
        pass


def stop_process(process):
    if process and process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            process.wait()


class _SignalsHeld:
    """A second signal must not cut a cleanup short; the caller's handlers come back afterwards. Only the main thread
    may touch signal handlers: a shard's session thread cleans up without them (the main thread holds them)."""

    def __enter__(self):
        self.previous = {}
        if threading.current_thread() is threading.main_thread():
            self.previous = {sig: signal.signal(sig, signal.SIG_IGN)
                             for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
        return self

    def __exit__(self, *exc):
        for sig, handler in self.previous.items():
            signal.signal(sig, handler)
        return False


def session(repo, commit, tree, scope, timeout_s, host, cancel=None, clock=time.monotonic, origin="lane"):
    """One Job on HOST-A for one scope: streams the candidate, waits for the host's RESULT line, cleans up. Returns the
    result dict (never writes it). `cancel` (a threading.Event) ends the wait early as `interrupted`."""
    name = "ui2-test-run-" + uuid.uuid4().hex[:12]
    ref = "refs/test-run/%s-%s" % (name, commit)
    started = clock()
    limit = RunLimit(name, timeout_s, started)
    bundle = ssh = None
    lines, abnormal = [], True
    if git(repo, "update-ref", ref, commit).returncode:
        raise ValueError("ref")
    try:
        bundle = subprocess.Popen(["git", "-C", str(repo), "bundle", "create", "-", ref], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, start_new_session=True)
        command = remote_command(name, commit, tree, timeout_s - HOST_MARGIN_S, payload(scope, origin))
        ssh = subprocess.Popen(["ssh", *SSH_OPTIONS, host, command], stdin=bundle.stdout, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, start_new_session=True)
        bundle.stdout.close()
        lines_queue = queue.Queue()

        def reader():
            for raw in ssh.stdout:
                lines_queue.put(raw.decode("utf-8", "replace").rstrip("\n"))
            lines_queue.put(None)
        threading.Thread(target=reader, daemon=True).start()
        tell("[hosta-test] %s: sending the candidate to HOST-A; its time limit of %d s starts with its Job" % (name, timeout_s))
        while True:
            now = clock()
            left = limit.left(now)
            if left <= 0:
                result = {"status": "TIMEOUT", "reason": limit.reason()}
                break
            notice = limit.notice(now)
            if notice:
                tell(notice)
            if cancel is not None and cancel.is_set():
                result = {"status": "ERROR", "reason": "interrupted"}
                break
            try:
                line = lines_queue.get(timeout=min(left, 1.0))
            except queue.Empty:
                continue
            if line is None:
                ssh.wait(timeout=30)
                result = parse_result(lines, name, commit, tree)
                abnormal = result.get("reason") in ("no_host_result", "invalid_host_result")
                break
            if not limit.host_line(line, clock()) and line != "." and len(lines) < 100:
                lines.append(line[:200_000])
    finally:
        with _SignalsHeld():
            stop_process(ssh)
            stop_process(bundle)
            git(repo, "update-ref", "-d", ref)
            if abnormal:
                delete_job(host, name)
    result.setdefault("run", name)
    result.setdefault("commit", commit)
    result.setdefault("tree", tree)
    result["wall_s"] = round(clock() - started)
    return result


def candidate_modules(repo, commit):
    """The candidate's Gradle modules (ui2/<module>/build.gradle.kts at <commit>), for splitting a full run."""
    listed = git(repo, "ls-tree", "-r", "--name-only", commit, "--", "ui2")
    if listed.returncode:
        return []
    return sorted({p.split("/")[1] for p in listed.stdout.splitlines()
                   if re.fullmatch(r"ui2/[a-z0-9-]+/build\.gradle\.kts", p)})


# A test method annotation at the start of a line. A class that only inherits its tests is not named here: it runs in the
# part that takes the rest.
TEST_ANNOTATION = r"^[[:space:]]*@(Test|ParameterizedTest|RepeatedTest|TestFactory|TestTemplate)([^A-Za-z]|$)"
INTEGRATION_SOURCES = "ui2/integration-tests/src/test/java/"


def candidate_integration_classes(repo, commit):
    """The candidate's integration test classes (qualified names): the sources under INTEGRATION_SOURCES at <commit> that
    hold a test annotation, abstract classes left out. [] when Git cannot answer (the phase then stays one unit)."""
    def listed(pattern):
        found = git(repo, "grep", "-l", "-E", "-e", pattern, commit, "--", INTEGRATION_SOURCES)
        if found.returncode not in (0, 1):
            raise ValueError("git grep")
        return {line.split(":", 1)[1] for line in found.stdout.splitlines() if line.endswith(".java")}
    try:
        files = listed(TEST_ANNOTATION)
        abstract = listed(r"^(public[[:space:]]+)?abstract[[:space:]]+(static[[:space:]]+)?class[[:space:]]")
    except (ValueError, subprocess.SubprocessError, OSError):
        return []
    names = [p[len(INTEGRATION_SOURCES):-len(".java")].replace("/", ".") for p in sorted(files - abstract)]
    return [n for n in names if remote.INTEGRATION_TEST_CLASS.fullmatch(n)]


def shard_quota(origin="lane", quota=None):
    """The quota a run of this origin is planned for: the namespace quota, with `pods` cut to the lane pod maximum for a
    lane or harness run (the host side holds them to it anyway; planning for it avoids a shard that only waits)."""
    quota = dict(test_shards.load_quota() if quota is None else quota)
    if origin != "pretest" and "pods" in quota:
        quota["pods"] = str(min(int(quota["pods"]), remote.lane_pod_max()))
    return quota


def shard_plan(repo, commit, scope, env=None, origin="lane"):
    """The shard plan of this run (test_shards.py), or the one-Job plan when the settings, the durations or the quota
    files cannot be read: sharding is a speed-up, never a reason for a run to fail."""
    try:
        conf = test_shards.settings(env)
        classes = candidate_integration_classes(repo, commit) \
            if scope["integration"] and not scope.get(remote.INTEGRATION_TESTS_KEY) else []
        class_seconds, overhead_s = test_shards.load_integration(conf["durations"])
        return test_shards.plan(scope, candidate_modules(repo, commit), test_shards.load_durations(conf["durations"]),
                                conf["default_s"], conf["shards"], shard_quota(origin),
                                test_shards.load_pod_max(), test_shards.load_template(), conf["vitest_pod"],
                                classes=classes, class_seconds=class_seconds, overhead_s=overhead_s, parts=conf["parts"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        return {"shards": [scope], "java_pods": 1, "vitest_pod": False, "loads": [],
                "why": "one Job: no shard plan (%s)" % str(error)[:80]}


# Which shard decides a run that cannot pass: the host cannot run this tree (exit 3) before a runner error (exit 2).
_STOP_RANK = {"NOT_CONFIGURED": 2, "IMAGE_STALE": 2, "ERROR": 1, "TIMEOUT": 1}


def merge_results(results, commit, tree):
    """One result from the shards' results, in the one-Job contract (status, reason, summary, queued_s, host_s, run,
    commit, tree). A shard without a test verdict (NOT_CONFIGURED, IMAGE_STALE, ERROR, TIMEOUT) decides the run, with
    its own summary when it has one; a shard cancelled because another one stopped first ("interrupted") never hides
    that one's reason. Otherwise every shard has a PASS/FAIL summary and they merge (test_shards.merge_summaries):
    counts summed, the worst phase status, failed names kept."""
    merged = {"run": results[0].get("run", ""), "commit": commit, "tree": tree}
    stopped = [r for r in results if r.get("status") not in ("PASS", "FAIL")]
    if stopped:
        real = [r for r in stopped if r.get("reason") != "interrupted"] or stopped
        worst = max(real, key=lambda r: _STOP_RANK.get(r.get("status"), 1))
        merged.update(status=worst.get("status") if worst.get("status") in EXIT else "ERROR",
                      reason=worst.get("reason") or "runner")
        if isinstance(worst.get("summary"), dict):
            merged["summary"] = worst["summary"]
    else:
        summary = test_shards.merge_summaries([r["summary"] for r in results])
        merged.update(status=summary["status"], reason=summary["reason"], summary=summary)
    for key in TIME_KEYS:
        values = [r[key] for r in results if type(r.get(key)) is int and not r.get("taken_over")]
        if values:
            merged[key] = max(values)
    return merged


def verify_parts(result, plan):
    """A split integration phase must report every class the plan named: a PASS that lacks one is an ERROR
    (`class_missing`), never a silent gap. Adds `integration_parts` (parts and class counts) to the result."""
    planned = set(plan["integration_classes"])
    phases = (result.get("summary") or {}).get("phases") or []
    phase = next((p for p in phases if p["name"] == "integration"), None)
    reported = set((phase or {}).get("classes") or {})
    missing = planned - reported
    result["integration_parts"] = {"parts": plan["integration_parts"], "planned_classes": len(planned),
                                   "reported_classes": len(reported), "missing": sorted(missing)[:test_shards.MAX_FAILED]}
    if result["status"] == "PASS" and missing:
        result.update(status="ERROR", reason="class_missing")
        result["summary"]["status"] = "ERROR"
        if phase:
            phase.update(status="ERROR", reason="class_missing")
            phase.pop("flaky", None)


def _shard_report(result, scope):
    """What the caller may keep per shard: names, scope, status and timings; never more than the summary carries."""
    part = scope.get(remote.INTEGRATION_PART_KEY)
    if part:          # the report keeps how many classes the part names, not the names
        scope = dict(scope, integration_part={"mode": part["mode"], "classes": len(part["classes"])})
    report = {"run": result.get("run", ""), "scope": scope, "status": result.get("status"),
              "reason": result.get("reason"), "wall_s": result.get("wall_s")}
    for key in (*TIME_KEYS, "taken_over"):
        if key in result:
            report[key] = result[key]
    if isinstance(result.get("summary"), dict):
        report["phases"] = [{"name": p["name"], "status": p["status"], "duration_s": p["duration_s"],
                             "tests": p["tests"]} for p in result["summary"]["phases"]]
    return report


def run_shards(repo, commit, tree, shards, timeout_s, host, clock=time.monotonic, runner=None, origin="lane",
               passed=None):
    """The shards side by side, one session each; returns (merged result, per-shard reports). A shard that ends without
    a test verdict (ERROR, TIMEOUT, NOT_CONFIGURED, IMAGE_STALE) cancels the others: the run cannot pass any more.
    HUP/INT/TERM (Stop in the main thread) cancels every shard and waits for their cleanups before it propagates.
    With `passed` (PassedShards) a shard that passed in an earlier try is not run again."""
    runner = runner or session
    if origin != "lane":
        runner = functools.partial(runner, origin=origin)
    cancel = threading.Event()
    results = [passed.find(scope) if passed else None for scope in shards]
    for result in filter(None, results):
        tell("[hosta-test] %s passed before for this tree: its result is taken over" % result["run"])

    def work(index, scope):
        try:
            results[index] = runner(repo, commit, tree, scope, timeout_s, host, cancel=cancel, clock=clock)
        except Exception:  # noqa: BLE001 -- a shard's own failure is an ERROR of the run, never an unhandled thread
            results[index] = {"status": "ERROR", "reason": "runner"}
        if results[index].get("status") not in ("PASS", "FAIL"):
            cancel.set()
        elif passed:
            passed.add(scope, results[index])
    threads = [threading.Thread(target=work, args=(i, s), daemon=True) for i, s in enumerate(shards) if results[i] is None]
    for thread in threads:
        thread.start()
    try:
        for thread in threads:
            while thread.is_alive():
                thread.join(0.2)
    except Stop:
        cancel.set()
        with _SignalsHeld():
            for thread in threads:
                thread.join(CLEANUP_TIMEOUT_S + 30)
        raise
    return merge_results(results, commit, tree), [_shard_report(r, s) for r, s in zip(results, shards)]


def run(repo, commit, scope, timeout_s, host, out=sys.stdout, clock=time.monotonic, plan=None, origin="lane",
        passed_shards=None):
    tree = git(repo, "rev-parse", commit + "^{tree}").stdout.strip()
    if not remote.SHA.fullmatch(tree):
        raise ValueError("tree")
    started = clock()
    plan = plan or shard_plan(repo, commit, scope, origin=origin)
    if len(plan["shards"]) <= 1:
        result = session(repo, commit, tree, scope, timeout_s, host, clock=clock, origin=origin)
    else:
        result, reports = run_shards(repo, commit, tree, plan["shards"], timeout_s, host, clock=clock, origin=origin,
                                     passed=PassedShards(passed_shards, tree) if passed_shards else None)
        result["shards"] = reports
        if plan.get("integration_classes"):
            verify_parts(result, plan)
    result["shard_plan"] = {"java_pods": plan["java_pods"], "vitest_pod": plan["vitest_pod"], "why": plan["why"]}
    result["scope"] = scope
    result["origin"] = origin
    result["wall_s"] = round(clock() - started)
    out.write(json.dumps(result, sort_keys=True) + "\n")
    out.flush()
    return EXIT[result["status"]]


# The lane rules' name of the architecture task, read as the name this tool runs.
TASK_ALIASES = {":architecture-tests:architectureTest": ":architecture-tests:test"}


def canonical_tasks(tasks, test_classes):
    """(tasks, test_classes) with every alias replaced by its task, said in one line; a task then named twice is one."""
    used = sorted({n for n in [*tasks, *(e.partition("=")[0] for e in test_classes)] if n in TASK_ALIASES})
    if not used:
        return tasks, test_classes
    tell("[hosta-test] " + ", ".join("%s is read as %s" % (n, TASK_ALIASES[n]) for n in used))
    classes = []
    for entry in test_classes:
        task, sep, name = entry.partition("=")
        classes.append(TASK_ALIASES.get(task, task) + sep + name)
    return list(dict.fromkeys(TASK_ALIASES.get(t, t) for t in tasks)), classes


def unknown_task_note(repo, commit, tasks, compile_tasks):
    """Plain words for a --tasks or --compile name this tool does not take; "" when every name has an allowed form."""
    bad_test = [t for t in tasks if not remote.TASK.fullmatch(t) or t == ":integration-tests:test"]
    bad_compile = [t for t in compile_tasks if not remote.COMPILE_TASK.fullmatch(t)]
    if not bad_test and not bad_compile:
        return ""
    modules = candidate_modules(repo, commit) or ["<module>"]
    notes = []
    if bad_test:
        allowed = [":%s:test" % m for m in modules if m != "integration-tests"] + sorted(TASK_ALIASES)
        notes.append("task name not understood: %s. Allowed names: %s. Integration tests run with --integration or "
                     "--integration-tests." % (", ".join(bad_test), ", ".join(allowed)))
    if bad_compile:
        notes.append("compile task name not understood: %s. Allowed names: %s."
                     % (", ".join(bad_compile), ", ".join(":%s:testClasses" % m for m in modules)))
    return " ".join(notes)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", type=Path, required=True, help="the lane worktree")
    parser.add_argument("--commit", default="HEAD")
    parser.add_argument("--base", default="origin/main", help="base for the pretest_scope.py diff")
    parser.add_argument("--java", choices=("scoped", "full", "none"), default="scoped")
    parser.add_argument("--tasks", default="", help="comma-separated Gradle test tasks (:<module>:test) for a scoped run, "
                        "instead of the pretest_scope.py ones")
    parser.add_argument("--integration", action="store_true", help="run :integration-tests:test (PostgreSQL 16)")
    parser.add_argument("--integration-tests", default="", help="comma-separated qualified integration test classes: run "
                        "only these in the integration phase (implies --integration)")
    parser.add_argument("--vitest", action="store_true", help="run vitest even when the scope has no frontend change")
    parser.add_argument("--tsc", action="store_true", help="run the frontend type check (tsc --noEmit -p .)")
    parser.add_argument("--pytest", action="store_true", help="run the Python tooling regression (live_tooling_regression)")
    parser.add_argument("--pytest-targets", default="", help="comma-separated tools/test files for a bounded HOST-A pytest diagnostic")
    parser.add_argument("--governance", action="store_true", help="run the project-state, budget and cold-start tests")
    parser.add_argument("--compile", default="", help="comma-separated compile-only tasks (:<module>:testClasses)")
    parser.add_argument("--test-classes", default="", help="comma-separated :<module>:test=qualified.Class: that task runs "
                        "only its named classes")
    parser.add_argument("--vitest-files", default="", help="comma-separated ui2/frontend vitest files: only these run")
    parser.add_argument("--vitest-related", default="", help="comma-separated ui2/frontend files: `vitest related` runs the "
                        "tests that import one of them (implies --vitest)")
    parser.add_argument("--build", action="store_true", help="run the frontend production build (npm run build) as a phase")
    parser.add_argument("--time-shift", default="", help="comma-separated ui2/frontend vitest files to run once more with "
                        "the clock shifted (phase time_shift)")
    parser.add_argument("--time-shift-days", type=int, default=30, help="days the time_shift phase moves the clock ahead")
    parser.add_argument("--timeout", type=int, default=2700,
                        help="bound of the run in seconds (300..3600), counted from the creation of its Job")
    parser.add_argument("--passed-shards", type=Path, help="file that keeps passed shards: one that passed for the same tree "
                        "and scope is not run again")
    parser.add_argument("--origin", choices=remote.ORIGINS, default=None,
                        help="who asked: lane (default; NEXUS_TEST_ORIGIN), harness, or pretest (the ship pretest: higher "
                        "PriorityClass, may use every pod of the quota)")
    args = parser.parse_args(argv)

    def fail(reason, code=2, detail=""):
        print(json.dumps({"status": "ERROR" if code == 2 else "NOT_CONFIGURED", "reason": reason,
                          **({"detail": detail} if detail else {})}))
        return code

    if not MIN_TIMEOUT_S <= args.timeout <= MAX_TIMEOUT_S:
        return fail("bad_timeout")
    commit = git(args.repo, "rev-parse", "--verify", args.commit + "^{commit}").stdout.strip()
    if not remote.SHA.fullmatch(commit):
        return fail("bad_commit")
    tasks, test_classes = canonical_tasks([t for t in args.tasks.split(",") if t],
                                          [x for x in args.test_classes.split(",") if x])
    compile_tasks = [x for x in args.compile.split(",") if x]
    try:
        scope, _ = build_scope(args.repo, args.base, args.java, args.integration, args.vitest,
                               tasks=tasks, tsc=args.tsc, pytest_phase=args.pytest,
                               governance=args.governance, build=args.build,
                               time_shift=time_shift_of(args.time_shift, args.time_shift_days),
                               pytest_targets=[x for x in args.pytest_targets.split(",") if x],
                               integration_tests=[x for x in args.integration_tests.split(",") if x],
                               compile_tasks=compile_tasks,
                               test_classes=test_classes,
                               vitest_files=[x for x in args.vitest_files.split(",") if x],
                               vitest_related=[x for x in args.vitest_related.split(",") if x])
    except ValueError:
        note = unknown_task_note(args.repo, commit, tasks, compile_tasks)
        if note:
            tell("[hosta-test] " + note)
        return fail("empty_scope", detail=note)
    try:
        origin = origin_of(args.origin)
    except ValueError:
        return fail("bad_origin")
    host = host_name()
    if not host:
        return fail("no_host", 3)

    def stop(signum, frame):
        raise Stop(128 + signum)
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stop)
    try:
        return run(args.repo, commit, scope, args.timeout, host, origin=origin, passed_shards=args.passed_shards)
    except Stop as stopped:
        print(json.dumps({"status": "ERROR", "reason": "interrupted"}))
        return stopped.code
    except (OSError, ValueError, subprocess.SubprocessError):
        return fail("runner")


if __name__ == "__main__":
    sys.exit(main())
