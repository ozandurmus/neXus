"""Host side of tools/delivery/hosta_test_run.py (docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md, DRAFT).

Sent as the ssh command text (`python3 -I -c <this file>`) from the Mac's checkout -- never installed on HOST-A and never
taken from the candidate, exactly as tools/security/security_pregate_remote.sh. The Mac imports this module only for
validate_summary/render_job, so both sides judge a summary with one rule.

  argv: <run name> <commit> <tree> <deadline seconds> <payload: base64 JSON {job, files, scope}>
  stdin: a Git bundle carrying refs/test-run/... for <commit>

Drains the whole bundle first, checks the candidate out in a private temp directory and verifies <commit> has <tree>,
creates one Job in namespace ui2-test from the Mac's template (deploy/ui2-test/40-test-run-job.yaml) and the recorded
test-runner image (~/.config/nexus/test-runner-image), copies the candidate's whole committed tree
plus the Mac's runner files into the pod, waits, and reads back the pod's one TESTRUN_SUMMARY line. Prints heartbeat
lines (".") while it waits, then exactly one line: RESULT {json}. The Job and the temp directory are deleted on every
path out: done, error, deadline, HUP/INT/TERM, or the ssh session closing (a heartbeat write fails).

Waiting and the time limit. While a Job cannot be created yet, every look prints `WAIT <place> <seconds waited>` (place 0:
outside the order) and the creation prints `STARTED`. The run's deadline is counted from the creation of the Job; the
wait has its own bound, QUEUE_WAIT_MAX_S, and ends as `queue_timeout`. A lane or harness run that is cut while it still
waits keeps its place for TICKET_KEEP_S: the next call for the same origin, tree and scope takes it over (waiting_ticket).
Waiting runs start in the order they began to wait, except that a short lane run goes before harness runs that have waited
less than HARNESS_OVERTAKE_MAX_S (PO 2026-12-25).

Lane test images (ship failure class 41). When the candidate's own dependency files differ from the recorded image (the pod
answers IMAGE_STALE), the host side keys the candidate's dependency fingerprint (the same file set and text as
test_runner_pod.sh --fingerprint), looks the key up in ~/.config/nexus/lane-test-images, and otherwise builds one image for
that key on HOST-A (hosta_test_runner_image.py lane-build, the deployed checkout's copy; one build per key at a time, the
other shards wait on a lock and then reuse it) inside the run's own deadline, then runs the same Job again from it. Never
the recorded image of main. A build that is impossible or fails answers IMAGE_STALE with a lane_image_* reason (the caller
falls back to the Mac, as before) and the reason is logged beside the cache.
"""
import base64
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

NAMESPACE = "ui2-test"
RUN = re.compile(r"ui2-test-run-[a-f0-9]{12}")
SHA = re.compile(r"[0-9a-f]{40}")
IMAGE = re.compile(r"registry\.kube-system\.svc\.cluster\.local/nexus-ui2-test-runner(?:-lane)?@sha256:[a-f0-9]{64}")
LANE_IMAGE = re.compile(r"registry\.kube-system\.svc\.cluster\.local/nexus-ui2-test-runner-lane@sha256:[a-f0-9]{64}")
TASK = re.compile(r":[a-z0-9-]+:test")
IMAGE_RECORD = Path.home() / ".config" / "nexus" / "test-runner-image"
RUNNER_FILES = ("test_runner_pod.sh", "TestRunSummary.java")
# Lane test images (ship failure class 41).
LANE_ROOT = Path.home() / ".config" / "nexus" / "lane-test-images"
LANE_IMAGE_TOOL = "/opt/nexus/tools/delivery/hosta_test_runner_image.py"
# The same bound the deploy hook gives the main image rebuild (hosta_deploy.sh NEXUS_TEST_RUNNER_IMAGE_TIMEOUT_S, 1200 s);
# a build never takes the time the tests need: LANE_TEST_RESERVE_S of the run's deadline always stays for them.
LANE_BUILD_MAX_S = 1200
LANE_TEST_RESERVE_S = 900
LANE_MIN_BUILD_S = 300
LANE_FAILURE_WINDOW_S = 600
LANE_CACHE_KEEP = 8
LANE_BUILDER_LOG = "lane-image-builder.log"
LANE_BUILDER_LOG_MAX_BYTES = 65536
# The files test_runner_pod.sh fingerprint() hashes, as the shell globs name them (a `*` never matches a leading dot).
DEPENDENCY_FILES = tuple(re.compile(p) for p in (
    r"ui2/(?!\.)[^/]*\.gradle\.kts", r"ui2/(?!\.)[^/]*/build\.gradle\.kts", r"ui2/(?!\.)[^/]*/gradle\.lockfile",
    r"ui2/settings-gradle\.lockfile", r"ui2/gradle\.properties", r"ui2/gradle/libs\.versions\.toml",
    r"ui2/gradle/verification-metadata\.xml", r"ui2/gradle/wrapper/gradle-wrapper\.properties",
    r"ui2/frontend/package\.json", r"ui2/frontend/package-lock\.json", r"requirements-dev\.txt"))
STATUSES = ("PASS", "FAIL", "ERROR", "IMAGE_STALE")
PHASES = ("java", "integration", "vitest", "tsc", "pytest", "governance", "build", "time_shift")
# Scope keys beyond the original four (java, tasks, integration, vitest): optional booleans, absent = off. `tsc` is the
# frontend type check, `pytest` the Python tooling regression, `governance` the project-state and budget tests (PO
# 2026-12-03: no heavy suite on the Mac). Each has its own env entry in the Job; the template need not list it.
OPTIONAL_FLAGS = {"tsc": "TEST_TSC", "pytest": "TEST_PYTEST", "governance": "TEST_GOVERNANCE", "build": "TEST_BUILD"}
# Class 53 (2026-12-11: no check of any kind on the Mac): `build` is the frontend production build (`npm run build`, the
# harness's frontend_build) as a phase of its own; `time_shift` ({"days": N, "files": ["tests/....test.tsx", ...]}) runs the
# lane's changed vitest files once more with the clock N days ahead (the harness's time_shift, ship failure class 1).
TIME_SHIFT_KEY = "time_shift"
PYTEST_TARGETS_KEY = "pytest_targets"
# The integration phase narrowed to named test classes (`--tests` each): the lane harness's integration_affected step.
INTEGRATION_TESTS_KEY = "integration_tests"
INTEGRATION_TEST_CLASS = re.compile(r"com\.securityexpert\.(?:[A-Za-z0-9_]+\.)*[A-Z][A-Za-z0-9_]*")
MAX_INTEGRATION_TESTS = 40
# One part of a split integration phase (test_shards.py): {"mode": "include"|"exclude", "classes": [...]} -- run only the
# named classes, or every class except them. Nested classes go with their outer class.
INTEGRATION_PART_KEY = "integration_part"
PART_ENV = ("TEST_INTEGRATION_PART_MODE", "TEST_INTEGRATION_PART_CLASSES")
# The ship's partial pretest: compile-only tasks, class filters of a test task, named vitest files.
COMPILE_KEY, TEST_FILTERS_KEY, VITEST_FILES_KEY = "compile", "test_filters", "vitest_files"
COMPILE_TASK = re.compile(r":[a-z0-9-]+:testClasses")
VITEST_FILE = re.compile(r"(?:tests|src/product-modules/[a-z0-9-]+/tests)/[A-Za-z0-9_./-]{1,200}\.test\.tsx?")
# A class filter: a qualified class, or its nested classes (`Foo$*`).
TEST_CLASS_FILTER = re.compile(INTEGRATION_TEST_CLASS.pattern + r"(?:\$\*)?")
# The daytime related selection (PO 2026-12-25): `vitest related` over changed files (related_scope.VITEST_ARG_RE).
VITEST_RELATED_KEY = "vitest_related"
VITEST_RELATED_FILE = re.compile(r"(?:src|tests|e2e)/[A-Za-z0-9_./@-]{1,200}\.(?:tsx?|jsx?|mjs|cjs|css|json|svg)")
MAX_TEST_CLASSES, MAX_VITEST_FILES = 1500, 800
TIME_SHIFT_ENV = ("TEST_TIME_SHIFT_DAYS", "TEST_TIME_SHIFT_FILES")
TIME_SHIFT_FILE = re.compile(r"tests/[A-Za-z0-9_./-]{1,200}\.test\.tsx?")
MAX_TIME_SHIFT_FILES, MAX_TIME_SHIFT_DAYS = 200, 366
PHASE_KEYS = {"name", "status", "reason", "exit_code", "duration_s", "tests", "failures", "errors", "skipped", "failed"}
# The one optional key: the java phase's test cases that failed once and passed on the pod's single re-run (never more than
# MAX_FLAKY per pod; a merged run may carry the sum of its shards).
FLAKY_KEY = "flaky"
# Where the integration phase's time went (TestRunSummary.java): seconds per test class, the seconds from the first class
# start to the last class end, and the seconds the fixture spent building databases (summed over forks). Only that phase.
TIMING_KEYS = {"classes", "window_s", "db_s"}
MAX_CLASSES = 2000
MAX_FLAKY = 40
REASON = re.compile(r"[a-z_]{1,40}")
FAILED_NAME = re.compile(r"[A-Za-z0-9 _.,:/>()#+$<-]{1,200}")
PULL_ERRORS = {"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull", "CreateContainerConfigError"}
MIN_DEADLINE_S, MAX_DEADLINE_S = 120, 3600
# The API server's answer when the namespace ResourceQuota has no room for one more Job (count/jobs.batch): several
# sharded runs at once can ask for more Jobs than the quota allows (docs/design/TEST_SPEED_2026_12_02.md). Such a Job
# waits for room, bounded by the run's deadline, instead of failing the run.
QUOTA_REFUSED = re.compile(rb"exceeded quota")
# Ship failure class 52 (2026-12-10): who a Job is for. The pretest of a ship runs at the higher PriorityClass and may use
# every pod of the namespace quota; lane and harness runs share LANE_POD_MAX of them, so a pretest never starves behind them.
ORIGINS = ("lane", "harness", "pretest")
ORIGIN_LABEL = "nexus-test/origin"
PRIORITY_CLASS = {"pretest": "ui2-test-ship"}  # every other origin keeps the template's class (ui2-test)
LANE_POD_MAX = 2
# Without a pretest, lane and harness runs may use the host's free room (PO 2026-12-24: as many pods as Overwatch does not
# notice): up to LANE_POD_BURST, a short run (short_run) one more, each only while host_has_room() says so. The median lane
# took 68 minutes, 80 % of it waiting for a test, two thirds of a test run's time waiting for one of two pods.
LANE_POD_BURST = 4
SHORT_RUN_EXTRA_PODS = 1
PRETEST_TOTAL_PODS = 4      # while a pretest runs: all test pods together, so a ship's tests keep their cores
ROOM_MEMORY_KB = 20 * 1024 * 1024   # a full run peaks near 7 GiB; the rest stays free for Overwatch
ROOM_SPACING_S = 90         # a pod shows in the load only after its source copy and Gradle start
LANE_GATE_LOCK = Path.home() / ".config" / "nexus" / "test-origin-gate.lock"
TICKET_STALE_S = 60         # a waiting run renews its ticket on every look; one not renewed this long has no session left
TICKET_KEEP_S = 600         # an abandoned ticket keeps its place this long for a new call of the same run, then is removed
# A harness run that has waited this long is no longer overtaken by a short lane run (waiting_ticket.order).
HARNESS_OVERTAKE_MAX_S = 20 * 60
# The bound of one call's wait for pods, all its Jobs together (answer `queue_timeout`). The run's own time limit starts
# only when its Job is created. The Mac session holds the same bound (hosta_test_run.py RunLimit), as does the harness step.
QUEUE_WAIT_MAX_S = 90 * 60
# The host's lines while a run goes on, read by the Mac session.
STARTED = "STARTED"
WAIT_LINE = re.compile(r"WAIT (\d{1,4}) (\d{1,7})")
PROC = Path("/proc")


class Cancelled(Exception):
    """HUP/INT/TERM or a closed session."""


# ---------------------------------------------------------------------------------------------------- pure helpers

def validate_scope(scope):
    """{java: none|scoped|full, tasks: [...], integration: bool, vitest: bool[, tsc|pytest|governance|build: bool][,
    time_shift: {days, files}]} -> the same, or ValueError."""
    required = {"java", "tasks", "integration", "vitest"}
    optional_keys = set(OPTIONAL_FLAGS) | {TIME_SHIFT_KEY, PYTEST_TARGETS_KEY, INTEGRATION_TESTS_KEY,
                                           COMPILE_KEY, TEST_FILTERS_KEY, VITEST_FILES_KEY, VITEST_RELATED_KEY,
                                           INTEGRATION_PART_KEY}
    if not isinstance(scope, dict) or not required <= set(scope) <= required | optional_keys:
        raise ValueError("scope keys")
    if INTEGRATION_TESTS_KEY in scope:
        classes = scope[INTEGRATION_TESTS_KEY]
        if not scope["integration"] or not isinstance(classes, list) or not classes or len(classes) > MAX_INTEGRATION_TESTS \
                or not all(isinstance(c, str) and INTEGRATION_TEST_CLASS.fullmatch(c) for c in classes):
            raise ValueError("integration tests")
    if INTEGRATION_PART_KEY in scope:
        part = scope[INTEGRATION_PART_KEY]
        if not scope["integration"] or INTEGRATION_TESTS_KEY in scope or not isinstance(part, dict) \
                or set(part) != {"mode", "classes"} or part["mode"] not in ("include", "exclude") \
                or not _named(part["classes"], INTEGRATION_TEST_CLASS, MAX_CLASSES):
            raise ValueError("integration part")
    if TIME_SHIFT_KEY in scope:
        validate_time_shift(scope[TIME_SHIFT_KEY])
    if PYTEST_TARGETS_KEY in scope:
        targets = scope[PYTEST_TARGETS_KEY]
        if not isinstance(targets, list) or not targets or len(targets) > 20 or not all(isinstance(t, str) and t.startswith("tools/tests/") and (t.endswith(".py") or ".py::test_" in t) for t in targets):
            raise ValueError("pytest targets")
    java, tasks = scope["java"], scope["tasks"]
    if java not in ("none", "scoped", "full") or not isinstance(tasks, list):
        raise ValueError("scope java")
    if not isinstance(scope["integration"], bool) or not isinstance(scope["vitest"], bool) \
            or not all(isinstance(scope[k], bool) for k in OPTIONAL_FLAGS if k in scope):
        raise ValueError("scope flags")
    if java == "scoped":
        if not tasks or len(tasks) > 40 or len(set(tasks)) != len(tasks):
            raise ValueError("scope tasks")
        for task in tasks:
            if not isinstance(task, str) or not TASK.fullmatch(task) or task == ":integration-tests:test":
                raise ValueError("scope task")
    elif tasks:
        raise ValueError("tasks only for a scoped run")
    validate_narrow(scope)
    if java == "none" and not scope["integration"] and not scope["vitest"] and not any(scope.get(k) for k in OPTIONAL_FLAGS) \
            and TIME_SHIFT_KEY not in scope:
        raise ValueError("empty scope")
    return scope


def _named(values, pattern, limit):
    return isinstance(values, list) and 0 < len(values) <= limit and len(set(values)) == len(values) \
        and all(isinstance(v, str) and pattern.fullmatch(v) and ".." not in v for v in values)


def validate_narrow(scope):
    """The narrow-run keys: compile tasks and class filters need a scoped java run, vitest files the vitest phase."""
    scoped = scope["java"] == "scoped"
    if COMPILE_KEY in scope and not (scoped and _named(scope[COMPILE_KEY], COMPILE_TASK, 40)):
        raise ValueError("compile tasks")
    if TEST_FILTERS_KEY in scope:
        filters = scope[TEST_FILTERS_KEY]
        if not (scoped and isinstance(filters, dict) and filters and set(filters) <= set(scope["tasks"])
                and all(_named(n, TEST_CLASS_FILTER, MAX_TEST_CLASSES) for n in filters.values())
                and sum(map(len, filters.values())) <= MAX_TEST_CLASSES):
            raise ValueError("test filters")
    if VITEST_FILES_KEY in scope and not (scope["vitest"] and _named(scope[VITEST_FILES_KEY], VITEST_FILE, MAX_VITEST_FILES)):
        raise ValueError("vitest files")
    if VITEST_RELATED_KEY in scope and not (scope["vitest"] and VITEST_FILES_KEY not in scope
                                            and _named(scope[VITEST_RELATED_KEY], VITEST_RELATED_FILE, MAX_VITEST_FILES)):
        raise ValueError("vitest related files")


def validate_time_shift(value):
    """{"days": 1..366, "files": [1..200 distinct ui2/frontend-relative vitest files]} -> the same, or ValueError."""
    if not isinstance(value, dict) or set(value) != {"days", "files"}:
        raise ValueError("time_shift keys")
    days, files = value["days"], value["files"]
    if type(days) is not int or not 1 <= days <= MAX_TIME_SHIFT_DAYS:
        raise ValueError("time_shift days")
    if not isinstance(files, list) or not 0 < len(files) <= MAX_TIME_SHIFT_FILES or len(set(files)) != len(files):
        raise ValueError("time_shift files")
    for name in files:
        if not isinstance(name, str) or not TIME_SHIFT_FILE.fullmatch(name) or ".." in name or "//" in name:
            raise ValueError("time_shift file")
    return value


def validate_summary(summary):
    """The pod's TESTRUN_SUMMARY object, checked key by key; returns it or raises ValueError."""
    if not isinstance(summary, dict) or set(summary) != {"status", "reason", "phases"}:
        raise ValueError("summary keys")
    if summary["status"] not in STATUSES or not isinstance(summary["reason"], str) \
            or not REASON.fullmatch(summary["reason"]) or not isinstance(summary["phases"], list):
        raise ValueError("summary fields")
    seen = set()
    worst = 0
    for phase in summary["phases"]:
        if not isinstance(phase, dict) or not PHASE_KEYS <= set(phase) <= PHASE_KEYS | {FLAKY_KEY} | TIMING_KEYS \
                or phase.get("name") not in PHASES \
                or phase["name"] in seen or phase["status"] not in ("PASS", "FAIL", "ERROR") \
                or not isinstance(phase["reason"], str) or not REASON.fullmatch(phase["reason"]):
            raise ValueError("phase fields")
        seen.add(phase["name"])
        for key in ("exit_code", "duration_s", "tests", "failures", "errors", "skipped"):
            value = phase[key]
            if type(value) is not int or not 0 <= value <= 10_000_000:
                raise ValueError("phase count")
        failed = phase["failed"]
        if not isinstance(failed, list) or len(failed) > 40 \
                or not all(isinstance(n, str) and FAILED_NAME.fullmatch(n) for n in failed):
            raise ValueError("phase failed names")
        if phase["status"] == "PASS" and (phase["failures"] or phase["errors"] or phase["exit_code"] or failed
                                          or not phase["tests"]):
            raise ValueError("phase PASS contradicts its counts")
        if TIMING_KEYS & set(phase):
            validate_timing(phase)
        if FLAKY_KEY in phase:
            flaky = phase[FLAKY_KEY]
            if phase["name"] != "java" or phase["status"] != "PASS" or not isinstance(flaky, list) \
                    or not 0 < len(flaky) <= MAX_FLAKY \
                    or not all(isinstance(n, str) and FAILED_NAME.fullmatch(n) for n in flaky):
                raise ValueError("phase flaky names")
        worst = max(worst, ("PASS", "FAIL", "ERROR").index(phase["status"]))
    if summary["status"] == "IMAGE_STALE":
        if summary["phases"]:
            raise ValueError("a stale image runs nothing")
    elif summary["phases"] and summary["status"] != ("PASS", "FAIL", "ERROR")[worst]:
        raise ValueError("summary status contradicts its phases")
    elif not summary["phases"] and summary["status"] != "ERROR":
        raise ValueError("no phase is never a pass")
    return summary


def validate_timing(phase):
    """The integration phase's timing keys: all of them, class names and whole seconds only."""
    classes = phase.get("classes")
    if phase["name"] != "integration" or not TIMING_KEYS <= set(phase) or not isinstance(classes, dict) \
            or not 0 < len(classes) <= MAX_CLASSES:
        raise ValueError("phase timing")
    if not all(INTEGRATION_TEST_CLASS.fullmatch(name) for name in classes) \
            or not all(type(v) is int and 0 <= v <= 10_000_000 for v in (*classes.values(), phase["window_s"], phase["db_s"])):
        raise ValueError("phase timing values")


def summary_from_logs(text):
    """Exactly one TESTRUN_SUMMARY line in the runner's log, validated; anything else is ValueError."""
    lines = re.findall(r"^TESTRUN_SUMMARY (\{.*\})$", text, re.M)
    if len(lines) != 1:
        raise ValueError("missing or duplicate summary")
    return validate_summary(json.loads(lines[0]))


def validate_origin(origin):
    if origin not in ORIGINS:
        raise ValueError("origin")
    return origin


def render_job(template, name, image, scope, deadline_s, origin="lane"):
    """The Job object for one run, from the template document (dict) of deploy/ui2-test/40-test-run-job.yaml. `origin`
    (lane | harness | pretest) is labelled on the Job and its pod; a pretest run also takes the higher PriorityClass."""
    if not RUN.fullmatch(name) or not IMAGE.fullmatch(image):
        raise ValueError("run name or image")
    validate_origin(origin)
    validate_scope(scope)
    deadline_s = int(deadline_s)
    if not MIN_DEADLINE_S <= deadline_s <= MAX_DEADLINE_S:
        raise ValueError("deadline")
    job = json.loads(json.dumps(template))
    if job.get("kind") != "Job" or job["metadata"].get("namespace") != NAMESPACE:
        raise ValueError("template")
    job["metadata"]["name"] = name
    job["spec"]["activeDeadlineSeconds"] = deadline_s
    pod = job["spec"]["template"]
    pod["metadata"]["labels"]["nexus-test-run"] = name
    pod["metadata"]["labels"][ORIGIN_LABEL] = origin
    job["metadata"].setdefault("labels", {})[ORIGIN_LABEL] = origin
    spec = pod["spec"]
    if origin in PRIORITY_CLASS:
        spec["priorityClassName"] = PRIORITY_CLASS[origin]
    runner, = [c for c in spec["containers"] if c["name"] == "runner"]
    runner["image"] = image
    values = {"TEST_JAVA": scope["java"], "TEST_GRADLE_TASKS": " ".join(scope["tasks"]),
              "TEST_INTEGRATION": "1" if scope["integration"] else "0", "TEST_VITEST": "1" if scope["vitest"] else "0"}
    for entry in runner["env"]:
        if entry["name"] in values:
            entry["value"] = values.pop(entry["name"])
    if values:
        raise ValueError("template env")
    # The optional phases are always set explicitly (the template need not know them): never inherited from a template.
    optional = {env_name: "1" if scope.get(flag) else "0" for flag, env_name in OPTIONAL_FLAGS.items()}
    shift = scope.get(TIME_SHIFT_KEY) or {}
    optional.update(zip(TIME_SHIFT_ENV, (str(shift.get("days", 0)), " ".join(shift.get("files") or []))))
    optional["TEST_PYTEST_TARGETS"] = " ".join(scope.get(PYTEST_TARGETS_KEY) or [])
    optional["TEST_INTEGRATION_TESTS"] = " ".join(scope.get(INTEGRATION_TESTS_KEY) or [])
    part = scope.get(INTEGRATION_PART_KEY) or {}
    optional.update(zip(PART_ENV, (part.get("mode", ""), " ".join(part.get("classes") or []))))
    optional["TEST_COMPILE_TASKS"] = " ".join(scope.get(COMPILE_KEY) or [])
    optional["TEST_CLASS_FILTERS"] = " ".join("%s=%s" % (task, name)
                                              for task, names in (scope.get(TEST_FILTERS_KEY) or {}).items()
                                              for name in names)
    optional["TEST_VITEST_FILES"] = " ".join(scope.get(VITEST_FILES_KEY) or [])
    optional["TEST_VITEST_RELATED"] = " ".join(scope.get(VITEST_RELATED_KEY) or [])
    runner["env"] = [e for e in runner["env"] if e["name"] not in optional] + [
        {"name": name_, "value": value} for name_, value in optional.items()]
    if not scope["integration"]:
        # No database phase: no database containers, no password volume, no database env.
        spec["initContainers"] = []
        spec["volumes"] = [v for v in spec["volumes"]
                           if v["name"] not in ("test-db", "pg-data", "pg-socket", "pg-tmp", "pg-init")]
        runner["env"] = [e for e in runner["env"] if not e["name"].startswith("UI2_TEST_")]
        runner["volumeMounts"] = [m for m in runner["volumeMounts"] if m["name"] != "test-db"]
    return job


def runner_tar(files):
    """The Mac's runner files as a tar stream under .runner/ (fixed names, fixed modes)."""
    if set(files) != set(RUNNER_FILES):
        raise ValueError("runner files")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name in RUNNER_FILES:
            data = files[name].encode()
            info = tarfile.TarInfo(".runner/" + name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


# ------------------------------------------------------------------------------------ lane test images (class 41)

def stale_result(reason):
    """An IMAGE_STALE answer of the host side itself (no pod produced it): the caller runs the scope on the Mac."""
    return {"status": "IMAGE_STALE", "reason": reason,
            "summary": {"status": "IMAGE_STALE", "reason": reason, "phases": []}}


def fingerprint_text(files):
    """{path: bytes} -> the text test_runner_pod.sh --fingerprint prints for those files: `<sha256>  <path>` per file, in
    byte order of the path. The cache key below is its hash, and an image seeded from the same files carries this text."""
    return "".join("%s  %s\n" % (hashlib.sha256(files[path]).hexdigest(), path) for path in sorted(files))


def lane_key(text):
    """The cache key of a dependency fingerprint, or None when the tree has no dependency file (nothing to build)."""
    return hashlib.sha256(text.encode()).hexdigest() if text else None


def tree_dependency_files(repo, commit, run=subprocess.run):
    """{path: bytes} of the dependency files of <commit> as Git holds them. A symlink in the set, or any Git failure, is
    ValueError: nothing is then guessed about the tree."""
    git = ["git", "-C", repo]
    try:
        listed = run(git + ["ls-tree", "-r", "-z", "--full-tree", commit], capture_output=True, timeout=60, check=True).stdout
        files = {}
        for entry in listed.split(b"\0"):
            if not entry:
                continue
            meta, _, path = entry.partition(b"\t")
            mode, kind, sha = meta.decode().split(" ")
            path = path.decode()
            if kind != "blob" or not any(r.fullmatch(path) for r in DEPENDENCY_FILES):
                continue
            if mode not in ("100644", "100755"):
                raise ValueError("dependency file is not a regular file")
            files[path] = run(git + ["cat-file", "blob", sha], capture_output=True, timeout=60, check=True).stdout
        return files
    except (subprocess.SubprocessError, OSError, UnicodeDecodeError) as error:
        raise ValueError("dependency files unreadable") from error


def lane_cache_get(key, root):
    try:
        ref = (Path(root) / key).read_text().strip()
    except OSError:
        return None
    return ref if LANE_IMAGE.fullmatch(ref) else None


def lane_cache_put(key, ref, root, keep=LANE_CACHE_KEEP):
    """Record the image of a key (atomically) and forget the oldest entries beyond `keep`; the registry is not touched."""
    if not LANE_IMAGE.fullmatch(ref):
        raise ValueError("lane image reference")
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    temporary = root / (key + ".tmp")
    temporary.write_text(ref + "\n")
    temporary.replace(root / key)
    entries = sorted((e for e in root.iterdir() if re.fullmatch(r"[a-f0-9]{64}", e.name)),
                     key=lambda e: e.stat().st_mtime, reverse=True)
    for old in entries[keep:]:
        old.unlink(missing_ok=True)


def lane_cache_drop(key, root):
    (Path(root) / key).unlink(missing_ok=True)


def lane_log(root, key, commit, reason, now=time.time):
    """One line per decision that is not a plain success, beside the cache: the reason a lane fell back to the Mac."""
    try:
        Path(root).mkdir(parents=True, exist_ok=True)
        with open(Path(root) / "lane-image.log", "a", encoding="utf-8") as log:
            log.write("%s key=%s commit=%s %s\n" % (time.strftime("%FT%TZ", time.gmtime(now())), key[:12], commit[:12], reason))
    except OSError:
        pass


def lane_failed_recently(key, root, now=time.time):
    try:
        return now() - float((Path(root) / (key + ".failed")).read_text().strip()) < LANE_FAILURE_WINDOW_S
    except (OSError, ValueError):
        return False


def lane_mark_failed(key, root, now=time.time):
    try:
        Path(root).mkdir(parents=True, exist_ok=True)
        (Path(root) / (key + ".failed")).write_text("%d\n" % now())
    except OSError:
        pass


def lane_budget(deadline, now):
    """Seconds a build may take: the build bound, never more than leaves LANE_TEST_RESERVE_S of the run's deadline for the
    tests. Below LANE_MIN_BUILD_S there is no build at all."""
    left = min(LANE_BUILD_MAX_S, deadline - now - LANE_TEST_RESERVE_S)
    return left if left >= LANE_MIN_BUILD_S else 0


def lane_lock(key, root, until, state):
    """The exclusive lock of one key (one build at a time per key across every shard and run on the host), polled with
    heartbeats until `until`; the open descriptor, or None when `until` came first."""
    Path(root).mkdir(parents=True, exist_ok=True)
    descriptor = os.open(str(Path(root) / (key + ".lock")), os.O_CREAT | os.O_RDWR, 0o600)
    while True:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return descriptor
        except OSError:
            if time.monotonic() >= until:
                os.close(descriptor)
                return None
            heartbeat()
            wait(until, state["poll"])


def open_lane_builder_log(root=None, cap=LANE_BUILDER_LOG_MAX_BYTES):
    """The builder's stderr sink, beside lane-image.log: appended to, and started afresh once it has reached `cap` bytes."""
    root = Path(root or LANE_ROOT)
    root.mkdir(parents=True, exist_ok=True)
    path = root / LANE_BUILDER_LOG
    try:
        fresh = path.stat().st_size >= cap
    except OSError:
        fresh = False
    return open(path, "wb" if fresh else "ab")


def build_lane_image(key, commit, repo, limit_s, state):
    """(reference, None) or (None, reason): one `hosta_test_runner_image.py lane-build` of the deployed checkout, bounded by
    `limit_s` (the tool also holds its own bound a little shorter) and killed on any way out of here."""
    script = os.environ.get("NEXUS_TEST_RUNNER_IMAGE_SCRIPT") or LANE_IMAGE_TOOL
    if not os.path.isfile(script):
        return None, "lane_image_tool_missing"
    argv = ["python3", "-I", script, "lane-build", "--key", key, "--commit", commit, "--repo", repo,
            "--timeout", str(max(60, int(limit_s) - 30))]
    try:
        errors = open_lane_builder_log()
        errors.write(("%s key=%s commit=%s lane-build stderr follows\n"
                      % (time.strftime("%FT%TZ", time.gmtime()), key[:12], commit[:12])).encode())
        errors.flush()
    except OSError:
        errors = subprocess.DEVNULL  # an unwritable log directory never blocks the build itself
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors,
                                   start_new_session=True)
    except OSError:
        return None, "lane_image_tool_missing"
    finally:
        if errors is not subprocess.DEVNULL:
            errors.close()  # the child holds its own descriptor
    end = time.monotonic() + limit_s
    try:
        while process.poll() is None:
            if time.monotonic() >= end:
                return None, "lane_image_build_timeout"
            heartbeat()
            wait(end, state["poll"])
        lines = process.stdout.read().decode("utf-8", "replace").strip().splitlines()
        reference = lines[-1].strip() if lines else ""
        if process.returncode == 0 and LANE_IMAGE.fullmatch(reference):
            return reference, None
        return None, "lane_image_build_failed"
    finally:
        if process.poll() is None:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(process.pid, sig)
                except (ProcessLookupError, PermissionError):
                    break
                try:
                    process.wait(timeout=30)
                    break
                except subprocess.TimeoutExpired:
                    continue
        process.stdout.close()


def ensure_lane_image(key, commit, repo, deadline, state, root=None):
    """(reference, None) or (None, reason): the lane image of `key`, from the cache or built now. One build per key at a
    time: a shard that waited for the lock finds the winner's image in the cache; a build that failed lately is not
    repeated by every waiting shard (LANE_FAILURE_WINDOW_S)."""
    root = root or LANE_ROOT
    budget = lane_budget(deadline, time.monotonic())
    if not budget:
        return None, "lane_image_no_time"
    until = time.monotonic() + budget
    descriptor = lane_lock(key, root, until, state)
    if descriptor is None:
        return None, "lane_image_wait_timeout"
    try:
        cached = lane_cache_get(key, root)
        if cached:
            return cached, None
        if lane_failed_recently(key, root):
            return None, "lane_image_build_failed"
        left = until - time.monotonic()
        if left < LANE_MIN_BUILD_S:
            return None, "lane_image_no_time"
        builder = state.get("lane_build") or build_lane_image
        reference, reason = builder(key, commit, repo, left, state)
        if reference:
            lane_cache_put(key, reference, root)
            return reference, None
        lane_mark_failed(key, root)
        return None, reason or "lane_image_build_failed"
    finally:
        os.close(descriptor)


# ---------------------------------------------------------------------------------------------------- host side

def kubectl(*args, data=None, timeout=60):
    result = subprocess.run(["kubectl", "-n", NAMESPACE, *args], input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError("kubectl failed")
    return result.stdout


def say(line):
    """One line to the caller while the run goes on; a closed session ends the run."""
    try:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
    except (BrokenPipeError, OSError):
        raise Cancelled()


def heartbeat():
    say(".")


def emit(result):
    try:
        sys.stdout.write("RESULT " + json.dumps(result, sort_keys=True) + "\n")
        sys.stdout.flush()
    except (BrokenPipeError, OSError):
        pass


def wait(deadline, step):
    end = time.monotonic() + step
    while time.monotonic() < min(end, deadline):
        time.sleep(0.2)


def pod_state(name):
    """(pod name or None, 'running' | 'pending' | 'image_pull' | 'database' | 'preempted' | 'done')."""
    pods = json.loads(kubectl("get", "pods", "-l", "nexus-test-run=" + name, "-o", "json"))["items"]
    if not pods:
        return None, "pending"
    pod = pods[0]
    status = pod.get("status", {})
    if status.get("reason") in ("Evicted", "Preempting") or any(
            c.get("type") == "DisruptionTarget" and c.get("status") == "True" for c in status.get("conditions", [])):
        return pod["metadata"]["name"], "preempted"
    for container in status.get("containerStatuses", []) + status.get("initContainerStatuses", []):
        if container.get("state", {}).get("waiting", {}).get("reason") in PULL_ERRORS:
            return pod["metadata"]["name"], "image_pull"
    for container in status.get("initContainerStatuses", []):
        state = container.get("state", {})
        crashed = state.get("waiting", {}).get("reason") == "CrashLoopBackOff"
        failed = state.get("terminated", {}).get("exitCode", 0) != 0
        if crashed or failed:
            return pod["metadata"]["name"], "database"
    for container in status.get("containerStatuses", []):
        if container.get("name") == "runner":
            if "running" in container.get("state", {}):
                return pod["metadata"]["name"], "running"
            if "terminated" in container.get("state", {}):
                return pod["metadata"]["name"], "done"
    return pod["metadata"]["name"], "pending"


def settle_priority(job, template):
    """A pretest Job names the PriorityClass ui2-test-ship; the class is cluster-scoped and applied by the orchestrator, so on a
    host where it does not exist yet (the change ships before it is applied) the Job keeps the template's class instead of
    having its pod refused: a pretest at the lane class is slower, never lost."""
    spec = job["spec"]["template"]["spec"]
    fallback = template["spec"]["template"]["spec"].get("priorityClassName")
    wanted = spec.get("priorityClassName")
    if wanted and wanted != fallback:
        try:
            kubectl("get", "priorityclass", wanted, "-o", "name")
        except (RuntimeError, subprocess.SubprocessError, OSError):
            spec["priorityClassName"] = fallback
    return job


def lane_pod_max():
    """Pods lane and harness runs may hold together (NEXUS_TEST_LANE_PODS, 1..8; default LANE_POD_MAX)."""
    try:
        return max(1, min(8, int(os.environ.get("NEXUS_TEST_LANE_PODS", LANE_POD_MAX))))
    except ValueError:
        return LANE_POD_MAX


def count_unfinished(jobs, own=None):
    """How many of the Job objects (kubectl `items`) are still running or waiting: neither Complete nor Failed."""
    count = 0
    for job in jobs:
        if own and job.get("metadata", {}).get("name") == own:
            continue
        done = {c.get("type") for c in job.get("status", {}).get("conditions", []) or [] if c.get("status") == "True"}
        if not done & {"Complete", "Failed"}:
            count += 1
    return count


def short_run(scope):
    """True for a run of minutes: no full Java build, no whole integration suite, no vitest, no time shift."""
    return scope["java"] != "full" and not scope["vitest"] and TIME_SHIFT_KEY not in scope \
        and (not scope["integration"] or bool(scope.get(INTEGRATION_TESTS_KEY)))


def pretest_pods():
    """Unfinished pretest Jobs, or None when they cannot be read."""
    try:
        listed = json.loads(kubectl("get", "jobs", "-l", "app.kubernetes.io/component=test-run,%s=pretest" % ORIGIN_LABEL,
                                    "-o", "json"))
        return count_unfinished(listed.get("items", []))
    except (RuntimeError, ValueError, subprocess.SubprocessError, OSError):
        return None


def host_has_room():
    """Whether the host can carry one more test pod without Overwatch noticing: less load than cores, ROOM_MEMORY_KB
    available, and no pod added on this ground in the last ROOM_SPACING_S. Fail closed: what cannot be read is no room."""
    try:
        load = float((PROC / "loadavg").read_text().split()[0])
        available, = [int(line.split()[1]) for line in (PROC / "meminfo").read_text().splitlines()
                      if line.startswith("MemAvailable:")]
        added = room_marker()
        recent = added.exists() and time.time() - added.stat().st_mtime < ROOM_SPACING_S
    except (OSError, ValueError, IndexError):
        return False
    return load < (os.cpu_count() or 1) and available >= ROOM_MEMORY_KB and not recent


def room_marker():
    return LANE_GATE_LOCK.with_name("test-room-last-pod")


def ticket_key(origin, tree, scope):
    """What makes two calls the same run for the order of waiting: who asked, the tree and the exact scope."""
    return hashlib.sha256(json.dumps([origin, tree, scope], sort_keys=True).encode()).hexdigest()


class waiting_ticket:
    """The place of one lane or harness Job among those waiting for a pod: a file whose name starts with the time the wait
    began. Best effort: without the directory a run has no ticket and is not ordered.

    A run cut while it waits parks its ticket (moved to test-parked/, a directory of its own: a run of an older checkout,
    which knows nothing of parking, then never takes a parked ticket for a waiting run); a session that died without doing
    so leaves one that is no longer renewed. The waiting order is the order the waits began, with short lane runs ahead of
    young harness runs (order). Either abandoned kind holds nobody back, is taken over by the next call with the same
    `key` (take_over) and is removed after TICKET_KEEP_S. The file says the key, the seconds taken over from earlier calls,
    when this call began to wait, the run's origin and whether it is short (a ticket of an older checkout lacks the last
    two and is ordered by time only); its modification time is the last moment this call was waiting. A file that cannot be read is never
    taken over: the run then waits as any new one."""

    def __init__(self, name, key=None, origin=None, short=False):
        self.name, self.key = name, key
        self.origin, self.short = origin, short
        self.prior_s = 0  # the waiting time taken over from earlier calls of this run
        self.since = None
        self.path = LANE_GATE_LOCK.with_name("test-waiting") / ("%020d-%s" % (time.time_ns(), name))
        self.parked = LANE_GATE_LOCK.with_name("test-parked")

    @staticmethod
    def _listed(directory):
        try:
            return list(directory.iterdir())
        except OSError:
            return []

    def renew(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            now = time.time()
            if not self.path.exists():
                self.since = now if self.since is None else self.since
                self.path.write_text(self._content())
            os.utime(self.path, (now, now))
        except OSError:
            pass

    def _content(self):
        return json.dumps({"key": self.key, "prior_s": self.prior_s, "since": self.since,
                           "origin": self.origin, "short": self.short})

    def take_over(self):
        """Take the place of the oldest abandoned ticket of this run that is older than this one. The rename is atomic, so
        two calls can never both take over one ticket."""
        if not self.key:
            return
        for other in sorted(self._listed(self.parked) + self._listed(self.path.parent), key=lambda entry: entry.name):
            if other.name >= self.path.name:
                return
            try:
                info, now = other.stat(), time.time()
                age = now - info.st_mtime
                if age >= TICKET_KEEP_S or not (other.parent == self.parked or age >= TICKET_STALE_S):
                    continue
                data = json.loads(other.read_text())
                if data["key"] != self.key:
                    continue
                waited = max(0, int(data["prior_s"])) + max(0, int(info.st_mtime - data["since"]))
                mine = self.path.with_name("%s-%s" % (other.name.split("-", 1)[0], self.name))
                os.rename(other, mine)
            except (OSError, ValueError, KeyError, TypeError):
                continue  # gone, taken by another call, or unreadable
            self.drop()
            self.path, self.prior_s, self.since = mine, waited, now
            try:
                mine.write_text(self._content())
                os.utime(mine, (now, now))
            except OSError:
                pass
            return

    def ahead(self):
        """How many waiting runs start before this one (order). Expired tickets are removed on the way."""
        waiting = [self.path]
        for other in self._listed(self.parked) + self._listed(self.path.parent):
            try:
                age = time.time() - other.stat().st_mtime
                if age >= TICKET_KEEP_S:
                    other.unlink()
                elif other.parent != self.parked and other.name != self.path.name and age < TICKET_STALE_S:
                    waiting.append(other)
            except OSError:
                pass  # that run ended between the listing and the look
        return self.order(waiting).index(self.path)

    def order(self, tickets):
        """The tickets in the order their runs start: by the time the wait began, but every short lane run goes before
        the first harness run that has waited less than HARNESS_OVERTAKE_MAX_S, and so before all that follow that one."""
        line = sorted(tickets, key=lambda entry: entry.name)
        facts = [self._facts(entry) for entry in line]
        for start, (origin, _, waited) in enumerate(facts):
            if origin == "harness" and waited < HARNESS_OVERTAKE_MAX_S:
                rest = list(zip(line[start:], facts[start:]))
                rest.sort(key=lambda item: not (item[1][0] == "lane" and item[1][1]))  # stable: time among equals
                return line[:start] + [entry for entry, _ in rest]
        return line

    def _facts(self, ticket):
        """(origin, short, seconds waited) of a ticket; (None, False, 0) when it does not say (older checkout, unreadable,
        half written): such a run keeps its place by time."""
        if ticket == self.path:
            waited = self.prior_s + max(0, time.time() - self.since) if self.since is not None else self.prior_s
            return self.origin, self.short, waited
        try:
            data = json.loads(ticket.read_text())
            return data["origin"], data["short"] is True, data["prior_s"] + max(0, time.time() - data["since"])
        except (OSError, ValueError, KeyError, TypeError):
            return None, False, 0

    def first(self):
        """True when no waiting run starts before this one."""
        return self.ahead() == 0

    def park(self):
        """The run was cut while it waited: keep its place, holding nobody back."""
        try:
            now = time.time()
            self.parked.mkdir(parents=True, exist_ok=True)
            os.utime(self.path, (now, now))
            os.rename(self.path, self.parked / self.path.name)
        except OSError:
            pass

    def drop(self):
        try:
            self.path.unlink()
        except OSError:
            pass


def lane_slot_free(short, first=True):
    """Whether one more lane or harness Job may start now. The first lane_pod_max() always may; more only without a
    pretest and with room on the host. While a pretest runs, all test pods together stay at PRETEST_TOTAL_PODS. Only the
    run first in the waiting order (`first`) may take a place; the extra place of short runs is outside that order."""
    used, limit = lane_pods_in_use(), lane_pod_max()
    if not first and not (short and used >= max(limit, LANE_POD_BURST)):
        return False
    pretest = pretest_pods()
    if used < limit:
        return not pretest or used + pretest < PRETEST_TOTAL_PODS
    if pretest != 0 or used >= max(limit, LANE_POD_BURST) + (SHORT_RUN_EXTRA_PODS if short else 0) or not host_has_room():
        return False
    try:
        room_marker().touch()
    except OSError:
        return False
    return True


def lane_pods_in_use():
    """Unfinished test Jobs of a lane or harness origin. A Job without the origin label (made before class 52) counts as
    a lane's: the selector `!=pretest` matches an absent label too. Fail open: a count that cannot be read is 0, the
    namespace quota still bounds the run."""
    try:
        listed = json.loads(kubectl("get", "jobs", "-l", "app.kubernetes.io/component=test-run,%s!=pretest" % ORIGIN_LABEL,
                                    "-o", "json"))
        return count_unfinished(listed.get("items", []))
    except (RuntimeError, ValueError, subprocess.SubprocessError, OSError):
        return 0


class lane_gate:
    """Serializes the count and the create of lane/harness Jobs between the host-side sessions of one account, so two
    sessions cannot both pass the check for the last lane slot. Best effort: no lock file, no serialization."""

    def __enter__(self):
        self.handle = None
        try:
            LANE_GATE_LOCK.parent.mkdir(parents=True, exist_ok=True)
            self.handle = open(LANE_GATE_LOCK, "a")
            fcntl.flock(self.handle, fcntl.LOCK_EX)
        except OSError:
            if self.handle:
                self.handle.close()
            self.handle = None
        return self

    def __exit__(self, *exc):
        if self.handle:
            self.handle.close()  # closing releases the flock
        return False


def create_job(job, until, state, short=False, key=None):
    """Create the Job; while the namespace quota refuses it, say where the run stands and retry until `until`. True when
    created, False when `until` passed first. Any other refusal raises. A lane or harness Job (origin label not `pretest`)
    is also held back while lane_pod_max() such Jobs are unfinished, so the last pods of the quota stay free for the
    ship pretest (class 52); a pretest Job is never held back by that rule. Without a
    pretest it may also use the host's free room (lane_slot_free). Waiting lane and harness Jobs start in the order of
    waiting_ticket.order; a run cut while waiting, or out of waiting time, keeps its place under `key`."""
    data = json.dumps(job).encode()
    origin = job["metadata"].get("labels", {}).get(ORIGIN_LABEL)
    gated = origin != "pretest"
    ticket = waiting_ticket(job["metadata"]["name"], key, origin, short) if gated else None
    began, created = time.monotonic(), False
    try:
        while True:
            with lane_gate() if gated else contextlib.nullcontext():
                if ticket:
                    ticket.renew()
                    ticket.take_over()
                if not gated or lane_slot_free(short, ticket.first()):
                    result = subprocess.run(["kubectl", "-n", NAMESPACE, "create", "-f", "-"], input=data,
                                            capture_output=True, timeout=60)
                    if result.returncode == 0:
                        created = True
                        say("STARTED")
                        return True
                    if not QUOTA_REFUSED.search(result.stderr or b""):
                        raise RuntimeError("kubectl failed")
            if time.monotonic() >= until:
                if ticket:
                    ticket.park()
                return False
            waited = (ticket.prior_s if ticket else 0) + state.get("waited_s", 0) + time.monotonic() - began
            say("WAIT %d %d" % (ticket.ahead() + 1 if ticket else 0, waited))
            wait(until, state["poll"])
    except Cancelled:
        if ticket and not created:
            ticket.park()
        raise
    finally:
        if ticket:
            state["taken_over_s"] = state.get("taken_over_s", 0) + ticket.prior_s
            ticket.drop()  # nothing left to remove after park()


def job_conditions(name):
    job = json.loads(kubectl("get", "job", name, "-o", "json"))
    return {c["type"] for c in job.get("status", {}).get("conditions", []) if c.get("status") == "True"}


def execute(name, commit, repo, template, files, scope, image, started, deadline_s, state):
    """One Job from `image` for the candidate at `commit`, to its answer: the result dict of run(). state["deadline"] is
    counted here: `deadline_s` after the first Job's creation, moved on by the time a later Job of the same run waited."""
    job = settle_priority(render_job(template, name, image, scope, max(MIN_DEADLINE_S, int(deadline_s) - 30),
                                     state.get("origin", "lane")), template)
    state["job"] = name
    origin = state.get("origin", "lane")
    queue_from = time.monotonic()
    created = create_job(job, queue_from + max(0, QUEUE_WAIT_MAX_S - state.get("waited_s", 0)), state,
                         short_run(scope), ticket_key(origin, state.get("tree", ""), scope))
    waited = time.monotonic() - queue_from
    state["waited_s"] = state.get("waited_s", 0) + waited
    if not created:
        return {"status": "TIMEOUT", "reason": "queue_timeout", "queued_s": round(state["waited_s"]),
                "taken_over_s": state.get("taken_over_s", 0)}
    if state.get("counting"):
        state["deadline"] += waited
    else:
        state["deadline"], state["counting"] = time.monotonic() + int(deadline_s), True
    deadline = state["deadline"]
    pod = None
    while True:
        if time.monotonic() >= deadline:
            return {"status": "TIMEOUT", "reason": "pod_not_started"}
        pod, phase = pod_state(name)
        if phase == "running":
            break
        if phase in ("image_pull", "preempted", "database", "done"):
            return {"status": "ERROR", "reason": {"done": "runner_ended_early"}.get(phase, phase)}
        heartbeat()
        wait(deadline, state["poll"])
    queued_s = round(time.monotonic() - started)
    # Only the candidate's committed source crosses into the pod, plus the Mac's runner files. The WHOLE committed tree
    # (2026-12-02, ship failure class 24): tests read repository files outside ui2/ (docs/design checklists and
    # measurement records, deploy/ui2 hook SQL, docs/operations/sql), so a path list made 20 tests fail on HOST-A only.
    exec_in = ["exec", "-i", pod, "-c", "runner", "--"]
    with subprocess.Popen(["git", "-C", repo, "archive", commit], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as archive:
        copied = subprocess.run(["kubectl", "-n", NAMESPACE, *exec_in, "tar", "-xf", "-", "-C", "/workspace"],
                                stdin=archive.stdout, capture_output=True, timeout=max(1, deadline - time.monotonic()))
        archive.stdout.close()
        if archive.wait(timeout=60) != 0 or copied.returncode != 0:
            return {"status": "ERROR", "reason": "source_copy"}
    kubectl(*exec_in, "tar", "-xf", "-", "-C", "/workspace", data=runner_tar(files))
    kubectl(*exec_in, "touch", "/workspace/ready")
    while True:
        if time.monotonic() >= deadline:
            return {"status": "TIMEOUT", "reason": "deadline"}
        conditions = job_conditions(name)
        if conditions & {"Complete", "Failed"}:
            break
        _, phase = pod_state(name)
        if phase in ("preempted", "image_pull", "database"):
            return {"status": "ERROR", "reason": phase}
        heartbeat()
        wait(deadline, state["poll"])
    try:
        summary = summary_from_logs(kubectl("logs", pod, "-c", "runner").decode("utf-8", "replace"))
    except (ValueError, RuntimeError, subprocess.SubprocessError):
        _, phase = pod_state(name)
        return {"status": "ERROR", "reason": "preempted" if phase == "preempted" else "no_summary"}
    if summary["status"] == "PASS" and "Complete" not in conditions:
        return {"status": "ERROR", "reason": "summary_contradicts_job"}
    return {"status": summary["status"], "reason": summary["reason"], "summary": summary,
            "queued_s": queued_s, "host_s": round(time.monotonic() - started),
            "taken_over_s": state.get("taken_over_s", 0)}


def run(name, commit, tree, deadline_s, payload, stdin, state):
    if not RUN.fullmatch(name) or not SHA.fullmatch(commit) or not SHA.fullmatch(tree):
        raise ValueError("arguments")
    started = time.monotonic()
    state["tree"] = tree
    state["deadline"] = started + int(deadline_s)  # counted anew from the creation of the first Job (execute)
    work = state["work"] = tempfile.mkdtemp(prefix="nexus-test-run-")
    bundle = os.path.join(work, "c.bundle")
    # Drain the whole bundle before any answer: an early exit must never leave the sender writing into a closed pipe.
    with open(bundle, "wb") as out:
        shutil.copyfileobj(stdin, out)
    data = json.loads(zlib.decompress(base64.b64decode(payload, validate=True)))
    scope = validate_scope(data["scope"])
    state["origin"] = validate_origin(data.get("origin", "lane"))
    try:
        image = IMAGE_RECORD.read_text().splitlines()[0].strip()
    except (OSError, IndexError):
        return {"status": "NOT_CONFIGURED", "reason": "no_test_runner_image"}
    if not IMAGE.fullmatch(image):
        return {"status": "ERROR", "reason": "invalid_test_runner_image"}
    try:
        subprocess.run(["kubectl", "get", "namespace", NAMESPACE, "-o", "name"], capture_output=True, timeout=60,
                       check=True)
    except (subprocess.SubprocessError, OSError):
        return {"status": "NOT_CONFIGURED", "reason": "no_test_namespace"}
    repo = os.path.join(work, "repo")
    git = ["git", "-C", repo]
    try:
        subprocess.run(["git", "init", "-q", repo], capture_output=True, check=True, timeout=60)
        subprocess.run(git + ["fetch", "-q", "--no-write-fetch-head", bundle, "+refs/test-run/*:refs/test-run/*"],
                       capture_output=True, check=True, timeout=300)
        actual = subprocess.run(git + ["rev-parse", commit + "^{tree}"], capture_output=True, text=True, check=True,
                                timeout=60).stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return {"status": "ERROR", "reason": "source"}
    if actual != tree:
        return {"status": "ERROR", "reason": "tree_mismatch"}
    key = None
    try:
        key = lane_key(fingerprint_text(tree_dependency_files(repo, commit)))
    except ValueError:
        key = None  # nothing is guessed about a tree whose dependency files cannot be read: no lane image for it
    cached = lane_cache_get(key, LANE_ROOT) if key else None
    args = (name, commit, repo, data["job"], data["files"], scope)
    tail = (started, deadline_s, state)
    result = execute(*args, cached or image, *tail)
    if not key:
        return result
    if cached and result.get("status") == "IMAGE_STALE":
        # The cached image answers a fingerprint other than this tree's: it never serves this key again; no second build.
        lane_cache_drop(key, LANE_ROOT)
        lane_log(LANE_ROOT, key, commit, "lane_image_still_stale (cached)")
        return stale_result("lane_image_still_stale")
    if cached and result.get("reason") == "image_pull":
        lane_cache_drop(key, LANE_ROOT)  # the registry no longer has it: build once more below
    elif cached or result.get("status") != "IMAGE_STALE":
        return result
    reference, reason = ensure_lane_image(key, commit, repo, state["deadline"], state)
    if not reference:
        lane_log(LANE_ROOT, key, commit, reason)
        return stale_result(reason)
    drop_job(name)
    result = execute(*args, reference, *tail)
    if result.get("status") == "IMAGE_STALE" or result.get("reason") == "image_pull":
        lane_cache_drop(key, LANE_ROOT)
        reason = "lane_image_still_stale" if result.get("status") == "IMAGE_STALE" else "lane_image_unavailable"
        lane_log(LANE_ROOT, key, commit, reason)
        return stale_result(reason)
    return result


def drop_job(name):
    """Remove the Job of a run that must start again, and wait for it: its pod answers the same label."""
    kubectl("delete", "job", name, "--ignore-not-found", "--wait=true", "--cascade=foreground", timeout=180)


def cleanup(state):
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, signal.SIG_IGN)
    if state.get("job"):
        try:
            kubectl("delete", "job", state["job"], "--ignore-not-found", "--wait=false", "--cascade=background")
        except (RuntimeError, subprocess.SubprocessError, OSError):
            pass
    if state.get("work"):
        shutil.rmtree(state["work"], ignore_errors=True)


def main(argv):
    os.environ["KUBECONFIG"] = os.environ.get("NEXUS_TEST_KUBECONFIG", str(Path.home() / ".kube" / "config"))
    state = {"poll": float(os.environ.get("NEXUS_TEST_RUN_POLL_S", "5"))}

    def stop(signum, frame):
        raise Cancelled()
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stop)
    result = None
    try:
        if len(argv) != 5:
            raise ValueError("arguments")
        result = run(*argv, stdin=sys.stdin.buffer, state=state)
    except Cancelled:
        result = None
    except Exception:  # every other error is ERROR; raw details stay on the host
        result = {"status": "ERROR", "reason": "host_side"}
    finally:
        cleanup(state)
    if result is None:
        return 2
    if len(argv) == 5:
        result.update(run=argv[0], commit=argv[1], tree=argv[2])
    emit(result)
    return 0


if __name__ == "__main__":
    try:
        sys.stderr = open(os.devnull, "w")
    except OSError:
        pass
    sys.exit(main(sys.argv[1:]))
