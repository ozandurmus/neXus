#!/usr/bin/env python3
"""Shard plan for one HOST-A ui2-test run (docs/design/TEST_SPEED_2026_12_02.md; hosta_test_run.py uses it).

A run that has more than one unit of work (Java module test tasks, the integration phase, vitest) is split into several
Jobs that run side by side in the ui2-test namespace: the Java tasks and the integration phase are packed longest-first
into N Java pods by their measured duration, vitest gets a pod of its own. N is a setting, and the plan never asks for
more than the namespace quota (deploy/ui2-test/10-resource-quota.yaml) and the pod maximum of its LimitRange
(20-limit-range.yaml) allow for the pods of ONE run, counted conservatively (every container, init containers
included, summed). Pure functions only: no host, no cluster, no network.

Settings (environment, each with its default):
  NEXUS_TEST_SHARDS            Java pods asked for (default 3; 1 = one Java pod)
  NEXUS_TEST_VITEST_POD        1 = vitest in a pod of its own (default), 0 = vitest beside the Java phase as before
  NEXUS_TEST_SHARD_DURATIONS   measured seconds per task (default: test_shard_durations.json beside this file)
  NEXUS_TEST_SHARD_DEFAULT_S   weight of a task the durations file does not know (default 60)
  NEXUS_TEST_INTEGRATION_PARTS most parts of the integration phase (default 12: as many as the pods; 1 = one unit)
  NEXUS_TEST_SHARDS=1 with NEXUS_TEST_VITEST_POD=0 is exactly the former one-pod run.

The integration phase of a whole-suite run is split by test class when the candidate's classes are known and at least two
pods with a database fit: the Java tasks and the other phases are packed first, then the classes, longest first, onto the
least loaded pod (split_integration). One part runs "everything except the other parts' classes", so a class the plan does
not know still runs; hosta_test_run.py refuses a PASS in which a planned class has no report.

  test_shards.py measure <ui2-dir>                       per-module test wall time from the JUnit XML under <ui2-dir>
  test_shards.py plan [--tasks :a:test,...|--full <ui2-dir>] [--integration] [--vitest] [--tsc] [--pytest]
                      [--governance] [--shards N]
  test_shards.py quota [--shards N]                      the quota arithmetic for N Java pods (+ vitest pod)
"""
import argparse
import copy
from datetime import datetime
import glob
import json
import os
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
TEST_NS = REPO / "deploy" / "ui2-test"
QUOTA_FILE = TEST_NS / "10-resource-quota.yaml"
LIMIT_RANGE_FILE = TEST_NS / "20-limit-range.yaml"
JOB_TEMPLATE = TEST_NS / "40-test-run-job.yaml"
DURATIONS_FILE = HERE / "test_shard_durations.json"
INTEGRATION_TASK = ":integration-tests:test"
# Modules a full run never shards as Java tasks: integration-tests has its own pod, and ui2/worker/build.gradle.kts is
# only a compatibility aggregate over worker-* and app (its test task re-runs them all on a merged classpath).
NON_SHARD_MODULES = frozenset({"integration-tests", "worker"})
VITEST = "vitest"
# Phases that are not Java: they ride in the vitest pod when the run has one, else in the first Java pod (the quota has
# no room for a pod of their own). Keys of a scope; the durations file may name them, the default weight otherwise.
EXTRA_PHASES = (VITEST, "tsc", "pytest", "governance", "build", "time_shift")
TASK = re.compile(r":[a-z0-9-]+:test")
# Per-pod resources the quota counts (ResourceQuota key -> container resources key, requests|limits).
QUOTA_KEYS = {
    "requests.cpu": ("requests", "cpu"), "limits.cpu": ("limits", "cpu"),
    "requests.memory": ("requests", "memory"), "limits.memory": ("limits", "memory"),
    "requests.ephemeral-storage": ("requests", "ephemeral-storage"),
    "limits.ephemeral-storage": ("limits", "ephemeral-storage"),
}
DB_CONTAINERS = ("db-password", "postgres")
# Seconds one more integration part costs before its first test (source copy, bundle, Gradle start and compile).
DEFAULT_PART_OVERHEAD_S = 180.0


# ---------------------------------------------------------------------------------------------------- settings

def _int_setting(env, name, default, low, high):
    raw = env.get(name, "")
    if raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError("%s must be an integer" % name)
    if not low <= value <= high:
        raise ValueError("%s must be %d..%d" % (name, low, high))
    return value


def settings(env=None):
    """The shard settings from the environment, validated; ValueError names the bad one."""
    env = os.environ if env is None else env
    return {
        "shards": _int_setting(env, "NEXUS_TEST_SHARDS", 3, 1, 12),
        "vitest_pod": _int_setting(env, "NEXUS_TEST_VITEST_POD", 1, 0, 1) == 1,
        "durations": Path(env.get("NEXUS_TEST_SHARD_DURATIONS") or DURATIONS_FILE),
        "default_s": _int_setting(env, "NEXUS_TEST_SHARD_DEFAULT_S", 60, 1, 7200),
        "parts": _int_setting(env, "NEXUS_TEST_INTEGRATION_PARTS", 12, 1, 12),
    }


def load_durations(path):
    """{task: seconds} from the durations file ({"tasks": {":service:test": 150, ...}}); {} when unreadable."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    tasks = data.get("tasks") if isinstance(data, dict) else None
    if not isinstance(tasks, dict):
        return {}
    return {k: float(v) for k, v in tasks.items()
            if isinstance(k, str) and isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0}


def load_integration(path):
    """({qualified class: seconds}, seconds a part costs before its first test) from the durations file; ({}, default)
    when unreadable."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        classes, overhead = data.get("integration_classes"), data.get("integration_overhead_s")
    except (OSError, ValueError, AttributeError):
        classes, overhead = None, None

    def number(value):
        return isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0
    return ({k: float(v) for k, v in classes.items() if number(v)} if isinstance(classes, dict) else {},
            float(overhead) if number(overhead) else DEFAULT_PART_OVERHEAD_S)


# ---------------------------------------------------------------------------------------------------- quantities

_UNITS = {"Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4, "k": 1000, "M": 1000 ** 2, "G": 1000 ** 3}


def cpu_milli(value):
    """Kubernetes CPU quantity -> millicores ("8" -> 8000, "500m" -> 500, "0.5" -> 500)."""
    text = str(value).strip()
    if text.endswith("m"):
        return int(text[:-1])
    return int(round(float(text) * 1000))


def bytes_of(value):
    """Kubernetes memory/storage quantity -> bytes ("12Gi", "512Mi", "1G", "1024")."""
    text = str(value).strip()
    for suffix in sorted(_UNITS, key=len, reverse=True):
        if text.endswith(suffix):
            return int(float(text[:-len(suffix)]) * _UNITS[suffix])
    return int(float(text))


def amount(resource, value):
    return cpu_milli(value) if resource.endswith("cpu") else bytes_of(value)


# ---------------------------------------------------------------------------------------------------- pods and quota

def _docs(path):
    import yaml  # the repository's test and tooling dependency (requirements-dev.txt)
    return [d for d in yaml.safe_load_all(Path(path).read_text(encoding="utf-8")) if d]


def load_quota(path=QUOTA_FILE):
    quota, = [d for d in _docs(path) if d.get("kind") == "ResourceQuota"]
    return dict(quota["spec"]["hard"])


def load_pod_max(path=LIMIT_RANGE_FILE):
    limit_range, = [d for d in _docs(path) if d.get("kind") == "LimitRange"]
    pods = [item for item in limit_range["spec"]["limits"] if item.get("type") == "Pod"]
    return dict(pods[0].get("max", {})) if pods else {}


def load_template(path=JOB_TEMPLATE):
    job, = [d for d in _docs(path) if d.get("kind") == "Job"]
    return job


def pod_spec(template, integration):
    """The pod spec one shard's Job would carry: without integration the database containers are dropped exactly as
    hosta_test_run_remote.render_job drops them."""
    spec = copy.deepcopy(template["spec"]["template"]["spec"])
    if not integration:
        spec["initContainers"] = []
    return spec


def pod_usage(spec):
    """{quota key: amount} for one pod, conservatively: every container and init container summed (more than the
    admission counts, so a plan that fits by this rule fits the real quota)."""
    usage = {key: 0 for key in QUOTA_KEYS}
    for container in list(spec.get("initContainers") or []) + list(spec.get("containers") or []):
        resources = container.get("resources") or {}
        for key, (kind, resource) in QUOTA_KEYS.items():
            value = (resources.get(kind) or {}).get(resource)
            if value is None and kind == "requests":
                value = (resources.get("limits") or {}).get(resource)
            if value is None:
                raise ValueError("container %s has no %s %s" % (container.get("name"), kind, resource))
            usage[key] += amount(resource, value)
    return usage


def quota_rows(pods, quota, pod_max=None):
    """[(dimension, used, hard, fits)] for a list of pod usages against the quota (and every pod against the
    LimitRange pod maximum, reported as 'pod.max.<resource>')."""
    rows = []
    for key in QUOTA_KEYS:
        if key in quota:
            used = sum(p[key] for p in pods)
            hard = amount(key, quota[key])
            rows.append((key, used, hard, used <= hard))
    if "pods" in quota:
        rows.append(("pods", len(pods), int(quota["pods"]), len(pods) <= int(quota["pods"])))
    if "count/jobs.batch" in quota:
        hard = int(quota["count/jobs.batch"])
        rows.append(("count/jobs.batch", len(pods), hard, len(pods) <= hard))
    for resource, value in (pod_max or {}).items():
        key = "limits." + resource
        if key in QUOTA_KEYS:
            worst = max((p[key] for p in pods), default=0)
            hard = amount(resource, value)
            rows.append(("pod.max." + resource, worst, hard, worst <= hard))
    return rows


def fits(pods, quota, pod_max=None):
    return all(row[3] for row in quota_rows(pods, quota, pod_max))


def fit_shards(template, quota, pod_max, wanted, integration, vitest, vitest_pod=True):
    """(java pods, vitest separate) the largest plan up to `wanted` Java pods whose pods fit the quota together.
    One Java pod carries the database when the run has an integration phase; the others never do. When even one Java
    pod beside a vitest pod does not fit, vitest joins the Java pod (the former one-pod run). (0, False) when not even
    that fits."""
    with_db, without_db = pod_usage(pod_spec(template, True)), pod_usage(pod_spec(template, False))
    for n in range(max(1, wanted), 0, -1):
        pods = [with_db if integration and i == 0 else without_db for i in range(n)]
        if vitest and vitest_pod:
            if fits(pods + [without_db], quota, pod_max):
                return n, True
        elif fits(pods, quota, pod_max):
            return n, False
    if fits([with_db if integration else without_db], quota, pod_max):
        return 1, False
    return 0, False


# ---------------------------------------------------------------------------------------------------- packing

def pack(weights, bins):
    """Longest-first greedy bin packing: [[item, ...], ...] with at most `bins` non-empty bins. Each item (longest
    first, ties by name) goes to the bin with the least total so far (ties: the lowest index). Deterministic."""
    if bins < 1:
        raise ValueError("bins")
    loads = [0.0] * bins
    groups = [[] for _ in range(bins)]
    for item in sorted(weights, key=lambda name: (-weights[name], name)):
        index = min(range(bins), key=lambda i: (loads[i], i))
        groups[index].append(item)
        loads[index] += weights[item]
    return [g for g in groups if g]


def database_pods(template, quota, pod_max, wanted):
    """The most pods, up to `wanted`, that fit together when every one of them carries a database."""
    with_db = pod_usage(pod_spec(template, True))
    for n in range(max(0, wanted), 0, -1):
        if fits([with_db] * n, quota, pod_max):
            return n
    return 0


def part_weights(classes, seconds, unit_s):
    """{class: pod seconds}: the classes' measured seconds (an unmeasured class gets the median), scaled so that together
    they weigh what the whole phase weighs in one pod (`unit_s`) -- classes run side by side in forks there."""
    known = sorted(seconds[c] for c in classes if c in seconds)
    median = (known[(len(known) - 1) // 2] + known[len(known) // 2]) / 2 if known else 1.0
    raw = {c: max(float(seconds.get(c, median)), 0.1) for c in classes}
    scale = unit_s / sum(raw.values())
    return {c: value * scale for c, value in raw.items()}


def split_integration(tasks, units, extras, extras_s, classes, seconds, overhead_s, parts, pods):
    """The plan's pods with the integration phase split by class over them, or None when fewer than two pods would get a
    part (then the phase stays one unit). The Java tasks and the other phases (one bundle) are packed first, longest
    first; then each class, longest first, goes where it finishes soonest, a pod's first class costing `overhead_s` more.
    Returns [{"tasks", "extras", "classes", "load"}] without empty pods."""
    bins = [{"tasks": [], "extras": False, "classes": [], "load": 0.0} for _ in range(pods)]
    fixed = {t: units[t] for t in tasks}
    if extras:
        fixed["extras"] = extras_s
    for name in sorted(fixed, key=lambda n: (-fixed[n], n)):
        target = min(bins, key=lambda b: b["load"])
        if name == "extras":
            target["extras"] = True
        else:
            target["tasks"].append(name)
        target["load"] += fixed[name]
    weights = part_weights(classes, seconds, units[INTEGRATION_TASK])
    for name in sorted(weights, key=lambda c: (-weights[c], c)):
        with_part = [b for b in bins if b["classes"]]
        open_bins = with_part if len(with_part) >= parts else bins
        target = min(open_bins, key=lambda b: b["load"] + (0 if b["classes"] else overhead_s))
        target["load"] += weights[name] + (0 if target["classes"] else overhead_s)
        target["classes"].append(name)
    if sum(1 for b in bins if b["classes"]) < 2:
        return None
    return [b for b in bins if b["tasks"] or b["extras"] or b["classes"]]


def parts_plan(scope, tasks, bins):
    """The shard scopes of split_integration's pods. The lightest part takes every class no other part names."""
    with_part = [b for b in bins if b["classes"]]
    rest = min(with_part, key=lambda b: b["load"])
    elsewhere = sorted(c for b in with_part if b is not rest for c in b["classes"])
    out = []
    for group in bins:
        java_tasks = [t for t in tasks if t in group["tasks"]]
        shard = {"java": "scoped" if java_tasks else "none", "tasks": java_tasks, "integration": bool(group["classes"]),
                 "vitest": False}
        if group["classes"]:
            shard["integration_part"] = {"mode": "exclude", "classes": elsewhere} if group is rest \
                else {"mode": "include", "classes": sorted(group["classes"])}
        if group["extras"]:
            shard.update(extra_flags(scope))
        out.append(shard)
    return out


def extra_flags(scope):
    """The non-Java phases of a scope with what rides on them: time_shift carries its days and files, the others True."""
    flags = {k: scope[k] for k in EXTRA_PHASES if scope.get(k)}
    for key in ("vitest_files", "vitest_related"):
        if "vitest" in flags and scope.get(key):
            flags[key] = list(scope[key])
    return flags


def plan(scope, modules, durations, default_s, shards, quota, pod_max, template, vitest_pod=True, classes=None,
         class_seconds=None, overhead_s=DEFAULT_PART_OVERHEAD_S, parts=12):
    """Split one validated run scope ({java, tasks, integration, vitest}) into shard scopes, each a valid scope on its
    own. `modules` lists the candidate's Java modules (for a full run). Returns {"shards": [scope, ...], "java_pods",
    "vitest_pod", "loads": [seconds per shard], "why"}. One shard = the run as it was (nothing is split). With `classes`
    (the candidate's integration test classes) a whole-suite integration phase is split into parts (split_integration);
    the plan then also names "integration_classes" and "integration_parts"."""
    if scope["java"] == "full":
        tasks = [":%s:test" % m for m in sorted(modules) if m not in NON_SHARD_MODULES]
        if not tasks:
            raise ValueError("a full run needs the module list")
    else:
        tasks = list(scope["tasks"])
    units = {t: float(durations.get(t, default_s)) for t in tasks}
    narrowed = scope.get("integration_tests")          # only these classes run: weigh them, not the whole suite
    if scope["integration"]:
        units[INTEGRATION_TASK] = float(durations.get(INTEGRATION_TASK, default_s))
        if narrowed:
            units[INTEGRATION_TASK] = min(units[INTEGRATION_TASK], 60.0 + 15.0 * len(narrowed))
    extras = [k for k in EXTRA_PHASES if scope.get(k)]
    narrow = {k: scope[k] for k in ("compile", "test_filters") if scope.get(k)}
    if narrow:
        shards = 1   # a narrow run is one Gradle call: the compile tasks and the class filters stay with their tasks
    if scope["integration"] and classes and not narrowed and not narrow and parts > 1:
        extras_s = sum(float(durations.get(k, default_s)) for k in extras)
        pods = database_pods(template, quota, pod_max, shards + (1 if extras and vitest_pod else 0))
        java_units = {t: units[t] for t in [*tasks, INTEGRATION_TASK]}
        bins = split_integration(tasks, java_units, bool(extras), extras_s, sorted(set(classes)), class_seconds or {},
                                 overhead_s, parts, pods) if pods >= 2 else None
        if bins:
            count = sum(1 for b in bins if b["classes"])
            return {"shards": parts_plan(scope, tasks, bins),
                    "java_pods": sum(1 for b in bins if b["tasks"] or b["classes"]),
                    "vitest_pod": any(b["extras"] and not b["tasks"] and not b["classes"] for b in bins),
                    "loads": [b["load"] for b in bins], "integration_classes": sorted(set(classes)),
                    "integration_parts": count,
                    "why": "%d integration part(s) in %d pod(s), longest-first by measured seconds" % (count, len(bins))}
    java_pods, separate = fit_shards(template, quota, pod_max, shards, scope["integration"], bool(extras), vitest_pod)
    one = {"shards": [dict(scope)], "java_pods": 1, "vitest_pod": False,
           "loads": [sum(units.values())], "why": ""}
    if java_pods == 0:
        return dict(one, why="the quota fits no pod of this run; one Job as before")
    if not units:
        return dict(one, why="vitest only")
    vitest_alone = bool(extras and separate)
    if java_pods == 1 and not vitest_alone:
        return dict(one, why="one pod (setting or quota)")
    groups = pack(units, java_pods)
    shards_out, loads = [], []
    for group in groups:
        java_tasks = [t for t in tasks if t in group]          # keep the caller's task order inside a shard
        integration = INTEGRATION_TASK in group
        shard = {"java": "scoped" if java_tasks else "none", "tasks": java_tasks, "integration": integration,
                 "vitest": False}
        if integration and narrowed:
            shard["integration_tests"] = list(narrowed)
        if java_tasks:
            shard.update(narrow)
        shards_out.append(shard)
        loads.append(sum(units[t] for t in group))
    if extras:
        flags = extra_flags(scope)
        weight = sum(float(durations.get(k, default_s)) for k in extras)
        if vitest_alone:
            shards_out.append({"java": "none", "tasks": [], "integration": False, "vitest": False, **flags})
            loads.append(weight)
        else:
            shards_out[0].update(flags)
            loads[0] += weight
    if len(shards_out) == 1:
        return dict(one, why="one unit of work")
    return {"shards": shards_out, "java_pods": len(groups), "vitest_pod": vitest_alone, "loads": loads,
            "why": "%d java pod(s)%s, longest-first by measured seconds" % (len(groups),
                                                                           " + vitest pod" if vitest_alone else "")}


# ---------------------------------------------------------------------------------------------------- merging

PHASE_ORDER = ("java", "integration", "vitest", "tsc", "pytest", "governance", "build", "time_shift")
RANK = {"PASS": 0, "FAIL": 1, "ERROR": 2}
MAX_FAILED = 40


def merge_phases(phases):
    """One phase from the same-named phases of several shards: counts summed, duration the longest (they ran side by
    side), status the worst, the reason of the worst, exit code the largest, failed names concatenated (capped)."""
    worst = max(phases, key=lambda p: RANK[p["status"]])
    failed = []
    for p in phases:
        failed += [n for n in p["failed"] if n not in failed]
    merged = {"name": phases[0]["name"], "status": worst["status"], "reason": worst["reason"],
              "exit_code": max(p["exit_code"] for p in phases), "duration_s": max(p["duration_s"] for p in phases),
              "tests": sum(p["tests"] for p in phases), "failures": sum(p["failures"] for p in phases),
              "errors": sum(p["errors"] for p in phases), "skipped": sum(p["skipped"] for p in phases),
              "failed": failed[:MAX_FAILED]}
    # Test cases that passed on a pod's single re-run stay named on a merged phase (and only while the phase itself passes).
    flaky = []
    for p in phases:
        flaky += [n for n in p.get("flaky", []) if n not in flaky]
    if flaky and merged["status"] == "PASS":
        merged["flaky"] = flaky[:MAX_FAILED]
    timed = [p for p in phases if "classes" in p]
    if timed:
        classes = {}
        for p in timed:
            for name, seconds in p["classes"].items():
                classes[name] = classes.get(name, 0) + seconds
        merged.update(classes=classes, window_s=max(p["window_s"] for p in timed), db_s=sum(p["db_s"] for p in timed))
    return merged


def merge_summaries(summaries):
    """The run's summary from its shards' validated summaries: the same contract as one pod's summary. A stale image
    in any shard is IMAGE_STALE (nothing ran there), otherwise the worst phase decides, as in TestRunSummary.java."""
    if any(s["status"] == "IMAGE_STALE" for s in summaries):
        stale = next(s for s in summaries if s["status"] == "IMAGE_STALE")
        return {"status": "IMAGE_STALE", "reason": stale["reason"], "phases": []}
    by_name = {}
    for summary in summaries:
        for phase in summary["phases"]:
            by_name.setdefault(phase["name"], []).append(phase)
    phases = [merge_phases(by_name[name]) for name in PHASE_ORDER if name in by_name]
    errors = [s for s in summaries if not s["phases"]]
    if errors and all(s["reason"] == "frontend_build" for s in errors) and any(
            p["name"] == "build" and p["status"] == "FAIL" for p in phases):
        # Class 53: the run asked for the build phase and it failed; a Java pod that could not build the same bundle is
        # that failure, not a dead runner.
        return {"status": "FAIL", "reason": "none", "phases": phases}
    if errors:
        # A shard that ran no phase (frontend build, bad scope) is an ERROR of the run, as one pod reports it.
        return {"status": "ERROR", "reason": errors[0]["reason"], "phases": []}
    worst = max((RANK[p["status"]] for p in phases), default=2)
    return {"status": ("PASS", "FAIL", "ERROR")[worst], "reason": "none", "phases": phases}


# ---------------------------------------------------------------------------------------------------- measuring

def measure(ui2_dir):
    """{module: {"wall_s", "suite_s", "tests", "suites"}} from <module>/build/test-results/test/*.xml: wall = first
    suite start to last suite end (forks overlap), suite_s = summed suite time."""
    out = {}
    for directory in sorted(glob.glob(os.path.join(str(ui2_dir), "*", "build", "test-results", "test"))):
        module = Path(directory).parents[2].name
        starts, ends, total, tests, suites = [], [], 0.0, 0, 0
        for path in glob.glob(os.path.join(directory, "*.xml")):
            try:
                root = ET.parse(path).getroot()
                start = datetime.fromisoformat(root.get("timestamp")).timestamp()
                seconds = float(root.get("time") or 0)
                count = int(root.get("tests") or 0)
            except (ET.ParseError, TypeError, ValueError):
                continue
            starts.append(start)
            ends.append(start + seconds)
            total += seconds
            tests += count
            suites += 1
        if suites:
            out[module] = {"wall_s": round(max(ends) - min(starts), 1), "suite_s": round(total, 1), "tests": tests,
                           "suites": suites}
    return out


# ---------------------------------------------------------------------------------------------------- CLI

def _fmt(key, value):
    if key.endswith("cpu"):
        return "%.2f CPU" % (value / 1000)
    if "memory" in key or "storage" in key:
        return "%.2f Gi" % (value / 1024 ** 3)
    return str(value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    m = sub.add_parser("measure")
    m.add_argument("ui2", type=Path)
    p = sub.add_parser("plan")
    p.add_argument("--tasks", default="")
    p.add_argument("--full", type=Path, help="a ui2/ directory whose modules a full run tests")
    p.add_argument("--integration", action="store_true")
    p.add_argument("--vitest", action="store_true")
    p.add_argument("--tsc", action="store_true")
    p.add_argument("--pytest", action="store_true")
    p.add_argument("--governance", action="store_true")
    p.add_argument("--shards", type=int)
    q = sub.add_parser("quota")
    q.add_argument("--shards", type=int)
    q.add_argument("--no-integration", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "measure":
        print(json.dumps(measure(args.ui2), indent=1, sort_keys=True))
        return 0
    conf = settings()
    shards = args.shards or conf["shards"]
    template, quota, pod_max = load_template(), load_quota(), load_pod_max()
    if args.command == "quota":
        n, separate = fit_shards(template, quota, pod_max, shards, not args.no_integration, True, conf["vitest_pod"])
        with_db, without_db = pod_usage(pod_spec(template, True)), pod_usage(pod_spec(template, False))
        pods = [with_db if not args.no_integration and i == 0 else without_db for i in range(n)]
        pods += [without_db] if separate else []
        print("asked %d java pod(s); fits %d java pod(s)%s" % (shards, n, " + 1 vitest pod" if separate else ""))
        for key, used, hard, ok in quota_rows(pods, quota, pod_max):
            print("  %-28s %12s of %12s %s" % (key, _fmt(key, used), _fmt(key, hard), "ok" if ok else "EXCEEDED"))
        return 0
    modules = []
    if args.full:
        modules = [Path(p).parent.name for p in glob.glob(str(args.full / "*" / "build.gradle.kts"))]
    tasks = [t for t in args.tasks.split(",") if t]
    scope = {"java": "full" if args.full else ("scoped" if tasks else "none"), "tasks": [] if args.full else tasks,
             "integration": args.integration, "vitest": args.vitest,
             **{k: True for k in ("tsc", "pytest", "governance") if getattr(args, k)}}
    result = plan(scope, modules, load_durations(conf["durations"]), conf["default_s"], shards, quota, pod_max,
                  template, conf["vitest_pod"])
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
