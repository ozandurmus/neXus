#!/usr/bin/env python3
"""The ship pretest's Java and vitest run on the HOST-A test pod (class 21, G1611; jt.sh helper).

Usage: jt_hosta.py <worktree> <scope-json | ""> <base-ref> [--project-plan-reader] [--governance | --governance-only]

Batch D20261202-13 ran its Java pretest on the Mac (jt.sh) for 75 minutes while eight lanes ran; since then the pretest
goes to the ui2-test pod on HOST-A through tools/delivery/hosta_test_run.py (the lane harness's own carrier) and only an
unreachable HOST-A sends it back to the Mac. This helper makes that call and prints what jt.sh prints, in the same
vocabulary the verdict check reads (`java tests N failures F`, `FAIL ...`, `vitest-FAIL ...`), plus ONE carrier line for
the ship log:

  PRETEST-CARRIER carrier=hosta|infra duration_s=N [run=<id>] [attempts=2] [reason=...]

Exit 0: HOST-A gave a verdict (PASS or FAIL, printed). Exit 10: no verdict -- jt.sh prints `FAIL INFRA` and the item
waits; there is no Mac fallback (PO 2026-12-09: heavy tests never run on the PO's Mac). A run that did not answer (pod
evicted or lost, unreachable host, image stale, runner error) is made once more on HOST-A first. An infrastructure
death is never printed as a test failure.

The type check (PO 2026-12-03) is the pod's `tsc` phase (`--tsc`, only when the frontend is in scope): it prints `tsc-ok
(HOST-A)` or `tsc-FAIL (HOST-A tsc phase ...)` with the failed `file > TSnnnn` names; a runner that answers no tsc phase
leaves jt.sh to run the type check on the Mac as before.

A Java test that failed once and passed on the pod's single re-run (the pod re-runs the failed classes once when at most two
test cases failed, test_runner_pod.sh; PO 2026-12-03) arrives as the java phase's `flaky` list: it is a PASS, printed as
`FLAKY <name> passed on re-run (HOST-A)` and noted in flaky-tests.log (NEXUS_FLAKY_LOG, as jt_java_results.py does).

The project-state governance tests (PO 2026-12-10, "no test of any kind on the Mac"; test_live_project_governance,
test_project_files_budget, test_cold_start_budget) are the pod's `governance` phase: `--governance` adds it to the run and
prints `tools-ok (HOST-A governance)` or `tools-FAIL (HOST-A governance phase ...: <module > function>)`, the vocabulary jt.sh
printed when it ran them on the Mac. A runner that answers no governance phase fails closed (`tools-FAIL`).
`--governance-only` is the smoke of a reused harness report (shipq3.sh): no Java, vitest or tsc, only that phase; it exits 1
on a failed governance phase (the Java/vitest runs always exit 0 on a verdict, jt.sh reads the printed lines).

A scope whose `related.on` is true (PO 2026-12-25, related_scope.py: the daytime selection the check also ran) becomes one
call with `--tasks`, `--compile`, `--test-classes` and `--vitest-files` (the test files its import walk chose) or
`--vitest-related` (where the walk gave up); a runner that does not know those flags gets the wide set.

A `partial` scope (PO 2026-12-25, pretest_partial.py) becomes one call with `--compile`, `--test-classes` and
`--vitest-files`; a runner that does not know those flags gets the full run.

Integration is not part of the pretest (the ship's own integration step runs it). A project/ change adds :service:test
to a scoped run (ProjectPlanReaderTest; the pod cannot filter tests).
Priority (ship failure class 52, 2026-12-10): the call carries NEXUS_TEST_ORIGIN=pretest, so its Jobs are labelled
`nexus-test/origin=pretest`, run at the PriorityClass `ui2-test-ship` and are never held back by the two-pod limit of lane and
harness runs. An environment variable, not a flag: a candidate tree whose hosta_test_run.py predates the origin simply ignores it
instead of failing on an unknown argument.
Seam: NEXUS_HOSTA_TEST_RUN names the runner script (default: the worktree's tools/delivery/hosta_test_run.py)."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_TIMEOUT_S = 2700
PRETEST_ENV = {"NEXUS_TEST_ORIGIN": "pretest"}
PROJECT_PLAN_READER = (":service:test", "com.securityexpert.nexus.ui2.service.projectplan.ProjectPlanReaderTest")
DEATH_REASONS = ("preempted", "pod_not_started", "runner_ended_early", "no_summary", "deadline", "session_deadline")


def runner_path(worktree: Path) -> Path:
    override = os.environ.get("NEXUS_HOSTA_TEST_RUN")
    if override:
        return Path(override)
    own = worktree / "tools" / "delivery" / "hosta_test_run.py"
    return own if own.is_file() else HERE.parent / "hosta_test_run.py"


def plan_for(scope: dict, project_plan_reader: bool, governance: bool = False, governance_only: bool = False) -> dict:
    """java scoped|full and the tasks, vitest on or off, exactly as the Mac run would select them; `governance` adds the
    pod's project-state test phase; `governance_only` is that phase alone (java none)."""
    if governance_only:
        return {"java": "none", "tasks": [], "vitest": False, "tsc": False, "governance": True}
    extra = {"governance": True} if governance else {}
    related = scope.get("related") if isinstance(scope.get("related"), dict) else {}
    if related.get("on") and scope.get("scope") in ("scoped", "full"):
        # The check's own selection (related_scope.py, PO 2026-12-25): the ship never demands a wider set.
        tasks = list(related["tasks"])
        filters = {task: list(names) for task, names in (related.get("test_filters") or {}).items()}
        if project_plan_reader:
            task, name = PROJECT_PLAN_READER
            if task in filters:
                filters[task] += [name] if name not in filters[task] else []
            elif task not in tasks:
                filters[task] = [name]
            if task not in tasks:
                tasks.append(task)
        frontend = bool(scope.get("frontend"))
        return {"java": "scoped", "tasks": tasks, "vitest": frontend, "tsc": frontend,
                "compile": list(related.get("compile") or []),
                "test_classes": ["%s=%s" % (task, name) for task, names in filters.items() for name in names],
                "vitest_files": list(related.get("vitest_files") or []) if frontend else [],
                "vitest_related": list(related.get("vitest_related") or []) if frontend else [], **extra}
    if scope.get("scope") == "partial":   # pretest_partial.py: compile, named classes, named vitest files
        return {"java": "scoped", "tasks": list(scope["gradle_tasks"]), "vitest": bool(scope.get("vitest_files")),
                "tsc": bool(scope.get("tsc")), "compile": list(scope.get("compile") or []),
                "test_classes": ["%s=%s" % (task, name) for task, names in (scope.get("test_filters") or {}).items()
                                 for name in names],
                "vitest_files": list(scope.get("vitest_files") or []), **extra}
    if scope.get("scope") == "scoped" and scope.get("gradle_tasks"):
        tasks = list(scope["gradle_tasks"])
        if project_plan_reader and ":service:test" not in tasks:
            tasks.append(":service:test")
        return {"java": "scoped", "tasks": tasks, "vitest": bool(scope.get("frontend")), "tsc": bool(scope.get("frontend")), **extra}
    return {"java": "full", "tasks": [], "vitest": True, "tsc": True, **extra}


def supports_partial(script: Path) -> bool:
    try:
        return "--test-classes" in script.read_text(encoding="utf-8")
    except OSError:
        return False


def supports_related(script: Path) -> bool:
    try:
        return "--vitest-related" in script.read_text(encoding="utf-8")
    except OSError:
        return False


def last_json(text: str) -> dict:
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            return value if isinstance(value, dict) else {}
    return {}


def classify(rc: int, result: dict, timed_out: bool) -> dict | None:
    """None when the answer is a verdict; else {"kind": death|unreachable|not_configured, "detail"}."""
    summary = result.get("summary") if isinstance(result.get("summary"), dict) else None
    status = result.get("status")
    if rc in (0, 1) and not timed_out and summary is not None and isinstance(summary.get("phases"), list) \
            and {"PASS": 0, "FAIL": 1}.get(status) == rc:
        return None
    if rc == 3 or status in ("NOT_CONFIGURED", "IMAGE_STALE"):
        return {"kind": "not_configured", "detail": "HOST-A cannot run this tree (%s)" % (status or "exit 3")}
    errored = [str(p.get("name")) for p in (summary or {}).get("phases") or [] if isinstance(p, dict) and p.get("status") == "ERROR"]
    reason = str(result.get("reason") or "")
    if errored:
        return {"kind": "death", "detail": "HOST-A phase %s ended in ERROR (%s)" % (", ".join(errored), reason or "-")}
    if reason in DEATH_REASONS and not timed_out:
        return {"kind": "death", "detail": "HOST-A run died (%s)" % reason}
    return {"kind": "unreachable", "detail": "HOST-A unreachable or its runner failed (%s)" % (
        "timed out" if timed_out else "exit %s, %s/%s" % (rc, status or "no answer", reason or "-"))}


def call(worktree: Path, base: str, plan: dict, timeout_s: int, script: Path | None = None) -> tuple:
    """(rc, result, timed_out): one hosta_test_run.py call for the worktree's HEAD."""
    argv = [sys.executable, str(script or runner_path(worktree)), "--repo", str(worktree), "--commit", "HEAD",
            "--base", base or "origin/main", "--java", plan["java"], "--timeout", str(timeout_s)]
    if plan["tasks"]:
        argv += ["--tasks", ",".join(plan["tasks"])]
    if plan["vitest"]:
        argv.append("--vitest")
    if plan.get("tsc"):
        argv.append("--tsc")
    if plan.get("governance"):
        argv.append("--governance")
    for flag, key in (("--compile", "compile"), ("--test-classes", "test_classes"), ("--vitest-files", "vitest_files"),
                      ("--vitest-related", "vitest_related")):
        if plan.get(key):
            argv += [flag, ",".join(plan[key])]
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s + 120, stdin=subprocess.DEVNULL,
                              env={**os.environ, **PRETEST_ENV})
    except subprocess.TimeoutExpired:
        return 124, {}, True
    except OSError:
        return 127, {}, False
    return done.returncode, last_json(done.stdout), False


def record_flaky(worktree: Path, names: list) -> None:
    """One line per flaky test in flaky-tests.log, in jt_java_results.py's format; a log that cannot be written is ignored."""
    if not names:
        return
    try:
        log_path = os.environ.get("NEXUS_FLAKY_LOG") or os.path.expanduser("~/Codo/ops-scripts/flaky-tests.log")
        with open(log_path, "a", encoding="utf-8") as log:
            for name in names:
                log.write("%s %s hosta-java %s | passed on the single re-run in the HOST-A pod\n" % (
                    time.strftime("%F %T"), worktree.name, name))
    except OSError:
        pass


def verdict_lines(result: dict, governance: bool = False, plan: dict | None = None) -> list:
    """The jt.sh vocabulary for a HOST-A verdict. `governance`: the run asked for that phase; none answered = tools-FAIL."""
    lines, tests, failures, listing, flaky = [], 0, 0, [], []
    answered = {p.get("name") for p in result["summary"]["phases"]}
    if governance and "governance" not in answered:
        lines.append("tools-FAIL (HOST-A answered no governance phase)")
    for phase in result["summary"]["phases"]:
        if phase["name"] == "governance":
            if phase["status"] == "PASS":
                lines.append("tools-ok (HOST-A governance)")
                lines.append("tools-ok (HOST-A governance: %d tests)" % phase["tests"])
            else:
                names = ", ".join(str(n) for n in (phase.get("failed") or [])[:10]) or "no test named"
                lines.append("tools-FAIL (HOST-A governance phase %s: %s)" % (phase["reason"], names))
        elif phase["name"] == "java":
            tests += phase["tests"]
            if phase["status"] == "PASS":
                flaky += [str(n) for n in phase.get("flaky") or []]
            if phase["status"] != "PASS":
                names = [str(n) for n in phase.get("failed") or []]
                failures += len(names) or 1
                listing += ["FAIL %s | HOST-A java phase (%s)" % (n, phase["reason"]) for n in names] or [
                    "FAIL gradle.exit %s | HOST-A java phase: no test named (a compile or task failure)" % phase["exit_code"]]
        elif phase["name"] == "tsc":
            if phase["status"] == "PASS":
                lines.append("tsc-ok (HOST-A)")
            else:
                names = ", ".join(str(n) for n in (phase.get("failed") or [])[:10]) or "no diagnostic named"
                lines.append("tsc-FAIL (HOST-A tsc phase %s: %s)" % (phase["reason"], names))
        elif phase["name"] == "vitest":
            if phase["status"] == "PASS":
                lines.append("vitest-ok (HOST-A: %d tests)" % phase["tests"])
            else:
                names = ", ".join(str(n) for n in phase.get("failed") or []) or "no test named"
                lines.append("vitest-FAIL (HOST-A vitest phase %s: %s)" % (phase["reason"], names))
    plan = plan or {}
    if plan.get("tsc") and "tsc" not in answered:
        lines.append("tsc-FAIL (HOST-A answered no tsc phase; the type check never runs on this machine)")
    if plan.get("vitest") and "vitest" not in answered:
        lines.append("vitest-FAIL (HOST-A answered no vitest phase; vitest never runs on this machine)")
    return ["java tests %d failures %d" % (tests, failures)] + listing[:30] + [
        "FLAKY %s passed on re-run (HOST-A)" % n for n in flaky[:30]] + lines


def run(worktree: Path, scope: dict, base: str, project_plan_reader: bool, out=sys.stdout, script: Path | None = None,
        governance: bool = False, governance_only: bool = False, smoke: bool = False) -> int:
    governance = governance or governance_only or smoke
    if scope.get("scope") == "partial" and not supports_partial(script or runner_path(worktree)):
        scope = {}                        # a tree whose runner cannot narrow runs everything (fail closed)
    if scope.get("related") and not supports_related(script or runner_path(worktree)):
        scope = {k: v for k, v in scope.items() if k != "related"}       # that runner runs the wide set
    plan = plan_for(scope, project_plan_reader, governance, governance_only or smoke)
    timeout_s = int(os.environ.get("NEXUS_PRETEST_HOSTA_TIMEOUT_S") or DEFAULT_TIMEOUT_S)
    started = time.time()
    attempts, result, problem = [], {}, None
    for attempt in (1, 2):
        rc, result, timed_out = call(worktree, base, plan, timeout_s, script)
        problem = classify(rc, result, timed_out)
        if problem is None:
            break
        attempts.append(problem["detail"])
    duration = round(time.time() - started)
    if problem is None:
        verdict = verdict_lines(result, governance, plan)
        for line in verdict:
            print(line, file=out)
        record_flaky(worktree, [str(n) for p in result["summary"]["phases"] if p.get("name") == "java" and p.get("status") == "PASS"
                                for n in p.get("flaky") or []])
        extra = " attempts=%d" % (len(attempts) + 1) if attempts else ""
        label = "SMOKE-CARRIER" if (smoke or governance_only) else "PRETEST-CARRIER"
        print("%s carrier=hosta duration_s=%d run=%s%s" % (label, duration, result.get("run", "-"), extra), file=out)
        return 1 if (governance_only or smoke) and any(line.startswith("tools-FAIL") for line in verdict) else 0
    label = "SMOKE-CARRIER" if (smoke or governance_only) else "PRETEST-CARRIER"
    print("%s carrier=infra duration_s=%d reason=%s" % (
        label, duration, "; ".join(attempts or [problem["detail"]]).replace("\n", " ")[:300]), file=out)
    if governance_only or smoke:
        print("FAIL INFRA HOST-A could not run the governance smoke (carrier=infra; no Mac fallback, not a test result)", file=out)
    return 10


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("worktree", type=Path)
    parser.add_argument("scope", help="the pretest_scope.py JSON; empty or `full` selects the full suite")
    parser.add_argument("base", nargs="?", default="")
    parser.add_argument("--project-plan-reader", action="store_true")
    parser.add_argument("--governance", action="store_true", help="add the pod's governance phase to the run")
    parser.add_argument("--governance-only", action="store_true", help="the governance phase alone (the smoke of a reused harness report)")
    parser.add_argument("--smoke", action="store_true", help="G2305 compatibility alias for governance-only smoke")
    args = parser.parse_args(argv)
    try:
        scope = json.loads(args.scope) if args.scope.strip().startswith("{") else {}
    except ValueError:
        scope = {}
    return run(args.worktree, scope if isinstance(scope, dict) else {}, args.base, args.project_plan_reader,
               governance=args.governance, governance_only=args.governance_only, smoke=args.smoke)


if __name__ == "__main__":
    sys.exit(main())
