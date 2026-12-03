#!/usr/bin/env python3
"""Name the culprit of a failed batch from its failure record, never by re-shipping halves (PO 2026-12-02 10:05, G1616).

  failure_blame.py decide  --record F --repo R --rev REV [--main origin/main] --item NAME=BRANCH ... [--why TEXT]
                           [--plan-out P]
  failure_blame.py isolate --plan P --repo R --base REV [--workdir D]

decide (seconds, no test run). Each failing test of failures.json (failure_record.py) is mapped to the code it covers,
in tiers of evidence, strongest first:

  direct  the failing test file itself; the class under test (FooServiceTest -> FooService.java); the files a vitest
          test imports; the e2e spec and the screen component its route renders (App.tsx screen table)
  near    the production package of the class under test and the test's own package; the module of a compile failure;
          what the imported files / the screen import in turn; the e2e helpers; project/ and docs/ for the tools check
  module  the MODULE_MAP.yaml module of the test file, once that file exists (read when present, ignored otherwise)
  text    a file name the failure text names (the former blame-by-file rule)

and intersected with each batch item's own changed paths (merge-base with main .. branch). In the strongest tier any
item matches, exactly one item = that item is the culprit: `BLAME <item> <test> <reason>`. Two or more items, or none
in any tier, leave the failure unresolved: its candidates (the matching items, else every item) are isolated. Items that
are neither blamed nor a candidate are re-queued at once, without re-testing (`REQUEUE <item>`). Output lines:

  BLAME <item> <test> <reason>     ISOLATE <item>     REQUEUE <item>     LAST_RESORT <item>     NOTE <text>

LAST_RESORT lists the candidates of a failure that cannot be run on its own (an e2e spec while no single-spec runner is
configured, a failure the record could not place): only then does the runner split them into halves.

isolate (minutes, one run per candidate, side by side). Each candidate's own tree (the batch's main REV plus that item's
own diff, nothing else) runs ONLY the unresolved failing tests: on HOST-A one ui2-test pod per item through
tools/delivery/hosta_test_run.py (one shard, the failing tests' Gradle module tasks and vitest -- the pod cannot take a
single-test filter without a change to the deploy/ui2-test Job template), else, and when the host answers that it
cannot run the tree, on this machine with the exact filter (Gradle --tests <class>, vitest <file>), one item at a time.
Output lines, then DONE:

  ITEM <item> PASS|FAIL|ERROR|UNSUPPORTED <detail>
  CULPRIT <item> <test> <detail>          the item's own tree fails: it is the culprit
  FLAKY_OR_INTERACTION <tests>           every candidate passes alone: a flaky test or an interaction of items
  UNSUPPORTED <why>                      no candidate failed and at least one could not run

Settings (environment): NEXUS_ISOLATE_BACKEND hosta|local (default hosta when ~/.config/nexus/hosta exists),
NEXUS_ISOLATE_CMD a command run as `<cmd> <worktree> <kind> <selector>` instead of the backends (0 pass, 1 fail),
NEXUS_ISOLATE_E2E_CMD the same form for one e2e spec (unset: e2e failures are not isolated), NEXUS_GRADLE.
"""
import argparse
import fnmatch
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS_ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import failure_record as fr  # noqa: E402

TIERS = ("direct", "near", "module", "text")
SUBJECT_SUFFIX_RE = re.compile(r"(IntegrationTest|ContractTest|Tests|Test|IT)$")
IMPORT_RE = re.compile(r"""(?:from\s+|import\s*\(\s*|import\s+)["'](\.{1,2}/[^"']+)["']""")
TEXT_TOKEN_RE = re.compile(r"/([A-Za-z0-9_-]{6,})(?:\.(?:tsx?|java|kts?))?")
GOVERNANCE_TESTS = ("tools/tests/test_live_project_governance.py", "tools/tests/test_project_files_budget.py",
                    "tools/tests/test_cold_start_budget.py")
TOOLS_PATHS_RE = r"^(project/|docs/|tools/delivery/(build_history_index|project_queue)\.py$|tools/tests/test_(live_project_governance|project_files_budget|cold_start_budget)\.py$)"
LOCAL_TIMEOUT_S = 1500
HOSTA_TIMEOUT_S = 1800


# ---- coverage: what code a failing test covers ----------------------------------------------------------------------

def _rx(pattern):
    return ("re", re.compile(pattern))


def _path(path):
    return ("re", re.compile("^" + re.escape(path) + "$"))


def _dir(path, recursive=False):
    path = path.rstrip("/") + "/"
    return ("re", re.compile("^" + re.escape(path) + (".+" if recursive else "[^/]+") + "$"))


def imports_of(tree, path):
    """The files a TypeScript file imports by relative path, resolved in the tree."""
    out = []
    for spec in IMPORT_RE.findall(tree.read(path)):
        base = os.path.normpath(os.path.join(os.path.dirname(path), spec)).replace(os.sep, "/")
        hit = fr.resolve_module(tree, base)
        if hit and hit not in out:
            out.append(hit)
    return out


def load_module_map(tree):
    """[(module, [glob, ...])] from MODULE_MAP.yaml at the tree root (any of: modules: {name: {paths: [...]}},
    modules: {name: [...]}, modules: [{name:, paths: [...]}]). Missing or unreadable: no module tier."""
    text = tree.read("MODULE_MAP.yaml") if tree else ""
    if not text:
        return []
    try:
        import yaml
        data = yaml.safe_load(text) or {}
    except Exception:   # noqa: BLE001 -- a module map is an optional aid, never a reason to fail the blame
        return []
    modules = data.get("modules", data) if isinstance(data, dict) else data
    out = []
    if isinstance(modules, dict):
        for name, spec in modules.items():
            paths = spec.get("paths") if isinstance(spec, dict) else spec
            if isinstance(paths, list):
                out.append((str(name), [str(p) for p in paths]))
    elif isinstance(modules, list):
        for spec in modules:
            if isinstance(spec, dict) and isinstance(spec.get("paths"), list):
                out.append((str(spec.get("name")), [str(p) for p in spec["paths"]]))
    return out


def _glob_match(pattern, path):
    pattern = pattern.rstrip("/")
    return fnmatch.fnmatch(path, pattern) or path.startswith(pattern + "/") or fnmatch.fnmatch(path, pattern + "/*")


def module_of(module_map, path):
    for name, globs in module_map:
        if any(_glob_match(g, path) for g in globs):
            return name, globs
    return None, []


def coverage(failure, tree, module_map):
    """{tier: [(matcher, reason)]} for one failure record."""
    cov = {tier: [] for tier in TIERS}
    kind, test = failure.get("kind"), failure.get("test_id") or "?"
    test_file = failure.get("file") or ""
    if kind == "java":
        cls = (failure.get("class") or "").split("$", 1)[0]
        simple = cls.rsplit(".", 1)[-1]
        subject = SUBJECT_SUFFIX_RE.sub("", simple)
        if test_file:
            cov["direct"].append((_path(test_file), f"changed the failing test file {test_file}"))
        if subject and subject != simple:
            cov["direct"].append((_rx(r"^ui2/[^/]+/src/main/java/(.+/)?" + re.escape(subject) + r"\.java$"),
                                  f"changed {subject}.java, the class under test of {simple}"))
        if "." in cls:
            package = "/".join(cls.split(".")[:-1])
            cov["near"].append((_rx(r"^ui2/[^/]+/src/main/java/" + re.escape(package) + r"/[^/]+$"),
                                f"changed the package under test {package.replace('/', '.')}"))
        if test_file:
            cov["near"].append((_dir(os.path.dirname(test_file)), f"changed the test package of {simple}"))
    elif kind == "compile":
        module = failure.get("module")
        if module:
            cov["near"].append((_dir(f"ui2/{module}/src", True), f"changed module {module}, which did not compile"))
            cov["near"].append((_path(f"ui2/{module}/build.gradle.kts"), f"changed the build of module {module}"))
    elif kind == "vitest":
        if test_file:
            cov["direct"].append((_path(test_file), f"changed the failing test file {test_file}"))
            stem = os.path.basename(test_file).split(".")[0]
            cov["direct"].append((_rx(r"^ui2/frontend/src/(.+/)?" + re.escape(stem) + r"\.tsx?$"),
                                  f"changed {stem}, the module under test of {os.path.basename(test_file)}"))
            first = imports_of(tree, test_file) if tree else []
            for path in first:
                cov["direct"].append((_path(path), f"changed {path}, imported by {os.path.basename(test_file)}"))
            for path in first:
                for second in imports_of(tree, path):
                    if second not in first:
                        cov["near"].append((_path(second), f"changed {second}, used by code the test imports"))
    elif kind == "e2e":
        if test_file:
            cov["direct"].append((_path(test_file), f"changed the failing spec {test_file}"))
            cov["near"].append((_rx(r"^ui2/frontend/e2e/(?!.*\.spec\.ts$)[^/]+$"), "changed a shared e2e helper"))
        screen_code = failure.get("screen_code")
        if screen_code:
            label = f"screen {failure.get('screen')} (route {failure.get('route')})"
            cov["direct"].append((_path(screen_code), f"changed {screen_code}, the {label}"))
            parent = os.path.dirname(screen_code)
            if parent not in ("ui2/frontend/src/screens", "ui2/frontend/src"):
                cov["near"].append((_dir(parent, True), f"changed the directory of the {label}"))
            for path in imports_of(tree, screen_code) if tree else []:
                cov["near"].append((_path(path), f"changed {path}, used by the {label}"))
    elif kind == "tools":
        cov["near"].append((_rx(TOOLS_PATHS_RE), "changed project/docs paths the governance checks read"))
    anchor = test_file or failure.get("screen_code") or ""
    name, globs = module_of(module_map, anchor) if anchor else (None, [])
    for pattern in globs:
        cov["module"].append((("glob", pattern), f"changed module {name} of MODULE_MAP.yaml, which holds {anchor}"))
    text = (failure.get("message") or "") + "\n" + (failure.get("why") or "")
    for token in sorted(set(TEXT_TOKEN_RE.findall(text))):
        cov["text"].append((_rx(r"/" + re.escape(token) + r"[^/]*$"), f"the failure names {token}"))
    return cov


def _hit(matcher, path):
    kind, value = matcher
    return bool(value.search(path)) if kind == "re" else _glob_match(value, path)


def assess(failure, items, tree, module_map):
    """{'tier', 'items': [names], 'reasons': {name: reason}} -- the strongest tier any item matches."""
    cov = coverage(failure, tree, module_map)
    for tier in TIERS:
        reasons = {}
        for item in items:
            for matcher, reason in cov[tier]:
                path = next((p for p in item["changed"] if _hit(matcher, p)), None)
                if path:
                    reasons[item["name"]] = reason if path in reason else f"{reason} ({path})"
                    break
        if reasons:
            return {"tier": tier, "items": [i["name"] for i in items if i["name"] in reasons], "reasons": reasons}
    return {"tier": None, "items": [], "reasons": {}}


def short_test(failure):
    """A space-free test label for a log line."""
    test = failure.get("test_id") or failure.get("kind") or "?"
    if failure.get("kind") == "vitest":
        test = test.split(" > ", 1)[0]
    return re.sub(r"\s+", "_", test)[:160]


def runnable(failure):
    kind = failure.get("kind")
    if kind == "java":
        return bool(failure.get("module") and failure.get("class"))
    if kind == "compile":
        return bool(failure.get("module"))
    if kind == "vitest":
        return bool(failure.get("file"))
    if kind == "tools":
        return True
    if kind == "e2e":
        return bool(failure.get("file") and (os.environ.get("NEXUS_ISOLATE_E2E_CMD") or os.environ.get("NEXUS_ISOLATE_CMD")))
    return False


def decide(failures, items, tree=None, module_map=None, why=""):
    """The decision for a failed batch: blame, isolate, requeue, last_resort (item names) and the unresolved tests."""
    module_map = module_map or []
    names = [i["name"] for i in items]
    failures = [dict(f) for f in failures]
    if not failures and why:
        failures = [{"kind": "text", "test_id": "failure-text", "why": why}]
    for failure in failures:
        failure.setdefault("why", why)
    decision = {"blame": [], "unresolved": [], "isolate": [], "requeue": [], "last_resort": [], "isolate_tests": [],
                "notes": []}
    if len(items) == 1:
        first = failures[0] if failures else {"test_id": "-"}
        decision["blame"].append({"item": names[0], "test": short_test(first), "reason": "the only item of the batch"})
        return decision
    for failure in failures:
        verdict = assess(failure, items, tree, module_map)
        if len(verdict["items"]) == 1:
            item = verdict["items"][0]
            decision["blame"].append({"item": item, "test": short_test(failure),
                                      "reason": f"{verdict['tier']}: {verdict['reasons'][item]}"})
        else:
            candidates = verdict["items"] or names
            why_text = (f"{len(candidates)} items match in tier {verdict['tier']}" if verdict["items"]
                        else "no item changed code it covers")
            decision["unresolved"].append({"failure": failure, "candidates": candidates, "why": why_text})
    blamed = []
    for b in decision["blame"]:
        if b["item"] not in blamed:
            blamed.append(b["item"])
    isolate, last = [], []
    for entry in decision["unresolved"]:
        rest = [n for n in entry["candidates"] if n not in blamed]
        decision["notes"].append(f"{short_test(entry['failure'])}: {entry['why']}"
                                 + (f"; candidates {' '.join(rest)}" if rest else "; covered by the blamed item(s)"))
        if not rest:
            continue
        target = isolate if runnable(entry["failure"]) else last
        for n in rest:
            if n not in target:
                target.append(n)
        if runnable(entry["failure"]):
            decision["isolate_tests"].append(entry["failure"])
    # One item cannot be both isolated and split: a candidate of a test that cannot run alone is split.
    isolate = [n for n in isolate if n not in last]
    if len(last) == 1 and not decision["blame"] and not isolate:
        # A single candidate left for a test that cannot run alone is that test's only possible culprit.
        decision["blame"].append({"item": last[0], "test": "-", "reason": "the only item left that the failure can be"})
        blamed.append(last[0])
        last = []
    decision["isolate"] = [n for n in names if n in isolate]
    decision["last_resort"] = [n for n in names if n in last]
    decision["requeue"] = [n for n in names if n not in blamed and n not in isolate and n not in last]
    return decision


def render(decision):
    lines = [f"BLAME {b['item']} {b['test']} {b['reason']}" for b in decision["blame"]]
    lines += [f"ISOLATE {n}" for n in decision["isolate"]]
    lines += [f"LAST_RESORT {n}" for n in decision["last_resort"]]
    lines += [f"REQUEUE {n}" for n in decision["requeue"]]
    lines += [f"NOTE {n}" for n in decision["notes"]]
    return [re.sub(r"[\r\n]+", " ", line)[:400] for line in lines]


# ---- git helpers ----------------------------------------------------------------------------------------------------

def git(repo, *args, check=False, **kw):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=check, timeout=120, **kw)


def changed_paths(repo, branch, main):
    base = git(repo, "merge-base", branch, main).stdout.strip()
    if not base:
        return []
    return [p for p in git(repo, "diff", "--name-only", base, branch).stdout.splitlines() if p]


# ---- isolation ------------------------------------------------------------------------------------------------------

_LOCAL_LOCK = threading.Lock()
# `git worktree add/remove` rewrite shared repo state (.git/config, worktrees/); parallel threads collide on the config lock.
_WORKTREE_LOCK = threading.Lock()


def item_tree(repo, base, branch, workdir, label):
    """A detached worktree at <base> with only <branch>'s own diff applied and committed; (path, error)."""
    path = tempfile.mkdtemp(prefix=f"isolate-{label}-", dir=workdir)
    os.rmdir(path)
    with _WORKTREE_LOCK:
        added = git(repo, "worktree", "add", "-q", "--detach", path, base)
    if added.returncode:
        return None, "worktree add failed"
    mb = git(repo, "merge-base", branch, base).stdout.strip()
    diff = subprocess.run(["git", "-C", repo, "diff", "--binary", mb, branch], capture_output=True, timeout=120)
    if diff.returncode or not mb:
        return path, "item diff unreadable"
    applied = subprocess.run(["git", "-C", path, "apply", "-3", "--index"], input=diff.stdout, capture_output=True,
                             timeout=120)
    if applied.returncode:
        return path, "item diff does not apply on the batch's main"
    env = dict(os.environ, GIT_AUTHOR_NAME="ship-runner", GIT_COMMITTER_NAME="ship-runner",
               GIT_AUTHOR_EMAIL="isolate@localhost", GIT_COMMITTER_EMAIL="isolate@localhost")
    if subprocess.run(["git", "-C", path, "commit", "-q", "--no-verify", "--allow-empty", "-m", f"isolate {label}"],
                      capture_output=True, env=env, timeout=120).returncode:
        return path, "commit failed"
    return path, None


def drop_tree(repo, path):
    if path:
        with _WORKTREE_LOCK:
            git(repo, "worktree", "remove", "--force", path)
        shutil.rmtree(path, ignore_errors=True)


def groups(failures):
    """[(kind, selector, [test labels])]: one Gradle filter per Java class, one compile per module, one vitest file,
    one e2e spec, one tools check."""
    out = {}
    for f in failures:
        kind = f["kind"]
        if kind == "java":
            key = ("java", f"{f['module']}:{f['class'].split('$', 1)[0]}")
        elif kind == "compile":
            key = ("compile", f["module"])
        elif kind == "vitest":
            key = ("vitest", f["file"])
        elif kind == "e2e":
            key = ("e2e", f["file"])
        else:
            key = ("tools", "governance")
        out.setdefault(key, []).append(short_test(f))
    return [(k[0], k[1], v) for k, v in out.items()]


def _run(argv, cwd, timeout, env=None):
    try:
        res = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
        return res.returncode, (res.stdout or "") + (res.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except OSError as error:
        return 127, str(error)


def run_command_seam(cmd, wt, kind, selector):
    rc, _ = _run(shlex.split(cmd) + [wt, kind, selector], wt, LOCAL_TIMEOUT_S)
    return "PASS" if rc == 0 else "FAIL" if rc == 1 else "ERROR"


def run_local(wt, repo, kind, selector):
    """The exact failing test on this machine; one at a time (the Mac also runs the pretests)."""
    with _LOCAL_LOCK:
        if kind == "java":
            module, cls = selector.split(":", 1)
            gradle = os.environ.get("NEXUS_GRADLE", "./gradlew")
            rc, _ = _run([gradle, "--no-daemon", "-q", f":{module}:test", "--tests", cls], os.path.join(wt, "ui2"),
                         LOCAL_TIMEOUT_S)
        elif kind == "compile":
            gradle = os.environ.get("NEXUS_GRADLE", "./gradlew")
            rc, _ = _run([gradle, "--no-daemon", "-q", f":{selector}:testClasses"], os.path.join(wt, "ui2"),
                         LOCAL_TIMEOUT_S)
        elif kind == "vitest":
            front = os.path.join(wt, "ui2", "frontend")
            modules = os.path.join(repo, "ui2", "frontend", "node_modules")
            if not os.path.exists(os.path.join(front, "node_modules")) and os.path.isdir(modules):
                os.symlink(modules, os.path.join(front, "node_modules"))
            rc, _ = _run(["npx", "vitest", "run", os.path.relpath(selector, "ui2/frontend")], front, LOCAL_TIMEOUT_S)
        elif kind == "tools":
            rc, _ = _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *GOVERNANCE_TESTS], wt,
                         LOCAL_TIMEOUT_S)
        else:
            return "UNSUPPORTED"
    return "PASS" if rc == 0 else "ERROR" if rc in (124, 127) else "FAIL"


def run_hosta(wt, base, jobs):
    """One ui2-test pod for the item's Java modules and vitest (hosta_test_run.py, one shard). Returns
    {(kind, selector): status} for the jobs it ran, or None when the host cannot run this tree (local fallback)."""
    modules = sorted({sel.split(":", 1)[0] if kind == "java" else sel for kind, sel, _ in jobs if kind in ("java", "compile")})
    vitest = any(kind == "vitest" for kind, _, _ in jobs)
    if not modules and not vitest:
        return {}
    runner = os.environ.get("NEXUS_ISOLATE_HOSTA_RUNNER") or os.path.join(TOOLS_ROOT, "tools", "delivery", "hosta_test_run.py")
    argv = [sys.executable, runner, "--repo", wt, "--commit", "HEAD", "--base", base,
            "--java", "scoped" if modules else "none", "--timeout", str(HOSTA_TIMEOUT_S)]
    if modules:
        argv += ["--tasks", ",".join(f":{m}:test" for m in modules)]
    if vitest:
        argv.append("--vitest")
    env = dict(os.environ, NEXUS_TEST_SHARDS="1", NEXUS_TEST_VITEST_POD="0")
    rc, text = _run(argv, wt, HOSTA_TIMEOUT_S + 120, env=env)
    if rc == 3:
        return None
    try:
        result = json.loads([ln for ln in text.splitlines() if ln.startswith("{")][-1])
    except (IndexError, ValueError):
        result = {}
    status = result.get("status")
    failed = [n for p in ((result.get("summary") or {}).get("phases") or []) for n in (p.get("failed") or [])]
    out = {}
    for kind, sel, tests in jobs:
        if kind not in ("java", "compile", "vitest"):
            continue
        if status == "PASS":
            out[(kind, sel)] = "PASS"
        elif status == "FAIL":
            names = [t.split(".", 1)[0] if kind == "java" else t for t in tests]
            ours = kind == "compile" or not failed or any(any(n in f for n in names) for f in failed)
            out[(kind, sel)] = "FAIL" if ours else "PASS"
        else:
            out[(kind, sel)] = "ERROR"
    return out


def isolate_item(name, branch, plan, repo, base, workdir, backend, results):
    jobs = groups(plan["isolate_tests"])
    wt, error = item_tree(repo, base, branch, workdir, re.sub(r"[^A-Za-z0-9_-]", "", name)[-40:])
    try:
        if error:
            results[name] = ("ERROR", error, None)
            return
        statuses = {}
        seam = os.environ.get("NEXUS_ISOLATE_CMD")
        e2e_cmd = os.environ.get("NEXUS_ISOLATE_E2E_CMD")
        if seam:
            for kind, sel, _ in jobs:
                statuses[(kind, sel)] = run_command_seam(seam, wt, kind, sel)
        else:
            if backend == "hosta":
                hosted = run_hosta(wt, base, jobs)
                if hosted is not None:
                    statuses.update(hosted)
            for kind, sel, _ in jobs:
                if (kind, sel) in statuses:
                    continue
                if kind == "e2e":
                    statuses[(kind, sel)] = run_command_seam(e2e_cmd, wt, kind, sel) if e2e_cmd else "UNSUPPORTED"
                else:
                    statuses[(kind, sel)] = run_local(wt, repo, kind, sel)
        failed = [(k, s, t) for k, s, t in jobs if statuses.get((k, s)) == "FAIL"]
        if failed:
            results[name] = ("FAIL", f"{failed[0][0]} {failed[0][1]} fails on the item's own tree", failed[0][2][0])
        elif all(statuses.get((k, s)) == "PASS" for k, s, _ in jobs):
            results[name] = ("PASS", "the failing tests pass on the item's own tree", None)
        else:
            bad = [f"{k} {s}: {statuses.get((k, s))}" for k, s, _ in jobs if statuses.get((k, s)) != "PASS"]
            worst = "UNSUPPORTED" if all(statuses.get((k, s)) in ("PASS", "UNSUPPORTED") for k, s, _ in jobs) else "ERROR"
            results[name] = (worst, "; ".join(bad)[:200], None)
    finally:
        drop_tree(repo, wt)


def isolate(plan, repo, base, workdir=None, backend=None, out=sys.stdout):
    backend = backend or os.environ.get("NEXUS_ISOLATE_BACKEND") or (
        "hosta" if os.path.exists(os.path.expanduser("~/.config/nexus/hosta")) else "local")
    workdir = workdir or tempfile.gettempdir()
    results, threads = {}, []
    for name in plan["isolate"]:
        t = threading.Thread(target=isolate_item, args=(name, plan["branches"][name], plan, repo, base, workdir,
                                                        backend, results))
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    lines = []
    for name in plan["isolate"]:
        status, detail, _ = results.get(name, ("ERROR", "no result", None))
        lines.append(f"ITEM {name} {status} {detail}")
    culprits = [n for n in plan["isolate"] if results.get(n, ("ERROR",))[0] == "FAIL"]
    tests = " ".join(sorted({short_test(f) for f in plan["isolate_tests"]}))
    if culprits:
        for name in culprits:
            _, detail, test = results[name]
            lines.append(f"CULPRIT {name} {test or '-'} {detail}")
    elif all(results.get(n, ("ERROR",))[0] == "PASS" for n in plan["isolate"]):
        lines.append(f"FLAKY_OR_INTERACTION {tests}")
    else:
        lines.append("UNSUPPORTED " + "; ".join(f"{n}: {results.get(n, ('ERROR', 'no result'))[1]}"
                                                for n in plan["isolate"] if results.get(n, ("ERROR",))[0] != "PASS"))
    lines.append("DONE")
    for line in lines:
        out.write(re.sub(r"[\r\n]+", " ", line)[:400] + "\n")
    out.flush()
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("decide")
    d.add_argument("--record", required=True)
    d.add_argument("--repo", required=True)
    d.add_argument("--rev", default="")
    d.add_argument("--main", default="origin/main")
    d.add_argument("--item", action="append", default=[], help="NAME=BRANCH, in queue order")
    d.add_argument("--why", default="")
    d.add_argument("--plan-out", default="")
    i = sub.add_parser("isolate")
    i.add_argument("--plan", required=True)
    i.add_argument("--repo", required=True)
    i.add_argument("--base", required=True)
    i.add_argument("--workdir", default="")
    args = parser.parse_args(argv)
    if args.cmd == "isolate":
        try:
            with open(args.plan, encoding="utf-8") as handle:
                plan = json.load(handle)
        except (OSError, ValueError):
            print("UNSUPPORTED isolation plan unreadable\nDONE")
            return 0
        isolate(plan, args.repo, args.base, args.workdir or None)
        return 0
    items, branches = [], {}
    for spec in args.item:
        name, _, branch = spec.partition("=")
        items.append({"name": name, "branch": branch, "changed": changed_paths(args.repo, branch, args.main)})
        branches[name] = branch
    tree = fr.Tree(args.repo, args.rev) if args.rev else None
    failures = fr.load(args.record)["failures"]
    decision = decide(failures, items, tree, load_module_map(tree), args.why)
    if args.plan_out:
        with open(args.plan_out, "w", encoding="utf-8") as handle:
            json.dump(dict(decision, branches=branches), handle, indent=1, sort_keys=True)
    for line in render(decision):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
