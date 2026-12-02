#!/usr/bin/env python3
"""Structured failure record of a failed ship: failures.json beside the ship log (PO 2026-12-02 10:05, lane G1616).

A failed batch used to leave only a 400-character reason line and grep-able log text, so the runner blamed by file name
or split the batch and re-shipped halves (each try a 40-50 minute ship). Every pretest and preview failure now lands in
one JSON file, <logs>/ship-<ID>.failures.json, that failure_blame.py reads to name the culprit item directly:

  {"schema": 1, "failures": [
    {"kind": "java",    "phase": "pretest", "test_id": "FooServiceTest.rejectsEmpty", "class": "a.b.FooServiceTest",
     "name": "rejectsEmpty", "module": "service", "file": "ui2/service/src/test/java/a/b/FooServiceTest.java",
     "message": "<first lines of the failure>"},
    {"kind": "vitest",  "phase": "pretest", "test_id": "tests/ZoneMatrixStepTwo.test.tsx > step two > lists",
     "file": "ui2/frontend/tests/ZoneMatrixStepTwo.test.tsx", "message": "..."},
    {"kind": "compile", "phase": "pretest", "test_id": ":service:compileTestJava", "module": "service"},
    {"kind": "tools",   "phase": "pretest", "test_id": "tools-check", "message": "..."},
    {"kind": "e2e",     "phase": "preview", "test_id": "e2e/screens.spec.ts:110", "file": "ui2/frontend/e2e/screens.spec.ts",
     "line": 110, "title": "...", "screen": "zone_matrix", "route": "/?screen=zone_matrix",
     "screen_code": "ui2/frontend/src/screens/zonematrix/ZoneMatrixScreen.tsx"}]}

Writers (each merges into the record under a lock; the same test is never listed twice):
  failure_record.py java    <ui2-dir> --record F     jt.sh, while the pretest worktree still holds the JUnit XML
  failure_record.py vitest  <vitest-log> --record F  jt.sh, from the default-reporter vitest log
  failure_record.py collect --record F [--pretest-out P] [--ship-log S] [--why TEXT] [--repo R --rev REV]
      ship-runner.sh, when the batch has failed: adds what the logs name and the structured writers did not record
      (preview e2e titles, a reused harness smoke, a pretest that crashed), and fills in the test file, the e2e screen
      and route from the shipped tree REV.
  failure_record.py show F                           one line per failure (status, diagnostics)

Only text the test runners wrote is kept, clipped (20 lines, 1500 characters per failure); worktree prefixes are cut
to repository-relative paths, lines naming a token/password/secret are dropped and an IPv4 address outside the
documentation ranges is masked. Never raises on unreadable input: a writer that cannot read writes nothing.
"""
import argparse
import contextlib
import fcntl
import glob
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

SCHEMA = 1
MAX_LINES = 20
MAX_CHARS = 1500
MAX_FAILURES = 60
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
SECRETISH_RE = re.compile(r"(token|password|passwd|secret|authorization:|bearer )", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
DOC_NETS = ("192.0.2.", "198.51.100.", "203.0.113.", "127.0.0.", "0.0.0.")
WORKTREE_RE = re.compile(r"(file://)?[^\s()\"'`<>]*?/((nexus-q-|pretest-wt-ship-|isolate-)[^/\s]+|nexus-shiprun|workspace)/")
JAVA_FAIL_RE = re.compile(r"^FAIL ([A-Za-z0-9_$]+)\.([^\s|]+) \| ?(.*)$")
COMPILE_RE = re.compile(r"FAIL COMPILE .*?:([a-z0-9-]+):(compile(?:Test)?Java)")
VITEST_HEADER_RE = re.compile(r"^\s*FAIL\s{1,3}((?:tests|src|e2e)/\S+\.(?:test|spec)\.tsx?)(?:\s+>\s+(.*?))?\s*(?:\[.*\])?\s*$")
VITEST_GATE_RE = re.compile(r"vitest-FAIL .*?((?:tests|src)/\S+\.test\.tsx?)")
TOOLS_FAIL_RE = re.compile(r"^tools-FAIL\b ?(.*)$")
PREVIEW_RE = re.compile(r"^PREVIEW E2E FAILED TEST: (e2e/[A-Za-z0-9_.-]+\.spec\.ts):(\d+) (.{1,300})$")
SCREEN_PARAM_RE = re.compile(r"screen=([a-z_]+)")
GOTO_RE = re.compile(r"goto\(\s*[`'\"]([^`'\"]{1,200})[`'\"]")
TEST_START_RE = re.compile(r"^\s*(test|it)(\.\w+)?\(")
FRONTEND = "ui2/frontend"


# ---- text hygiene ---------------------------------------------------------------------------------------------------

def _mask_ip(match):
    text = match.group(0)
    if text.startswith(DOC_NETS) or any(int(p) > 255 for p in match.groups()):
        return text
    return "<ip>"


def clean(text, limit_lines=MAX_LINES, limit_chars=MAX_CHARS):
    """Runner text made safe to keep: ANSI codes, worktree prefixes, secret-ish lines and real-looking IPv4s removed."""
    lines = []
    for line in ANSI_RE.sub("", text or "").splitlines():
        if SECRETISH_RE.search(line):
            continue
        line = IPV4_RE.sub(_mask_ip, WORKTREE_RE.sub("", line)).rstrip()
        lines.append(line)
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    more = len(lines) - limit_lines
    out = "\n".join(lines[:limit_lines])
    if more > 0:
        out += f"\n... ({more} more lines)"
    return out[:limit_chars]


# ---- readers --------------------------------------------------------------------------------------------------------

def java_records(ui2_dir):
    """Failing Java tests of <ui2-dir>/*/build/test-results/test/*.xml (after jt_java_results.py's allowlisted re-runs)."""
    out = []
    root_dir = os.path.dirname(os.path.abspath(ui2_dir))
    for path in sorted(glob.glob(os.path.join(ui2_dir, "*", "build", "test-results", "test", "*.xml"))):
        module = os.path.relpath(path, ui2_dir).split(os.sep)[0]
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError):
            out.append({"kind": "java", "test_id": os.path.basename(path), "module": module,
                        "message": "result file unreadable"})
            continue
        for case in root.iter("testcase"):
            for node in list(case.findall("failure")) + list(case.findall("error")):
                cls = case.get("classname") or "?"
                outer = cls.split("$", 1)[0]
                rel = os.path.join("ui2", module, "src", "test", "java", *outer.split(".")) + ".java"
                if not os.path.exists(os.path.join(root_dir, rel)):
                    found = glob.glob(os.path.join(ui2_dir, module, "src", "test", "**", outer.rsplit(".", 1)[-1] + ".java"),
                                      recursive=True)
                    rel = os.path.relpath(found[0], root_dir) if found else rel
                message = node.get("message") or ""
                text = (node.text or "").strip("\n")
                if message and not text.startswith(message.splitlines()[0] if message.splitlines() else message):
                    text = message + "\n" + text
                out.append({"kind": "java", "test_id": f"{outer.rsplit('.', 1)[-1]}.{case.get('name')}", "class": cls,
                            "name": case.get("name"), "module": module, "file": rel.replace(os.sep, "/"),
                            "message": clean(text or message or "(no message)")})
    return out


def vitest_records(text):
    """Failed tests and suites of a default-reporter vitest log, each with the first lines below its header."""
    lines = [ANSI_RE.sub("", ln) for ln in (text or "").splitlines()]
    start = next((i for i, ln in enumerate(lines) if re.search(r"Failed (Tests|Suites)\b", ln) and "⎯" in ln), None)
    out = []
    if start is not None:
        i = start + 1
        while i < len(lines):
            header = VITEST_HEADER_RE.match(lines[i])
            if not header:
                i += 1
                continue
            j = i + 1
            while j < len(lines) and not re.match(r"^\s*⎯{3,}", lines[j]) and not VITEST_HEADER_RE.match(lines[j]):
                j += 1
            out.append(_vitest_record(header.group(1), header.group(2), clean("\n".join(lines[i + 1:j]))))
            i = j
    if not out:   # no failure section (a crash, or the jt.sh grep of the log): the FAIL lines alone
        for line in lines:
            header = VITEST_HEADER_RE.match(line)
            if header:
                out.append(_vitest_record(header.group(1), header.group(2), ""))
    return out


def _vitest_record(path, title, message):
    test_id = path + (f" > {title}" if title else "")
    return {"kind": "vitest", "test_id": test_id, "file": f"{FRONTEND}/{path}", "title": title or "",
            "message": message}


def pretest_text_records(text):
    """What the jt.sh output (pretest-ship-<ID>.out, or the verdict/why line) names: Java FAIL lines, compile failures,
    vitest FAIL lines and the tools check."""
    out = []
    for raw in (text or "").splitlines():
        line = ANSI_RE.sub("", raw).strip()
        for part in re.split(r"(?=FAIL COMPILE )|(?=\bFAIL [A-Za-z0-9_$]+\.[^\s|]+ \|)", line):
            part = part.strip().rstrip(")")
            java = JAVA_FAIL_RE.match(part)
            if java and java.group(1) != "COMPILE":
                out.append({"kind": "java", "test_id": f"{java.group(1)}.{java.group(2)}", "class": java.group(1),
                            "name": java.group(2), "message": clean(java.group(3))})
                continue
            compiled = COMPILE_RE.search(part)
            if compiled:
                out.append({"kind": "compile", "test_id": f":{compiled.group(1)}:{compiled.group(2)}",
                            "module": compiled.group(1), "message": clean(part)})
        header = VITEST_HEADER_RE.match(line)
        if header:
            out.append(_vitest_record(header.group(1), header.group(2), ""))
        for gate in VITEST_GATE_RE.finditer(line):
            out.append(_vitest_record(gate.group(1), None, clean(line)))
        tools = TOOLS_FAIL_RE.match(line)
        if tools:
            out.append({"kind": "tools", "test_id": "tools-check", "message": clean(tools.group(1) or line)})
    return out


def preview_records(text):
    """Preview e2e failures the ship log names (standalone_orchestrate.py prints spec:line and the spec's own title)."""
    out = []
    for line in (text or "").splitlines():
        match = PREVIEW_RE.match(line.strip())
        if match:
            spec, number, title = match.group(1), int(match.group(2)), match.group(3).strip()
            out.append({"kind": "e2e", "phase": "preview", "test_id": f"{spec}:{number}", "file": f"{FRONTEND}/{spec}",
                        "line": number, "title": clean(title, 1, 300), "message": ""})
    return out


# ---- enrichment from the shipped tree -------------------------------------------------------------------------------

class Tree:
    """Read-only view of one commit of a repository (git ls-tree / git show), cached."""

    def __init__(self, repo, rev):
        self.repo, self.rev, self._files, self._blobs = repo, rev, None, {}

    def files(self):
        if self._files is None:
            self._files = []
            if self.repo and self.rev:
                try:
                    res = subprocess.run(["git", "-C", self.repo, "ls-tree", "-r", "--name-only", self.rev],
                                         capture_output=True, text=True, timeout=60)
                    if res.returncode == 0:
                        self._files = res.stdout.splitlines()
                except (OSError, subprocess.SubprocessError):
                    pass
        return self._files

    def read(self, path):
        if path not in self._blobs:
            self._blobs[path] = ""
            if self.repo and self.rev:
                try:
                    res = subprocess.run(["git", "-C", self.repo, "show", f"{self.rev}:{path}"], capture_output=True,
                                         text=True, timeout=60)
                    if res.returncode == 0:
                        self._blobs[path] = res.stdout
                except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
                    pass
        return self._blobs[path]


def screen_table(tree):
    """{screen id: component module path} from ui2/frontend/src/App.tsx (PRODUCT_SCREENS and its lazy imports)."""
    app = tree.read(f"{FRONTEND}/src/App.tsx")
    imports = {m.group(1): m.group(2) for m in
               re.finditer(r"const (\w+) = lazyNamed\(\(\) => import\(\"\./([^\"]+)\"\)", app)}
    block = re.search(r"PRODUCT_SCREENS[^{]*\{(.*?)\n\};", app, re.S)
    table = {}
    for match in re.finditer(r"^\s*([a-z_]+):\s*(\w+),", block.group(1) if block else "", re.M):
        target = imports.get(match.group(2))
        if target:
            table[match.group(1)] = resolve_module(tree, f"{FRONTEND}/src/{target}") or f"{FRONTEND}/src/{target}.tsx"
    if "/estate" in app or tree.read(f"{FRONTEND}/src/estate/EstateApp.tsx"):
        table.setdefault("estate", f"{FRONTEND}/src/estate/EstateApp.tsx")
    return table


def resolve_module(tree, base):
    """The file a relative TypeScript import names (base without extension), or None."""
    files = set(tree.files())
    for suffix in ("", ".tsx", ".ts", "/index.tsx", "/index.ts", ".js", ".mjs"):
        if base + suffix in files:
            return base + suffix
    return None


def _norm(text):
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def e2e_screen(record, tree):
    """Fill screen, route and screen_code of an e2e record from its spec source (the failing test's body first, then
    its title) and the App.tsx screen table. Unknown stays unknown: nothing is guessed when nothing names a screen."""
    source = tree.read(record["file"]).splitlines()
    table = screen_table(tree)
    start = max(0, int(record.get("line") or 1) - 1)
    end = start + 1
    while end < len(source) and end - start < 120 and not TEST_START_RE.match(source[end]):
        end += 1
    body = "\n".join(source[start:end])
    screen = route = None
    for match in SCREEN_PARAM_RE.finditer(body):
        if match.group(1) in table:
            screen = match.group(1)
            break
    goto = GOTO_RE.search(body)
    if goto:
        route = goto.group(1)
        if route.startswith("/estate"):
            screen = screen or "estate"
    if screen is None:
        title = _norm(record.get("title"))
        for sid in sorted(table, key=len, reverse=True):
            stem = _norm(os.path.basename(table[sid]).split(".")[0].replace("Screen", ""))
            if len(_norm(sid)) >= 5 and (_norm(sid) in title or (len(stem) >= 5 and stem in title)):
                screen = sid
                break
    if screen:
        record["screen"] = screen
        record["route"] = route or ("/?screen=" + screen if screen != "estate" else "/estate")
        record["screen_code"] = table.get(screen)
    elif route:
        record["route"] = route
    return record


def enrich(records, tree):
    """Test file paths for Java records named by simple class only; screen/route for e2e records."""
    files = tree.files() if tree else []
    for record in records:
        if record["kind"] == "java" and not record.get("file"):
            simple = (record.get("class") or "").rsplit(".", 1)[-1].split("$", 1)[0]
            hits = [p for p in files if p.endswith(f"/{simple}.java") and "/src/test/" in p]
            if len(hits) == 1:
                record["file"] = hits[0]
                record["module"] = hits[0].split("/")[1] if hits[0].startswith("ui2/") else None
                package = hits[0].split("/src/test/java/", 1)[-1][:-len(".java")].replace("/", ".")
                record["class"] = package
        if record["kind"] == "e2e" and tree and not record.get("screen"):
            e2e_screen(record, tree)
    return records


# ---- the record file ------------------------------------------------------------------------------------------------

def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict) and isinstance(data.get("failures"), list):
            return data
    except (OSError, ValueError):
        pass
    return {"schema": SCHEMA, "failures": []}


def _key(record):
    return (record.get("kind"), record.get("test_id"))


def merge(existing, new):
    """New records appended unless the same (kind, test_id) is listed; a listed one gains the fields it lacked.
    A record named only by simple class (from log text) matches the structured one of the same test."""
    out = list(existing)
    for record in new:
        same = next((r for r in out if _key(r) == _key(record)), None)
        if same is None:
            if len(out) >= MAX_FAILURES:
                continue
            out.append(dict(record))
            continue
        for key, value in record.items():
            if value not in (None, "") and same.get(key) in (None, ""):
                same[key] = value
    return out


@contextlib.contextmanager
def _locked(path):
    with open(path + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def update(path, records, phase=None):
    """Merge records into the record file (created when missing) under a lock; returns the merged list."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    for record in records:
        if phase and not record.get("phase"):
            record["phase"] = phase
    with _locked(path):
        data = load(path)
        data["schema"] = SCHEMA
        data["failures"] = merge(data["failures"], records)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=1, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, path)
    try:
        os.remove(path + ".lock")
    except OSError:
        pass
    return data["failures"]


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except (OSError, TypeError):
        return ""


def summary_lines(data):
    lines = []
    for r in data.get("failures", []):
        where = r.get("file") or r.get("module") or "-"
        extra = f" screen={r['screen']} route={r.get('route')}" if r.get("screen") else ""
        lines.append(f"FAILURE {r.get('kind')} {r.get('test_id')} {where}{extra}")
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    java = sub.add_parser("java")
    java.add_argument("ui2")
    vitest = sub.add_parser("vitest")
    vitest.add_argument("log")
    collect = sub.add_parser("collect")
    collect.add_argument("--pretest-out", default="")
    collect.add_argument("--ship-log", default="")
    collect.add_argument("--why", default="")
    collect.add_argument("--repo", default="")
    collect.add_argument("--rev", default="")
    for p in (java, vitest, collect):
        p.add_argument("--record", required=True)
    show = sub.add_parser("show")
    show.add_argument("record")
    args = parser.parse_args(argv)
    if args.cmd == "show":
        for line in summary_lines(load(args.record)):
            print(line)
        return 0
    if args.cmd == "java":
        update(args.record, java_records(args.ui2), "pretest")
    elif args.cmd == "vitest":
        update(args.record, vitest_records(_read(args.log)), "pretest")
    else:
        found = (pretest_text_records(_read(args.pretest_out)) + pretest_text_records(args.why))
        for record in found:
            record.setdefault("phase", "pretest")
        found += preview_records(_read(args.ship_log))
        # The structured records jt.sh wrote lead; log text only adds what they lack (same kind + test_id = same test).
        merged = merge(load(args.record)["failures"], found)
        tree = Tree(args.repo, args.rev) if args.repo and args.rev else None
        records = update(args.record, enrich(merged, tree) if tree else merged)
        for line in summary_lines({"failures": records}):
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
