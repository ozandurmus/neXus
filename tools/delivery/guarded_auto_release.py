#!/usr/bin/env python3
"""Guarded-path auto-release checker (PO decision 2026-12-06, docs/design/PO_DECISION_RECORD_2026_12_06_GUARDED_PATH_AUTO_RELEASE.md).

A lane whose lane-harness result is HELD_FOR_PO only because of the `guarded_paths` check is released to the ship queue
when its diff passes the five rules of that record; everything else stays held for a person. Called by
tools/delivery/ops/harness-gate.sh on exit 20:

    guarded_auto_release.py --report <harness report json> --worktree <lane worktree> [--base-ref origin/main]

Prints one line, `RELEASE rules:<short list>` (exit 0) or `HOLD <reason>; <reason>...` (exit 1, also for any error: the
checker fails closed). It reads the report and the lane diff against its merge base with the base ref; it changes nothing.

Rules (every one must hold):
  r1 report   no check with status fail/error/conflict; `held` only on guarded_paths (and at least that one).
  r2 registry added lines in ActionRegistry.java and security/routes/*.java grant nothing to viewer/aiview/replay_viewer
              (no VIEWER, REPLAY_VIEWER or aiview token, no `Optional.empty()` = open to every session); additions only
              (no removed or changed non-blank, non-comment line, no deleted file).
  r3 untouched ActionClass.java, ui2/capability-registry/**, failover, credential*/trust/ssh code, the network device
              command gate files, .github/**, tools/delivery/ops/**, and the pipeline's own gate files (HARDENED below).
  r4 migrate  only new files under db/migration/, none modified/deleted/renamed, every new version above the highest on the
              base ref.
  r5 tools    other tools/delivery files (e.g. project_queue.py) are allowed; their tests are covered by rule 1.
Any other guarded path (deploy/, scripts/, top-level security/, sanitizer, authz/transport/redaction/lease/admission,
Allowlist/GateRegistry, other files in a security/ package ...) is outside the released classes: HOLD.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

RELEASED_RULES = "r1-report,r2-registry-additions,r3-untouched,r4-migrations,r5-tools"
FALLBACK_GUARDED = (r"^(\.github/|\.githooks/|deploy/|scripts/|tools/delivery/|security/|ui2/service/src/main/resources/db/migration/"
                    r"|ui2/capability-registry/src/main/resources/capabilities/|ui2/sanitizer/)"
                    r"|^ui2/[^/]+/src/main/java/.*/(transport|credential|failover|authz|redaction|security|lease|admission)/"
                    r"|Allowlist\.java$|GateRegistry")

BAD_STATUS = {"fail", "error", "conflict", "no_change", "agent_permission", "agent_infra"}
REGISTRY_RE = re.compile(r"^ui2/service/src/main/java/.+/security/ActionRegistry\.java$")
ROUTES_RE = re.compile(r"^ui2/service/src/main/java/.+/security/routes/[^/]+\.java$")
MIGRATION_RE = re.compile(r"^(?P<dir>(?:.*/)?db/migration)/(?P<name>[^/]+)$")
VERSION_RE = re.compile(r"^V(\d+)__.+\.sql$")
VIEWER_RE = re.compile(r"viewer|aiview", re.IGNORECASE)
OPEN_RE = re.compile(r"Optional\.empty\(\)")

# Rule 3: paths that always keep a lane held.
NEVER = [
    ("ActionClass", re.compile(r"(^|/)ActionClass\.java$")),
    ("capability-registry", re.compile(r"^ui2/capability-registry/")),
    ("failover", re.compile(r"^ui2/(worker|service)/.*/failover/|^ui2/.*/src/.*/failover/")),
    ("credential/trust/ssh", re.compile(r"(^|/)(credential[^/]*|trust|ssh)/")),
    ("device command gate", re.compile(r"GateRegistry|Allowlist\.java$|gate_registry|command[_-]?gate", re.IGNORECASE)),
    (".github", re.compile(r"^\.github/")),
    ("tools/delivery/ops", re.compile(r"^tools/delivery/ops/")),
]
# Hardening beyond the letter of rule 3: the pipeline's own gates and manifest never release themselves.
HARDENED = re.compile(r"^tools/delivery/(checks\.yaml|lane_harness\.py|guarded_auto_release\.py|nexus_[a-z_]*gate\.py|"
                      r"nexus_po_[a-z_]+\.py|nexus_worker_prepush\.py)$")


class Checker:
    def __init__(self, report: dict, worktree: Path, base_ref: str):
        self.report, self.wt, self.base_ref = report, worktree, base_ref
        self.reasons: list[str] = []

    def git(self, *args: str) -> str:
        r = subprocess.run(["git", "-C", str(self.wt), *args], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("git %s failed: %s" % (" ".join(args[:2]), r.stderr.strip()[:120]))
        return r.stdout

    def no(self, why: str) -> None:
        self.reasons.append(why)

    # ---- rule 1 -----------------------------------------------------------------------------------------------------
    def rule1(self) -> None:
        checks = self.report.get("checks")
        if not isinstance(checks, list) or not checks:
            return self.no("r1: the report has no checks")
        held = [c.get("id") for c in checks if c.get("status") == "held"]
        if held != ["guarded_paths"]:
            self.no("r1: held checks are %s, not only guarded_paths" % (held or "none"))
        bad = [str(c.get("id")) + "=" + str(c.get("status")) for c in checks if c.get("status") in BAD_STATUS]
        if bad:
            self.no("r1: check(s) not clean: " + ", ".join(bad[:6]))
        head = self.report.get("head")
        if head and head != self.git("rev-parse", "HEAD").strip():
            self.no("r1: the report belongs to another head than the lane's")

    # ---- diff -------------------------------------------------------------------------------------------------------
    def diff(self) -> tuple[list[tuple[str, str]], str]:
        mb = self.git("merge-base", self.base_ref, "HEAD").strip()
        rows = []
        for line in self.git("diff", "--name-status", "--no-renames", mb, "HEAD").splitlines():
            status, _, path = line.partition("\t")
            rows.append((status[:1], path))
        return rows, mb

    def guarded_regex(self, mb: str) -> re.Pattern:
        try:
            text = self.git("show", "%s:tools/delivery/checks.yaml" % mb)
        except RuntimeError:
            return re.compile(FALLBACK_GUARDED)
        m = re.search(r"^guarded_paths:\s*'(.*)'\s*$", text, re.MULTILINE)
        return re.compile(m.group(1).replace("''", "'") if m else FALLBACK_GUARDED)

    # ---- rules 2-5 --------------------------------------------------------------------------------------------------
    def rule2(self, path: str, status: str, mb: str) -> None:
        if status == "D":
            return self.no("r2: %s deleted (additions only)" % path)
        patch = self.git("diff", "--unified=0", "--no-color", mb, "HEAD", "--", path)
        for line in patch.splitlines():
            if line.startswith("+++") or line.startswith("---"):
                continue
            if line.startswith("+"):
                body = line[1:]
                if VIEWER_RE.search(body):
                    self.no("r2: %s adds a viewer/aiview token: %s" % (path, body.strip()[:80]))
                elif OPEN_RE.search(body):
                    self.no("r2: %s adds Optional.empty() (open to every session): %s" % (path, body.strip()[:80]))
            elif line.startswith("-"):
                body = line[1:].strip()
                if body and not body.startswith(("//", "*", "/*")):
                    self.no("r2: %s removes or changes a line (additions only): %s" % (path, body[:80]))

    def rule4(self, rows: list[tuple[str, str]], mb: str) -> None:
        by_dir: dict[str, list[str]] = {}
        for status, path in rows:
            m = MIGRATION_RE.match(path)
            if not m:
                continue
            name = m.group("name")
            if status != "A":
                self.no("r4: existing migration %s %s" % (name, "deleted" if status == "D" else "modified"))
            elif not VERSION_RE.match(name):
                self.no("r4: migration %s does not follow V<version>__<name>.sql" % name)
            else:
                by_dir.setdefault(m.group("dir"), []).append(name)
        for d, names in by_dir.items():
            listing = self.git("ls-tree", "--name-only", self.base_ref, d + "/").splitlines()
            top = max((int(VERSION_RE.match(Path(p).name).group(1)) for p in listing if VERSION_RE.match(Path(p).name)),
                      default=0)
            versions = [int(VERSION_RE.match(n).group(1)) for n in names]
            low = sorted(v for v in versions if v <= top)
            if low:
                self.no("r4: migration version(s) %s not above %s's V%d" % (
                    ", ".join("V%d" % v for v in low), self.base_ref, top))
            if len(set(versions)) != len(versions):
                self.no("r4: two new migrations share a version")

    def run(self) -> bool:
        self.rule1()
        rows, mb = self.diff()
        if not rows:
            self.no("the lane has no diff against %s" % self.base_ref)
        guarded = self.guarded_regex(mb)
        for status, path in rows:
            for label, rx in NEVER:
                if rx.search(path):
                    self.no("r3: %s touches %s (%s)" % (path, label, "never auto-released"))
                    break
            else:
                if HARDENED.match(path):
                    self.no("r3: %s is a pipeline gate file (never auto-released)" % path)
                elif REGISTRY_RE.match(path) or ROUTES_RE.match(path):
                    self.rule2(path, status, mb)
                elif MIGRATION_RE.match(path):
                    pass   # rule 4, below
                elif path.startswith("tools/delivery/"):
                    pass   # rule 5
                elif guarded.search(path):
                    self.no("guarded path outside the released classes: %s" % path)
        self.rule4(rows, mb)
        return not self.reasons


def evaluate(report: dict, worktree: Path, base_ref: str = "origin/main") -> tuple[bool, list[str], int]:
    """(release, reasons, guarded count). Fails closed: any error is a HOLD."""
    try:
        checker = Checker(report, worktree, base_ref)
        ok = checker.run()
        rows, mb = checker.diff()
        rx = checker.guarded_regex(mb)
        n = sum(1 for _, p in rows if rx.search(p))
        return ok, checker.reasons, n
    except Exception as error:   # noqa: BLE001 - a checker that cannot decide holds
        return False, ["checker error: %s" % str(error)[:160]], 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--report", required=True)
    ap.add_argument("--worktree", required=True)
    ap.add_argument("--base-ref", default="origin/main")
    args = ap.parse_args(argv)
    try:
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print("HOLD checker error: report unreadable (%s)" % type(error).__name__)
        return 1
    ok, reasons, guarded = evaluate(report, Path(args.worktree), args.base_ref)
    if ok:
        print("RELEASE rules:%s guarded:%d" % (RELEASED_RULES, guarded))
        return 0
    print("HOLD " + "; ".join(reasons[:6]) + (" (+%d more)" % (len(reasons) - 6) if len(reasons) > 6 else ""))
    return 1


if __name__ == "__main__":
    sys.exit(main())
