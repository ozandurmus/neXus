#!/usr/bin/env python3
"""Compact pipeline snapshot for the HOST-A watchdog (docs/design/PIPELINE_WATCHDOG_2026_12_02.md, DRAFT).

Mac side. Reads the runner state directory (lane-queue/, ship-queue/, logs/) and writes ONE small JSON file:
only allowlisted keys, only lane/batch names, epoch-second times. No hostnames, addresses, paths, commit text or
log text ever enters the snapshot (the failure class is a fixed token). `--push` also sends it to the host named by
NEXUS_HOST or the first line of ~/.config/nexus/hosta (the target hosta_deploy.sh uses), bounded to 15 s; every
failure is ignored, because the runners must never wait on the watchdog.

  pipeline_state.py [--state DIR] [--out FILE] [--push]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hosta_ssh  # noqa: E402

SCHEMA = 1
PUSH_TIMEOUT_S = 15
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
LOG_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ")
FAILED_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) FAILED batch/([A-Za-z0-9._-]+): ?(.*)$")
FAILURE_WINDOW_S = 6 * 3600

TOP_KEYS = frozenset({
    "schema", "generated_at", "ship_runner_last_log_at", "lane_runner_last_log_at", "inflight", "queue_depth",
    "held_count", "failed_count", "lanes_running", "runnable_briefs", "runnable_count", "last_shipped_at",
    "switches", "recent_failures",
})
INFLIGHT_KEYS = frozenset({"batch", "started_at", "done", "done_at", "items"})
SWITCH_KEYS = frozenset({"name", "scope", "since", "expires_at", "lines"})
FAILURE_KEYS = frozenset({"at", "class", "batch"})
FAILURE_CLASSES = ("github", "network", "security_gate", "unit_tests", "preview_e2e", "merge", "other")
SWITCH_FILES = (("ship-queue", "PAUSED"), ("lane-queue", "PAUSED"), ("ship-queue", "PO_HOLD"),
                ("lane-queue", "PO_HOLD"), ("lane-queue", "NO_REFILL"))

_ADDR_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w.-]+|\b[\w-]+(?:\.[\w-]+){2,}\b|(?:/[\w.-]+){2,}")
_KV_RE = re.compile(r"(?:expires|until)[=: ]+\s*(\S+)", re.I)


def _name(s: str) -> str | None:
    return s if NAME_RE.match(s or "") else None


def _field(path: Path, key: str) -> str:
    try:
        lines = [ln for ln in path.read_text(errors="replace").splitlines() if ln.startswith(key + "=")]
    except OSError:
        return ""
    return lines[-1].split("=", 1)[1].strip() if lines else ""


def _mtime(p: Path) -> int:
    try:
        return int(p.stat().st_mtime)
    except OSError:
        return 0


def _parse_when(s: str) -> int:
    """Epoch seconds from an ISO 8601 stamp (with or without offset) or an epoch; 0 when unparseable."""
    s = s.strip()
    if re.fullmatch(r"\d{9,11}", s):
        return int(s)
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            d = datetime.strptime(s.replace("Z", "+0000") if fmt.endswith("%z") else s, fmt)
            return int(d.timestamp()) if d.tzinfo else int(time.mktime(d.timetuple()))
        except ValueError:
            continue
    return 0


def _log_tail(path: Path) -> list[str]:
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 400_000))
            return f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []


def _last_log_time(path: Path) -> int:
    for ln in reversed(_log_tail(path)[-200:]):
        m = LOG_TS_RE.match(ln)
        if m:
            return _parse_when(m.group(1))
    return _mtime(path)


def classify_failure(why: str) -> str:
    w = why.lower()
    if "security gate" in w or "security pregate" in w:
        return "security_gate"
    if "unit tests did not pass" in w:
        return "unit_tests"
    if "preview e2e" in w:
        return "preview_e2e"
    if re.search(r"api\.github\.com|graphql|http (429|5\d\d)|too many requests|bad gateway|pull request", w):
        return "github"
    if re.search(r"connection|timed out|\bssh\b|could not resolve|e2e.*infra", w):
        return "network"
    if re.search(r"not merged|rebase|conflict", w):
        return "merge"
    return "other"


def _after_resolve(sq: Path, d: str) -> str:
    for _ in range(5):
        if (sq / "done" / f"{d}.ship").exists():
            break
        nx = ""
        if (sq / "reland" / f"{d}.ship").exists():
            nx = _field(sq / "reland" / f"{d}.ship", "relanded_as")
        elif (sq / "failed" / f"{d}.ship").exists():
            nx = _field(sq / "failed" / f"{d}.ship", "relanded_as")
        elif (sq / "superseded" / f"{d}.ship").exists() and \
                _field(sq / "superseded" / f"{d}.ship", "superseded_kind") == "containment":
            nx = _field(sq / "superseded" / f"{d}.ship", "superseded_by")
        nx = nx.strip()
        if not nx or nx == d:
            break
        d = nx
    return d


def _brief_runnable(lq: Path, sq: Path, brief: Path) -> bool:
    meta = brief.with_suffix(".meta")
    try:
        deps = [ln.split("=", 1)[1].strip() for ln in meta.read_text(errors="replace").splitlines() if ln.startswith("after=")]
    except OSError:
        deps = []
    return all((sq / "done" / f"{_after_resolve(sq, d)}.ship").exists() for d in deps if d)


def _switch(scope: str, name: str, path: Path) -> dict:
    try:
        raw = path.read_text(errors="replace").splitlines()
    except OSError:
        raw = []
    lines = [_ADDR_RE.sub("[x]", ln.strip())[:160] for ln in raw if ln.strip()][:3]
    expires = 0
    for ln in raw:
        m = _KV_RE.search(ln)
        if m:
            expires = _parse_when(m.group(1))
            if expires:
                break
    return {"name": name, "scope": scope, "since": _mtime(path), "expires_at": expires, "lines": lines}


def build_snapshot(state: Path, now: int | None = None) -> dict:
    now = int(time.time()) if now is None else int(now)
    sq, lq, logs = state / "ship-queue", state / "lane-queue", state / "logs"

    inflight = []
    for d in sorted(p for p in (sq / "inflight").glob("*") if p.is_dir()):
        bid = _name(d.name)
        if not bid:
            continue
        out = logs / f"ship-{bid}.out"
        try:
            done = any(ln.startswith("DONE") for ln in out.read_text(errors="replace").splitlines())
        except OSError:
            done = False
        stamps = [_parse_when(_field(f, "batch_start_at")) for f in d.glob("*.ship")]
        started = min([s for s in stamps if s] or [_mtime(d)])
        items = [n for n in (_name(_field(f, "name")) for f in sorted(d.glob("*.ship"))) if n]
        inflight.append({"batch": bid, "started_at": started, "done": done,
                         "done_at": _mtime(out) if done else 0, "items": items[:12]})

    briefs = sorted(lq.glob("*.brief"))
    runnable = [b.stem for b in briefs if _name(b.stem) and _brief_runnable(lq, sq, b)]
    done_ships = list((sq / "done").glob("*.ship"))

    failures = []
    for ln in _log_tail(logs / "ship-runner.log"):
        m = FAILED_RE.match(ln)
        if not m:
            continue
        at = _parse_when(m.group(1))
        if at and now - at <= FAILURE_WINDOW_S and _name(m.group(2)):
            failures.append({"at": at, "class": classify_failure(m.group(3)), "batch": m.group(2)})

    switches = [_switch(scope, name, lq.parent / scope / name) for scope, name in SWITCH_FILES
                if (state / scope / name).exists()]

    return {
        "schema": SCHEMA,
        "generated_at": now,
        "ship_runner_last_log_at": _last_log_time(logs / "ship-runner.log"),
        "lane_runner_last_log_at": _last_log_time(logs / "lane-runner.log"),
        "inflight": inflight,
        "queue_depth": len(list(sq.glob("*.ship"))),
        "held_count": len(list((sq / "held").glob("*.ship"))),
        "failed_count": len(list((sq / "failed").glob("*.ship"))),
        "lanes_running": len(list((lq / "started").glob("*.brief"))),
        "runnable_briefs": runnable[:30],
        "runnable_count": len(runnable),
        "last_shipped_at": max([_mtime(p) for p in done_ships] or [0]),
        "switches": switches,
        "recent_failures": failures[-20:],
    }


def validate_snapshot(snap: dict) -> None:
    """Raise ValueError on any key outside the allowlists (the privacy contract of the snapshot)."""
    def check(obj: dict, allowed: frozenset, where: str) -> None:
        extra = set(obj) - allowed
        if extra:
            raise ValueError(f"{where}: forbidden keys {sorted(extra)}")
    check(snap, TOP_KEYS, "snapshot")
    for b in snap.get("inflight", []):
        check(b, INFLIGHT_KEYS, "inflight")
    for s in snap.get("switches", []):
        check(s, SWITCH_KEYS, "switch")
    for f in snap.get("recent_failures", []):
        check(f, FAILURE_KEYS, "failure")
        if f["class"] not in FAILURE_CLASSES:
            raise ValueError("failure class outside the fixed set")


def _host() -> str:
    h = os.environ.get("NEXUS_HOST", "").strip()
    if h:
        return h
    try:
        return (Path.home() / ".config/nexus/hosta").read_text().splitlines()[0].strip()
    except (OSError, IndexError):
        return ""


def push(path: Path) -> bool:
    host = _host()
    if not host or os.environ.get("NEXUS_PIPELINE_STATE") == "0":
        return False
    remote = "mkdir -p ~/pipeline-state && cat > ~/pipeline-state/.state.$$ && mv ~/pipeline-state/.state.$$ ~/pipeline-state/state.json"
    try:
        with path.open("rb") as f:
            r = subprocess.run(["ssh", *hosta_ssh.HOSTA_SSH_OPTIONS, "-o", "BatchMode=yes", host, remote], stdin=f,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=PUSH_TIMEOUT_S)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default=os.environ.get("NEXUS_OPS_STATE") or str(Path.home() / "Codo/ops-scripts"))
    ap.add_argument("--out")
    ap.add_argument("--push", action="store_true")
    a = ap.parse_args(argv)
    state = Path(a.state)
    try:
        snap = build_snapshot(state)
        validate_snapshot(snap)
        out = Path(a.out) if a.out else state / "pipeline-state.json"
        tmp = out.with_name(f".{out.name}.{os.getpid()}")
        tmp.write_text(json.dumps(snap, separators=(",", ":")))
        tmp.replace(out)
        if a.push:
            push(out)
    except Exception:  # noqa: BLE001 -- never disturb a runner
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
