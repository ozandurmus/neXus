#!/usr/bin/env python3
"""Git-backed number reservations for migrations and lane/batch counters (decision record 2026-12-11, M4/M6).

The numbers live on one plain branch of the shared remote (default origin/nexus/reservations):
  migrations.tsv  <number>\\t<lane>\\t<ISO time>\\t<who>
  counters.tsv    <key>\\t<value>   keys: L.total, D.total, L-<YYYYMMDD>, D-<YYYYMMDD>
A reservation fetches the branch into a private bare scratch repository ($NEXUS_OPS_STATE/.reservation.git), computes the
next value, commits with plumbing and pushes without force; a rejected push means someone else won, so it refetches and
retries. The caller's checkout, index, branches and refs are never touched. If the branch does not exist yet, the first caller seeds it from the local state files.
Fail closed: when nothing can be pushed the exit code is non-zero and nothing is printed on stdout.

Usage:
  reservation.py migration <lane>          -> prints the number
  reservation.py counter <L|D> <item>      -> prints "<label> <all-time number>", e.g. "L20261211-07 2312"
Environment: NEXUS_RESERVATION_REMOTE (a remote name of NEXUS_OPS_REPO, or a URL/path), NEXUS_RESERVATION_BRANCH,
NEXUS_OPS_REPO (checkout for origin/main and the open lane branches),
NEXUS_OPS_STATE (local seed files), NEXUS_MIGRATION_DIR, NEXUS_RESERVATION_TRIES (default 10).
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

README = ("This branch is machine-written: it hands out migration numbers and lane/batch counters through Git. "
          "Never edit it by hand and never force-push it.\n")
DEFAULT_MIG_DIR = "ui2/service/src/main/resources/db/migration/"
VERSION = re.compile(r"/V(\d+)__")
TIP_CACHE = "migration-tip-cache.json"


class ReservationError(Exception):
    pass


def git(repo: str, *args: str, env: dict | None = None, inp: str | None = None, check: bool = True) -> str:
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    p = subprocess.run(["git", "-C", repo, *args], input=inp, capture_output=True, text=True, env=full_env)
    if check and p.returncode != 0:
        raise ReservationError(f"git {args[0]} failed: {p.stderr.strip()[:300]}")
    return p.stdout


def who(repo: str) -> str:
    raw = git(repo if os.path.isdir(repo) else ".", "config", "user.email", check=False).strip()
    if not raw:
        raw = f"{os.environ.get('USER', 'unknown')}@{socket.gethostname().split('.')[0]}"
    return "u-" + hashlib.sha256(raw.encode()).hexdigest()[:10]


def now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


def parse_counters(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1].strip().isdigit():
            out[parts[0]] = int(parts[1])
    return out


def render_counters(c: dict[str, int]) -> str:
    return "".join(f"{k}\t{v}\n" for k, v in sorted(c.items()))


def read_int(p: Path) -> int:
    try:
        return int(p.read_text().strip() or 0)
    except (OSError, ValueError):
        return 0


def seed_files(state: Path, user: str, day: str) -> tuple[str, dict[str, int]]:
    """Migrations text and counters from the local state, so numbering continues without a jump back."""
    rows = []
    res = state / "migration-reservations.txt"
    if res.is_file():
        for line in res.read_text().splitlines():
            f = line.split()
            if len(f) >= 2 and f[0].isdigit():
                when = f"{f[2]}T{f[3]}" if len(f) >= 4 else (f[2] if len(f) == 3 else "seeded")
                rows.append(f"{f[0]}\t{f[1]}\t{when}\t{user}\n")
    counters: dict[str, int] = {}
    cdir = state / "counters"
    for k in ("L", "D"):
        counters[f"{k}.total"] = read_int(cdir / f"{k}.total")
        counters[f"{k}-{day}"] = read_int(cdir / f"{k}-{day}")
    return "".join(rows), counters


def top_version(names: list[str]) -> int:
    return max((int(m.group(1)) for m in (VERSION.search("/" + n) for n in names) if m), default=0)


def read_tip_cache(path: Path, mig_dir: str) -> dict[str, list]:
    """{tip: [fork points, number]}; empty (so it is built again) when missing, damaged or made for another directory."""
    try:
        data = json.loads(path.read_text())
        if data["dir"] != mig_dir:
            return {}
        return {t: v for t, v in data["tips"].items() if isinstance(v[0], str) and type(v[1]) is int}
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
        return {}


def write_tip_cache(path: Path, mig_dir: str, tips: dict[str, list]) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}")
    try:
        tmp.write_text(json.dumps({"dir": mig_dir, "tips": tips}))
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)  # a cache that cannot be written only costs time


class Reserver:
    def __init__(self) -> None:
        self.repo = os.environ.get("NEXUS_OPS_REPO") or os.getcwd()
        self.remote = os.environ.get("NEXUS_RESERVATION_REMOTE", "origin")
        self.branch = os.environ.get("NEXUS_RESERVATION_BRANCH", "nexus/reservations")
        self.state = Path(os.environ.get("NEXUS_OPS_STATE", str(Path.home() / "Codo" / "ops-scripts")))
        self.tries = int(os.environ.get("NEXUS_RESERVATION_TRIES", "10"))
        self.sleep_scale = float(os.environ.get("NEXUS_RESERVATION_SLEEP_SCALE", "1"))
        self.private_ref = f"refs/nexus-reservations/{os.getpid()}"
        self.who = who(self.repo)
        self.scratch = str(self.state / ".reservation.git")
        self.state.mkdir(parents=True, exist_ok=True)
        if not os.path.isfile(os.path.join(self.scratch, "HEAD")):
            tmp = f"{self.scratch}.{os.getpid()}"   # built aside and renamed in, so a concurrent first caller never sees half a repo
            git(str(self.state), "init", "-q", "--bare", tmp)
            try:
                os.rename(tmp, self.scratch)
            except OSError:
                shutil.rmtree(tmp, ignore_errors=True)
            if not os.path.isfile(os.path.join(self.scratch, "HEAD")):
                raise ReservationError("cannot create the scratch repository")
        url = git(self.repo, "remote", "get-url", self.remote, check=False).strip() if os.path.isdir(self.repo) else ""
        self.url = url or self.remote

    def remote_head_exists(self) -> bool:
        out = git(self.scratch, "ls-remote", "--heads", self.url, f"refs/heads/{self.branch}")
        return bool(out.strip())

    def fetch(self) -> str:
        git(self.scratch, "fetch", "-q", "--no-tags", self.url, f"+refs/heads/{self.branch}:{self.private_ref}")
        return git(self.scratch, "rev-parse", self.private_ref).strip()

    def show(self, commit: str, name: str) -> str:
        p = subprocess.run(["git", "-C", self.scratch, "show", f"{commit}:{name}"], capture_output=True, text=True)
        return p.stdout if p.returncode == 0 else ""

    def commit(self, parent: str | None, files: dict[str, str], message: str) -> str:
        entries = "".join(
            f"100644 blob {git(self.scratch, 'hash-object', '-w', '--stdin', inp=text).strip()}\t{name}\n"
            for name, text in sorted(files.items()))
        tree = git(self.scratch, "mktree", inp=entries).strip()
        env = {"GIT_AUTHOR_NAME": "nexus-reservations", "GIT_COMMITTER_NAME": "nexus-reservations",
               "GIT_AUTHOR_EMAIL": "reservations@invalid", "GIT_COMMITTER_EMAIL": "reservations@invalid"}
        args = ["commit-tree", tree, "-m", message] + (["-p", parent] if parent else [])
        return git(self.scratch, *args, env=env).strip()

    def push(self, commit: str) -> bool:
        p = subprocess.run(["git", "-C", self.scratch, "push", "-q", self.url, f"{commit}:refs/heads/{self.branch}"],
                           capture_output=True, text=True)
        return p.returncode == 0

    def transact(self, compute, message: str):
        """compute(migrations_text, counters) -> (new_migrations, new_counters, result, changed)."""
        remote_errors = 0
        try:
            for attempt in range(self.tries):
                try:
                    if self.remote_head_exists():
                        parent = self.fetch()
                        mig = self.show(parent, "migrations.tsv")
                        cnt = parse_counters(self.show(parent, "counters.tsv"))
                    else:
                        parent = None
                        mig, cnt = seed_files(self.state, self.who, datetime.now().strftime("%Y%m%d"))
                    remote_errors = 0
                except ReservationError:
                    remote_errors += 1   # a transient lock on a busy remote is retried; an unreachable remote fails fast
                    if remote_errors >= 3:
                        raise
                    time.sleep(random.uniform(0.05, 0.3) * self.sleep_scale)
                    continue
                new_mig, new_cnt, result, changed = compute(mig, cnt)
                if not changed:
                    return result
                files = {"README": README, "migrations.tsv": new_mig, "counters.tsv": render_counters(new_cnt)}
                if self.push(self.commit(parent, files, f"{message}\n\nwho: {self.who}\nnonce: {os.getpid()}-{random.random()}")):
                    return result
                time.sleep(random.uniform(0.05, 0.4) * min(attempt + 1, 5) * self.sleep_scale)
            raise ReservationError(f"could not push the reservation after {self.tries} tries")
        finally:
            git(self.scratch, "update-ref", "-d", self.private_ref, check=False)

    def highest_v(self) -> int:
        """The highest migration number on origin/main or added by an open lane/fix branch (origin/main...branch)."""
        mig_dir = os.environ.get("NEXUS_MIGRATION_DIR", DEFAULT_MIG_DIR)
        git(self.repo, "fetch", "-q", "origin", "main", check=False)
        names = git(self.repo, "ls-tree", "--name-only", "origin/main", mig_dir, check=False).splitlines()
        return max([top_version(names), *self.tip_versions(mig_dir).values()])

    def tip_versions(self, mig_dir: str) -> dict[str, int]:
        """{branch tip: highest added migration} of the branches not merged into origin/main. The answer per tip is kept in
        a cache beside the reservations, so only new tips are diffed, all in one git call."""
        listing = ("for-each-ref", "--format=%(objectname)", "refs/heads/lane/", "refs/heads/fix/")
        try:
            tips = set(git(self.repo, *listing, "--no-merged", "origin/main").split())
        except ReservationError:
            tips = set(git(self.repo, *listing, check=False).split())
        bases = self.fork_points(tips)
        path = self.state / TIP_CACHE
        cache = read_tip_cache(path, mig_dir)
        # A kept answer holds while the tip forks from main at the same commits (part of a branch reaching main moves them).
        found = {t: cache[t][1] for t in tips if t in bases and t in cache and cache[t][0] == ",".join(bases[t])}
        batch = {t: bases[t][0] for t in tips - set(found) if len(bases.get(t, ())) == 1}
        if batch:
            try:
                out = git(self.repo, "diff-tree", "--stdin", "-r", "-M", "--name-only", "--diff-filter=A", "--", mig_dir,
                          inp="".join(f"{t} {b}\n" for t, b in batch.items()))
                added: dict[str, list[str]] = {t: [] for t in batch}
                tip = ""
                for line in out.splitlines():
                    if line in batch:
                        tip = line
                    elif tip:
                        added[tip].append(line)
                found.update({t: top_version(n) for t, n in added.items()})
            except ReservationError:
                pass  # each of them is diffed on its own below
        for t in tips - set(found):
            try:
                found[t] = top_version(git(self.repo, "diff", "--name-only", "--diff-filter=A", f"origin/main...{t}", "--",
                                           mig_dir).splitlines())
            except ReservationError:
                continue  # never kept: asked again next time
        write_tip_cache(path, mig_dir, {t: [",".join(bases[t]), v] for t, v in found.items() if t in bases})
        return found

    def fork_points(self, tips: set[str]) -> dict[str, list[str]]:
        """{tip: the commits of origin/main its own commits start from}, from one walk; {} when git cannot answer."""
        if not tips:
            return {}
        try:
            out = git(self.repo, "rev-list", "--parents", "--stdin",
                      inp="".join(f"{t}\n" for t in sorted(tips)) + "^origin/main\n")
        except ReservationError:
            return {}
        parents = {f[0]: f[1:] for f in (line.split() for line in out.splitlines()) if f}
        result = {}
        for tip in tips:
            if tip not in parents:
                continue
            seen, stack, edge = {tip}, [tip], set()
            while stack:
                for p in parents[stack.pop()]:
                    if p not in parents:
                        edge.add(p)
                    elif p not in seen:
                        seen.add(p)
                        stack.append(p)
            result[tip] = sorted(edge)
        return result

    def migration(self, lane: str) -> int:
        floor = self.highest_v()

        def compute(mig: str, cnt: dict[str, int]):
            top = floor
            for line in mig.splitlines():
                f = line.split("\t")
                if len(f) >= 2 and f[0].isdigit():
                    top = max(top, int(f[0]))
            prev = next((int(r[0]) for r in reversed([l.split("\t") for l in mig.splitlines()])
                         if len(r) >= 2 and r[1] == lane and r[0].isdigit()), None)
            if prev is not None:
                return mig, cnt, prev, False
            n = top + 1
            return mig + f"{n}\t{lane}\t{now_iso()}\t{self.who}\n", cnt, n, True

        return self.transact(compute, f"reserve migration for {lane}")

    def counter(self, kind: str, item: str) -> str:
        day = datetime.now().strftime("%Y%m%d")

        def compute(mig: str, cnt: dict[str, int]):
            cnt = dict(cnt)
            cnt[f"{kind}.total"] = cnt.get(f"{kind}.total", 0) + 1
            cnt[f"{kind}-{day}"] = cnt.get(f"{kind}-{day}", 0) + 1
            return mig, cnt, f"{kind}{day}-{cnt[f'{kind}-{day}']:02d} {cnt[f'{kind}.total']}", True

        return self.transact(compute, f"counter {kind} {day} {item}")


def main(argv: list[str]) -> int:
    try:
        if len(argv) >= 3 and argv[1] == "migration":
            print(Reserver().migration(argv[2]))
        elif len(argv) >= 3 and argv[1] == "counter" and argv[2] in ("L", "D"):
            print(Reserver().counter(argv[2], argv[3] if len(argv) > 3 else ""))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except ReservationError as e:
        print(f"ERROR reservation failed (no local fallback): {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
