"""Migration and lane numbers are reserved through a plain Git branch (tools/delivery/ops/reservation.py, reserve-migration.sh,
counter.sh). The tests use a local bare repository as origin in a temp dir: no network, no pipeline processes."""
from __future__ import annotations

import os
import re
import subprocess
from datetime import datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
OPS = ROOT / "tools" / "delivery" / "ops"
MIG = "ui2/service/src/main/resources/db/migration"


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True).stdout


class World:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.origin = tmp / "origin.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.origin)], check=True)
        self.state = tmp / "state"
        self.state.mkdir()
        self.a = self.clone("a")
        mig = self.a / MIG
        mig.mkdir(parents=True)
        (mig / "V5__base.sql").write_text("select 1;\n")
        _git(self.a, "add", "-A")
        _git(self.a, "commit", "-q", "-m", "base")
        _git(self.a, "push", "-q", "origin", "HEAD:main")
        self.b = self.clone("b")

    def clone(self, name: str) -> Path:
        d = self.tmp / name
        subprocess.run(["git", "clone", "-q", str(self.origin), str(d)], check=True, capture_output=True)
        _git(d, "config", "user.email", f"{name}@example.invalid")
        _git(d, "config", "user.name", name)
        return d

    def env(self, repo: Path, **extra: str) -> dict:
        e = {k: v for k, v in os.environ.items() if not k.startswith("NEXUS_")}
        e.update({"NEXUS_OPS_REPO": str(repo), "NEXUS_OPS_STATE": str(self.state), "NEXUS_OPS_DIR": str(OPS),
                  "HOME": str(self.tmp), "NEXUS_RESERVATION_SLEEP_SCALE": "0.5", "NEXUS_RESERVATION_TRIES": "60"})
        e.update(extra)
        return e

    def popen(self, repo: Path, script: str, *args: str, **extra: str) -> subprocess.Popen:
        return subprocess.Popen(["bash", str(OPS / script), *args], env=self.env(repo, **extra), text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def run(self, repo: Path, script: str, *args: str, **extra: str):
        return subprocess.run(["bash", str(OPS / script), *args], env=self.env(repo, **extra), text=True,
                              capture_output=True, timeout=120)

    def branch_file(self, name: str) -> str:
        return _git(self.origin, "show", f"nexus/reservations:{name}")


def test_same_lane_same_number_and_floors(tmp_path):
    w = World(tmp_path)
    _git(w.a, "checkout", "-q", "-b", "lane/other")
    (w.a / MIG / "V9__lane.sql").write_text("select 2;\n")
    _git(w.a, "add", "-A")
    _git(w.a, "commit", "-q", "-m", "lane migration")
    _git(w.a, "checkout", "-q", "main")
    first = w.run(w.a, "reserve-migration.sh", "lane-one")
    assert first.returncode == 0, first.stderr
    assert first.stdout.strip() == "10"
    assert w.run(w.a, "reserve-migration.sh", "lane-one").stdout.strip() == "10"
    assert w.run(w.b, "reserve-migration.sh", "lane-one").stdout.strip() == "10"
    assert w.run(w.b, "reserve-migration.sh", "lane-two").stdout.strip() == "11"
    rows = [r.split("\t") for r in w.branch_file("migrations.tsv").splitlines()]
    assert [r[:2] for r in rows] == [["10", "lane-one"], ["11", "lane-two"]]
    assert all(r[3].startswith("u-") and "example" not in r[3] for r in rows)


@pytest.fixture(scope="module")
def concurrent_run(tmp_path_factory):
    w = World(tmp_path_factory.mktemp("concurrent"))
    procs = []
    for i in range(3):
        for repo in (w.a, w.b):
            procs.append(("m", w.popen(repo, "reserve-migration.sh", f"lane-{repo.name}-{i}")))
            procs.append(("c", w.popen(repo, "counter.sh", "L", f"item-{repo.name}-{i}")))
    res = {"codes": [], "migs": [], "totals": [], "labels": [], "errors": []}
    for kind, p in procs:
        out, err = p.communicate(timeout=180)
        res["codes"].append(p.returncode)
        if p.returncode != 0:
            res["errors"].append(err[-300:])
        elif kind == "m":
            res["migs"].append(int(out.strip()))
        else:
            lbl, tot = out.split()
            res["labels"].append(lbl)
            res["totals"].append(int(tot))
    return res


def test_concurrent_reservers_all_succeed(concurrent_run):
    assert set(concurrent_run["codes"]) == {0}, concurrent_run["errors"]


def test_concurrent_reservers_never_share_migration_numbers(concurrent_run):
    assert sorted(concurrent_run["migs"]) == list(range(6, 12))


def test_concurrent_reservers_never_share_lane_numbers(concurrent_run):
    assert sorted(concurrent_run["totals"]) == list(range(1, 7))
    assert len(set(concurrent_run["labels"])) == 6


def test_rejected_push_is_retried(tmp_path):
    w = World(tmp_path)
    assert w.run(w.a, "reserve-migration.sh", "seed-lane").returncode == 0
    flag = tmp_path / "reject-once"
    flag.write_text("x")
    hook = w.origin / "hooks" / "pre-receive"
    hook.write_text(f'#!/bin/sh\nif [ -f "{flag}" ]; then rm -f "{flag}"; echo rejected-once >&2; exit 1; fi\nexit 0\n')
    hook.chmod(0o755)
    r = w.run(w.b, "reserve-migration.sh", "retry-lane")
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "7" and not flag.exists()


def test_seed_from_local_state(tmp_path):
    w = World(tmp_path)
    day = datetime.now().strftime("%Y%m%d")
    (w.state / "counters").mkdir()
    (w.state / "migration-reservations.txt").write_text("270 old-lane 2026-12-10 10:00:00\n")
    (w.state / "counters" / "L.total").write_text("100\n")
    (w.state / "counters" / "D.total").write_text("50\n")
    (w.state / "counters" / f"L-{day}").write_text("3\n")
    assert w.run(w.a, "reserve-migration.sh", "old-lane").stdout.strip() == "270"
    assert w.run(w.b, "reserve-migration.sh", "new-lane").stdout.strip() == "271"
    out = w.run(w.b, "counter.sh", "L", "thing")
    assert out.stdout.strip() == f"L{day}-04 101", out.stderr
    assert w.run(w.a, "counter.sh", "D", "batch").stdout.strip() == f"D{day}-01 51"
    registry = (w.state / "counters" / "registry.tsv").read_text()
    assert f"L{day}-04\t101\tthing" in registry


def test_fail_closed_when_remote_unreachable(tmp_path):
    w = World(tmp_path)
    _git(w.a, "remote", "add", "broken", str(tmp_path / "does-not-exist.git"))
    for script, args in (("reserve-migration.sh", ("x",)), ("counter.sh", ("L", "x"))):
        r = w.run(w.a, script, *args, NEXUS_RESERVATION_REMOTE="broken")
        assert r.returncode != 0 and r.stdout.strip() == "" and "ERROR" in r.stderr
    assert not (w.state / "migration-reservations.txt").exists()
    assert not (w.state / "counters" / "registry.tsv").exists()


def test_callers_checkout_is_untouched(tmp_path):
    w = World(tmp_path)
    _git(w.a, "checkout", "-q", "-b", "work")
    (w.a / "wip.txt").write_text("dirty\n")
    _git(w.a, "add", "wip.txt")
    (w.a / "loose.txt").write_text("untracked\n")
    before = (_git(w.a, "status", "--porcelain"), _git(w.a, "rev-parse", "HEAD"), _git(w.a, "symbolic-ref", "HEAD"),
              _git(w.a, "for-each-ref", "refs/heads"), _git(w.a, "diff", "--cached"))
    assert w.run(w.a, "reserve-migration.sh", "tidy").returncode == 0
    assert w.run(w.a, "counter.sh", "D", "tidy").returncode == 0
    after = (_git(w.a, "status", "--porcelain"), _git(w.a, "rev-parse", "HEAD"), _git(w.a, "symbolic-ref", "HEAD"),
             _git(w.a, "for-each-ref", "refs/heads"), _git(w.a, "diff", "--cached"))
    assert before == after
    assert _git(w.a, "for-each-ref", "refs/nexus-reservations") == ""


def old_highest_v(repo: Path) -> int:
    """The way before the tip cache: one diff per lane/fix branch."""
    names = _git(repo, "ls-tree", "--name-only", "origin/main", MIG + "/").splitlines()
    for b in _git(repo, "for-each-ref", "--format=%(refname:short)", "refs/heads/lane/", "refs/heads/fix/").split():
        names += _git(repo, "diff", "--name-only", "--diff-filter=A", f"origin/main...{b}", "--", MIG + "/").splitlines()
    return max([int(m.group(1)) for n in names for m in [re.search(r"/V(\d+)__", "/" + n)] if m], default=0)


def new_highest_v(w: World, monkeypatch) -> tuple[int, list[str]]:
    """highest_v() and the names of the git commands it ran."""
    monkeypatch.syspath_prepend(str(OPS))
    import reservation
    monkeypatch.setenv("NEXUS_OPS_REPO", str(w.a))
    monkeypatch.setenv("NEXUS_OPS_STATE", str(w.state))
    monkeypatch.delenv("NEXUS_MIGRATION_DIR", raising=False)
    calls: list[str] = []
    real = reservation.git

    def spy(repo, *args, **kwargs):
        calls.append(args[0])
        return real(repo, *args, **kwargs)

    monkeypatch.setattr(reservation, "git", spy)
    try:
        return reservation.Reserver().highest_v(), calls
    finally:
        monkeypatch.setattr(reservation, "git", real)


def branch(w: World, name: str, change, base: str = "main") -> None:
    _git(w.a, "checkout", "-q", "-b", name, base)
    change()
    _git(w.a, "add", "-A")
    _git(w.a, "commit", "-q", "-m", name)
    _git(w.a, "checkout", "-q", "main")


def add(w: World, *versions: int):
    def change():
        (w.a / MIG).mkdir(parents=True, exist_ok=True)
        for v in versions:
            (w.a / MIG / f"V{v}__x{v}.sql").write_text(f"create table t{v}(id int, name text, note text);\n")
    return change


def push_main(w: World) -> None:
    _git(w.a, "push", "-q", "origin", "main")
    _git(w.a, "fetch", "-q", "origin")


def test_the_cached_way_gives_the_same_number_as_one_diff_per_branch(tmp_path, monkeypatch):
    w = World(tmp_path)

    def same(expected: int) -> list[str]:
        got, calls = new_highest_v(w, monkeypatch)
        assert (got, old_highest_v(w.a)) == (expected, expected)
        return calls

    branch(w, "lane/merged", add(w, 7))
    _git(w.a, "merge", "-q", "--no-ff", "-m", "ship", "lane/merged")
    push_main(w)
    same(7)
    branch(w, "lane/open", add(w, 12))
    branch(w, "fix/open", add(w, 11))
    # a migration of main renamed on a branch is a rename, not an added file: neither way counts it
    branch(w, "lane/renamed", lambda: _git(w.a, "mv", f"{MIG}/V5__base.sql", f"{MIG}/V40__base.sql"))
    branch(w, "lane/deleted", add(w, 30))
    branch(w, "other/not-a-lane", add(w, 90))
    first = same(30)
    assert first.count("diff-tree") == 1 and "diff" not in first        # every new tip in one call
    again = same(30)
    assert "diff-tree" not in again and "diff" not in again             # nothing new: answered from the cache
    _git(w.a, "branch", "-q", "-D", "lane/deleted")
    same(12)
    _git(w.a, "branch", "-q", "-m", "lane/open", "lane/open-renamed")
    assert "diff-tree" not in same(12)                                  # a renamed branch keeps its tip
    branch(w, "lane/later", add(w, 15), base="lane/open-renamed")       # stacked on an open branch
    same(15)
    # part of a branch reaches main: the same tip is counted from its new fork point
    _git(w.a, "checkout", "-q", "-b", "lane/part", "main")
    add(w, 50)()
    _git(w.a, "add", "-A")
    _git(w.a, "commit", "-q", "-m", "part one")
    part = _git(w.a, "rev-parse", "HEAD").strip()
    add(w, 20)()
    _git(w.a, "add", "-A")
    _git(w.a, "commit", "-q", "-m", "part two")
    _git(w.a, "checkout", "-q", "main")
    same(50)
    _git(w.a, "merge", "-q", "--no-ff", "-m", "ship part", part)
    (w.a / MIG / "V50__x50.sql").unlink()
    _git(w.a, "commit", "-q", "-am", "main drops it")
    push_main(w)
    same(20)
    # main has merged into a branch: two fork points, diffed on its own
    _git(w.a, "checkout", "-q", "lane/later")
    _git(w.a, "merge", "-q", "--no-ff", "-m", "update from main", "main")
    _git(w.a, "checkout", "-q", "main")
    same(20)


@pytest.mark.parametrize("damage", ["", "{", "[]", '{"dir": 1}', '{"dir": "%s/", "tips": {"x": []}}' % MIG, None])
def test_a_damaged_or_missing_tip_cache_is_built_again(tmp_path, monkeypatch, damage):
    w = World(tmp_path)
    branch(w, "lane/open", add(w, 9))
    assert new_highest_v(w, monkeypatch)[0] == 9
    cache = w.state / "migration-tip-cache.json"
    good = cache.read_text()
    cache.unlink() if damage is None else cache.write_text(damage)
    got, calls = new_highest_v(w, monkeypatch)
    assert got == 9 and "diff-tree" in calls and cache.read_text() == good
