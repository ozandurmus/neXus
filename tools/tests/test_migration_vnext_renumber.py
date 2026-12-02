"""V_NEXT migration placeholders are numbered at ship merge time (module independence review step 4)."""
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "migrations"))
import renumber_vnext as rv  # noqa: E402

MIG = "ui2/service/src/main/resources/db/migration"


def git(repo, *args):
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return done.stdout


def commit(repo, message):
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", message)


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / MIG).mkdir(parents=True)
    for n in (1, 2, 5):
        (tmp_path / MIG / f"V{n}__base_{n}.sql").write_text("SELECT 1;\n")
    commit(tmp_path, "base")
    git(tmp_path, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(tmp_path, "checkout", "-q", "-b", "lane/x")
    return tmp_path


def run(repo, *args):
    return rv.main(["--repo", str(repo), *args])


def add(repo, name, body="SELECT 1;\n"):
    (repo / MIG / name).write_text(body)


def names(repo):
    return sorted(p.name for p in (repo / MIG).iterdir())


def test_dry_run_changes_nothing_and_apply_numbers_in_add_order(repo, capsys):
    add(repo, "V_NEXT__policy_second_thing.sql")
    commit(repo, "first added")
    add(repo, "V_NEXT__backup_a_thing.sql")      # sorts before the first by name, was added later
    commit(repo, "second added")
    before = names(repo)
    assert run(repo) == 0
    assert names(repo) == before
    assert "would rename V_NEXT__policy_second_thing.sql -> V6__policy_second_thing.sql" in capsys.readouterr().out
    assert run(repo, "--apply") == 0
    assert names(repo) == sorted(["V1__base_1.sql", "V2__base_2.sql", "V5__base_5.sql",
                                  "V6__policy_second_thing.sql", "V7__backup_a_thing.sql"])


def test_number_is_above_main_after_main_moved_and_stays_gap_free(repo):
    add(repo, "V_NEXT__policy_one.sql")
    commit(repo, "lane")
    git(repo, "checkout", "-q", "main")
    add(repo, "V9__other_lane.sql")
    commit(repo, "main moved")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "lane/x")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "merge", "-q", "--no-edit", "origin/main")
    assert run(repo, "--apply") == 0
    assert "V10__policy_one.sql" in names(repo)
    assert not any(n.startswith("V_NEXT") for n in names(repo))


def test_number_is_above_base_ref_even_when_the_tree_is_older(repo):
    # The tree has not merged main's newest migration yet: the base ref still bounds the number.
    add(repo, "V_NEXT__policy_one.sql")
    commit(repo, "lane")
    git(repo, "checkout", "-q", "main")
    add(repo, "V12__ahead.sql")
    commit(repo, "main moved")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "lane/x")
    assert run(repo, "--apply") == 0
    assert "V13__policy_one.sql" in names(repo)


def test_second_run_is_a_no_op(repo, capsys):
    add(repo, "V_NEXT__policy_one.sql")
    commit(repo, "lane")
    assert run(repo, "--apply") == 0
    state = names(repo)
    capsys.readouterr()
    assert run(repo, "--apply") == 0
    assert names(repo) == state
    assert "no V_NEXT migration" in capsys.readouterr().out


def test_references_in_changed_files_follow_the_rename(repo):
    add(repo, "V_NEXT__policy_one.sql")
    add(repo, "V_NEXT__policy_one_more.sql")
    (repo / "NoteTest.java").write_text('x("V_NEXT__policy_one.sql"); y("V_NEXT__policy_one_more");\n')
    (repo / "bin.dat").write_bytes(b"\xff\xfe V_NEXT__policy_one \xff")
    commit(repo, "lane")
    assert run(repo, "--apply") == 0
    text = (repo / "NoteTest.java").read_text()
    # exact stem only: "policy_one" must not swallow the longer "policy_one_more"
    assert 'x("V6__policy_one.sql"); y("V7__policy_one_more");' == text.strip()
    assert (repo / "bin.dat").read_bytes().startswith(b"\xff\xfe")


@pytest.mark.parametrize("bad", ["V_NEXT__Policy_x.sql", "V_NEXT__nomodule.sql", "V_NEXT_policy_x.sql",
                                 "V_NEXT__policy_x.SQL", "V_NEXT__1policy_x.sql"])
def test_malformed_placeholder_is_refused_and_nothing_changes(repo, capsys, bad):
    add(repo, "V_NEXT__policy_ok.sql")
    add(repo, bad)
    commit(repo, "lane")
    before = names(repo)
    assert run(repo, "--apply") == 1
    assert names(repo) == before
    assert "REFUSED" in capsys.readouterr().err


def test_check_none_is_the_main_branch_gate(repo, capsys):
    assert run(repo, "--check-none") == 0
    add(repo, "V_NEXT__policy_one.sql")
    assert run(repo, "--check-none") == 1
    assert "V_NEXT__policy_one.sql" in capsys.readouterr().out


def test_old_lanes_keep_working_with_reserve_migration():
    # reserve-migration.sh only counts V<digits>__ names, so a V_NEXT file never moves its numbers.
    script = (ROOT / "tools/delivery/ops/reserve-migration.sh").read_text()
    assert "grep -oE '/V[0-9]+__'" in script
    listing = "x/V_NEXT__policy_one.sql\nx/V7__a.sql\n"
    done = subprocess.run(["grep", "-oE", "/V[0-9]+__"], input=listing, capture_output=True, text=True)
    assert done.stdout.split() == ["/V7__"]
    assert rv.highest(["V_NEXT__policy_one.sql", "V7__a.sql"]) == 7


def test_flyway_out_of_order_stays_off():
    source = next((ROOT / "ui2").rglob("FlywayMigrationRunner.java")).read_text()
    assert not re.search(r"outOfOrder", source, re.IGNORECASE)
