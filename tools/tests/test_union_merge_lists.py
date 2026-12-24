"""Lists that every feature extends (.gitattributes merge=union): two branches that add rows at one place keep both."""
import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TABLE = "ui2/architecture-tests/src/test/resources/module-role-grants/table-ownership.tsv"
GOLDEN_DIR = "ui2/service/src/test/resources/authorization"
GOLDEN = f"{GOLDEN_DIR}/route-authorization-decision-table.golden.txt"

LISTS = {
    TABLE: ("# comment\ntable\tunit\tstatus\troles\tnote\nalpha\tpolicy\tOWNED\tservice\t\n",
            "{}\tpolicy\tOWNED\tservice\t\n"),
    GOLDEN: ("# route authorization decision table\nanonymous | GET /api/v2/alpha | REFUSE 401\n",
             "anonymous | GET /api/v2/{} | REFUSE 401\n"),
}


def _git(repo, *args, check=True):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    return subprocess.run(["git", "-C", str(repo), *args], check=check, capture_output=True, text=True, env=env)


def _commit(repo, path, text, branch):
    (repo / path).write_text(text, encoding="utf-8")
    _git(repo, "commit", "-qam", branch)


def _two_branches(tmp_path, path, base, ours, theirs):
    """A repository with this checkout's .gitattributes, `main` holding base+ours and `lane` holding base+theirs."""
    repo = tmp_path / "repo"
    (repo / path).parent.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    (repo / ".gitattributes").write_text((ROOT / ".gitattributes").read_text(encoding="utf-8"), encoding="utf-8")
    (repo / path).write_text(base, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    _git(repo, "checkout", "-q", "-b", "lane")
    _commit(repo, path, base + theirs, "lane")
    _git(repo, "checkout", "-q", "main")
    _commit(repo, path, base + ours, "main")
    return repo


@pytest.mark.parametrize("path", sorted(LISTS))
def test_rows_added_at_the_same_place_by_two_branches_are_both_kept(tmp_path, path):
    base, row = LISTS[path]
    repo = _two_branches(tmp_path, path, base, row.format("beta"), row.format("gamma"))
    assert _git(repo, "merge", "--no-edit", "lane", check=False).returncode == 0
    merged = (repo / path).read_text(encoding="utf-8")
    assert merged == base + row.format("beta") + row.format("gamma")


@pytest.mark.parametrize("path", sorted(LISTS))
def test_the_same_row_added_by_both_branches_appears_once(tmp_path, path):
    base, row = LISTS[path]
    repo = _two_branches(tmp_path, path, base, row.format("beta"), row.format("beta"))
    assert _git(repo, "merge", "--no-edit", "lane", check=False).returncode == 0
    assert (repo / path).read_text(encoding="utf-8") == base + row.format("beta")


@pytest.mark.parametrize("path", sorted(LISTS))
def test_the_ship_runner_three_way_apply_keeps_both_rows_too(tmp_path, path):
    base, row = LISTS[path]
    repo = _two_branches(tmp_path, path, base, row.format("beta"), row.format("gamma"))
    patch = tmp_path / "lane.patch"
    _git(repo, "diff", "--binary", f"--output={patch}", "main~1", "lane")
    assert _git(repo, "apply", "-3", "--index", str(patch), check=False).returncode == 0
    assert (repo / path).read_text(encoding="utf-8") == base + row.format("beta") + row.format("gamma")


def _merge_attribute(tmp_path, path):
    """The `merge` attribute this checkout's .gitattributes gives `path` (asked in an empty repository: the test tree
    on HOST-A is not one)."""
    repo = tmp_path / "attributes"
    if not repo.is_dir():
        repo.mkdir()
        _git(repo, "init", "-q")
        (repo / ".gitattributes").write_text((ROOT / ".gitattributes").read_text(encoding="utf-8"), encoding="utf-8")
    return _git(repo, "check-attr", "merge", "--", path).stdout.strip().rsplit(": ", 1)[1]


def test_every_list_in_this_repository_has_the_union_merge(tmp_path):
    goldens = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / GOLDEN_DIR).glob("*.golden.txt"))
    assert GOLDEN in goldens and (ROOT / TABLE).is_file()
    for path in [TABLE, *goldens]:
        assert _merge_attribute(tmp_path, path) == "union", path


def test_a_json_list_is_not_union_merged(tmp_path):
    assert _merge_attribute(tmp_path, "tools/security/aiview_leak_audit/routes.json") == "unspecified"


def test_every_golden_header_is_a_title_and_the_columns():
    """A branch recorded before G2795 union-merges its counted title beside the plain one; GoldenRows reads both as the same
    title, so that line alone never fails a feature."""
    for path in sorted((ROOT / GOLDEN_DIR).glob("*.golden.txt")):
        header = [line for line in path.read_text(encoding="utf-8").splitlines() if line.startswith("#")]
        titles = {re.sub(r"; kinds=\d+ routes=\d+ rows=\d+$", "", line) for line in header}
        assert len(titles) == 2, path.name
