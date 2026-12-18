"""Guard and re-render tests for tool-rendered bookkeeping files (tools/delivery/rendered_files.py)."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tools.delivery import lane_harness as lh
from tools.delivery import rendered_files as rf

ROOT = Path(__file__).resolve().parents[2]
pytestmark = [pytest.mark.runtime_platform, pytest.mark.skipif(shutil.which("git") is None, reason="git is required")]

INVENTORY_HEADER = (
    "path,top_level,python_file,tracked,kind,classification,proposed_destination,evidence_kind,references,notes"
)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def _write(repo: Path, rel: str, content: str) -> None:
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _seed_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "tester")
    _git(repo, "config", "user.email", "tester@example.invalid")

    _write(
        repo,
        "project/backlog.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "items": [
                    {
                        "id": "alpha_item",
                        "category": "architecture",
                        "title": "Alpha item",
                        "status": "planned",
                        "priority": "P2",
                        "target": "",
                        "note": "",
                    }
                ],
            },
            indent=2,
        )
        + "\n",
    )
    _write(repo, "project/archive/backlog_terminal.json", json.dumps({"schema_version": "1.0", "items": []}, indent=2) + "\n")
    _write(
        repo,
        "project/roadmap.json",
        json.dumps(
            {
                "current_build": "NXS-TEST-0001",
                "current_track": "UI2.x",
                "now_next": {"now": {"build": "NXS-TEST-0001", "title": "Base build", "status": "in_progress"}},
                "open_decisions": [],
            },
            indent=2,
        )
        + "\n",
    )
    _write(
        repo,
        "project/build_history.json",
        json.dumps(
            {
                "builds": [
                    {
                        "build": "NXS-TEST-0001",
                        "status": "in_progress",
                        "title": "Base build",
                        "summary": "Synthetic test build.",
                        "started": "2026-12-18",
                        "docs": {},
                    }
                ]
            },
            indent=2,
        )
        + "\n",
    )
    _write(repo, "docs/design/BASE_CONTRACT.md", "# Base contract\n\n## Status\n\nFROZEN on 2026-12-01.\n")
    _write(repo, "docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md", "")
    _write(repo, "docs/history/INDEX.md", "")
    _write(repo, "tools/tests/test_alpha.py", "def test_ok():\n    assert True\n")
    _write(repo, "docs/repo_inventory.csv", INVENTORY_HEADER + "\n" + rf.INVENTORY_ROW.format(name="test_alpha.py") + "\n")
    _write(
        repo,
        rf.ROUTE_GOLDEN_PATH,
        "role-replay_viewer | GET /api/v2/overview | PERMIT\nrole-replay_viewer | GET /healthz | PERMIT\n",
    )
    _write(repo, rf.AIVIEW_ROUTES_PATH, "")

    rf.render_all(repo)
    assert rf.stale_rendered_files(repo) == []

    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "Base commit")
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    _git(repo, "checkout", "-q", "-b", "lane/q-sample")
    return repo


def test_live_repository_passes_rendered_files_guard():
    assert rf.stale_rendered_files(ROOT) == []
    assert rf.check_hand_edited_rendered_files(ROOT, base_ref="origin/main", head_ref="HEAD") == []


def test_hand_edited_queue_md_fails_with_project_queue_message(tmp_path):
    repo = _seed_repo(tmp_path)
    original_queue = (repo / rf.QUEUE_PATH).read_text(encoding="utf-8")

    # 1. Hand-editing a row in project/QUEUE.md without project_queue.py fails.
    _write(repo, rf.QUEUE_PATH, original_queue + "- P2/planned rogue_hand_edit\n")
    _git(repo, "commit", "-qam", "Hand-edit QUEUE.md")
    violations = rf.check_hand_edited_rendered_files(repo, base_ref="origin/main", head_ref="HEAD")
    assert len(violations) == 1
    assert "project/QUEUE.md" in violations[0]
    assert "use project_queue.py instead" in violations[0]

    # Also fails in snapshot mode without origin/main (HOST-A git-archive pod).
    snap_violations = rf.check_hand_edited_rendered_files(repo, base_ref=None, head_ref="HEAD")
    assert len(snap_violations) == 1 and "use project_queue.py instead" in snap_violations[0]

    # 2. Gratuitously editing Generated: timestamp in project/QUEUE.md with no project/*.json change fails diff guard.
    _git(repo, "reset", "-q", "--hard", "origin/main")
    rewritten_ts = rf.render_project_queue(repo, generated="2099-01-01T00:00:00Z")
    assert rewritten_ts is not None and rewritten_ts != original_queue
    _write(repo, rf.QUEUE_PATH, rewritten_ts)
    _git(repo, "commit", "-qam", "Touch QUEUE.md timestamp only")
    violations = rf.check_hand_edited_rendered_files(repo, base_ref="origin/main", head_ref="HEAD")
    assert len(violations) == 1
    assert "project/QUEUE.md" in violations[0] and "use project_queue.py instead" in violations[0]

    # 3. Hand-editing project/backlog.json without running project_queue.py fails.
    _git(repo, "reset", "-q", "--hard", "origin/main")
    backlog = json.loads((repo / "project/backlog.json").read_text(encoding="utf-8"))
    backlog["items"].append(
        {"id": "beta_item", "category": "product", "title": "Beta", "status": "planned", "priority": "P3", "target": "", "note": ""}
    )
    _write(repo, "project/backlog.json", json.dumps(backlog, indent=2) + "\n")
    _git(repo, "commit", "-qam", "Hand-edit backlog.json without rendering QUEUE.md")
    violations = rf.check_hand_edited_rendered_files(repo, base_ref="origin/main", head_ref="HEAD")
    assert len(violations) == 1
    assert "project/QUEUE.md" in violations[0] and "use project_queue.py instead" in violations[0]


def test_proper_queue_update_with_rendered_queue_passes_guard(tmp_path):
    repo = _seed_repo(tmp_path)
    backlog = json.loads((repo / "project/backlog.json").read_text(encoding="utf-8"))
    backlog["items"].append(
        {"id": "beta_item", "category": "product", "title": "Beta", "status": "planned", "priority": "P3", "target": "", "note": ""}
    )
    _write(repo, "project/backlog.json", json.dumps(backlog, indent=2) + "\n")
    rendered = rf.render_project_queue(repo)
    assert rendered is not None
    _write(repo, rf.QUEUE_PATH, rendered)
    _git(repo, "commit", "-qam", "Add beta_item via queue renderer")

    assert rf.check_hand_edited_rendered_files(repo, base_ref="origin/main", head_ref="HEAD") == []
    assert rf.check_hand_edited_rendered_files(repo, base_ref=None, head_ref="HEAD") == []


def test_hand_edited_successor_index_fails_while_unrendered_new_design_doc_passes(tmp_path):
    repo = _seed_repo(tmp_path)

    # Adding a new design doc without touching DECISION_RECORD_SUCCESSOR_INDEX.md is allowed (re-rendered at ship).
    _write(repo, "docs/design/SECOND_DOC.md", "# Second doc\n\n## Status\n\nDRAFT on 2026-12-18.\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "Add design doc only")
    assert rf.check_hand_edited_rendered_files(repo, base_ref="origin/main", head_ref="HEAD") == []
    assert rf.check_hand_edited_rendered_files(repo, base_ref=None, head_ref="HEAD") == []

    # Hand-editing DECISION_RECORD_SUCCESSOR_INDEX.md fails in both diff and snapshot modes.
    idx = (repo / rf.SUCCESSOR_INDEX_PATH).read_text(encoding="utf-8")
    _write(repo, rf.SUCCESSOR_INDEX_PATH, idx + "\n- `SECOND_DOC.md` (hand-added)\n")
    _git(repo, "commit", "-qam", "Hand-edit successor index")
    for base in ("origin/main", None):
        violations = rf.check_hand_edited_rendered_files(repo, base_ref=base, head_ref="HEAD")
        assert len(violations) == 1
        assert rf.SUCCESSOR_INDEX_PATH in violations[0]
        assert "use project_queue.py instead" in violations[0]


def test_hand_edited_history_index_inventory_and_routes_fail_with_project_queue_message(tmp_path):
    repo = _seed_repo(tmp_path)

    # 1. docs/history/INDEX.md hand edit
    _write(repo, rf.BUILD_HISTORY_INDEX_PATH, (repo / rf.BUILD_HISTORY_INDEX_PATH).read_text(encoding="utf-8") + "| hand |\n")
    _git(repo, "commit", "-qam", "Hand-edit history INDEX.md")
    violations = rf.check_hand_edited_rendered_files(repo, base_ref="origin/main", head_ref="HEAD")
    assert len(violations) == 1 and rf.BUILD_HISTORY_INDEX_PATH in violations[0]
    assert "use project_queue.py instead" in violations[0]

    # 2. docs/repo_inventory.csv hand edit without adding/removing a test file
    _git(repo, "reset", "-q", "--hard", "origin/main")
    inv = (repo / rf.REPO_INVENTORY_PATH).read_text(encoding="utf-8")
    _write(repo, rf.REPO_INVENTORY_PATH, inv.replace("retain coverage outside history.", "edited note by hand."))
    _git(repo, "commit", "-qam", "Hand-edit repo_inventory.csv")
    violations = rf.check_hand_edited_rendered_files(repo, base_ref="origin/main", head_ref="HEAD")
    assert len(violations) == 1 and rf.REPO_INVENTORY_PATH in violations[0]
    assert "use project_queue.py instead" in violations[0]

    # Proper addition of a new tools/tests/test_*.py + rendered row passes.
    _git(repo, "reset", "-q", "--hard", "origin/main")
    _write(repo, "tools/tests/test_beta.py", "def test_beta():\n    assert True\n")
    assert rf.REPO_INVENTORY_PATH in rf.render_all(repo)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "Add test_beta.py and render inventory")
    assert rf.check_hand_edited_rendered_files(repo, base_ref="origin/main", head_ref="HEAD") == []

    # 3. tools/security/aiview_leak_audit/routes.json hand edit
    _write(repo, rf.AIVIEW_ROUTES_PATH, '{"routes": ["/hand-edited"]}\n')
    _git(repo, "commit", "-qam", "Hand-edit routes.json")
    violations = rf.check_hand_edited_rendered_files(repo, base_ref="origin/main", head_ref="HEAD")
    assert len(violations) == 1 and rf.AIVIEW_ROUTES_PATH in violations[0]
    assert "use project_queue.py instead" in violations[0]


def test_lane_harness_derived_files_fails_on_hand_edited_queue_md_instead_of_overwriting(tmp_path):
    repo = _seed_repo(tmp_path)
    original = (repo / rf.QUEUE_PATH).read_text(encoding="utf-8")
    hand = original + "- P2/planned hand_edited_row\n"
    _write(repo, rf.QUEUE_PATH, hand)
    _git(repo, "commit", "-qam", "Hand-edit QUEUE.md")

    manifest_path = tmp_path / "checks.yaml"
    import yaml

    manifest = yaml.safe_load((ROOT / "tools/delivery/checks.yaml").read_text(encoding="utf-8"))
    manifest["steps"] = [
        {"id": "preconditions", "builtin": "preconditions"},
        {"id": "derived_files", "builtin": "derived_files"},
    ]
    manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    report_path = tmp_path / "report.json"

    rc = lh.main([
        "--worktree", str(repo),
        "--base", "origin/main",
        "--carrier", "mac",
        "--manifest", str(manifest_path),
        "--report", str(report_path),
        "--log-dir", str(tmp_path / "logs"),
    ])
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert rc == lh.EXIT_CHECK_FAILED
    derived_check = next(c for c in report["checks"] if c["id"] == "derived_files")
    assert derived_check["status"] == "fail"
    assert "use project_queue.py instead" in derived_check["detail"]
    # Hand-edited content was NOT silently overwritten by a harness commit.
    assert (repo / rf.QUEUE_PATH).read_text(encoding="utf-8") == hand
