"""project_json_merge.py: three-way merge of project/*.json for the ship runner."""
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[1] / "delivery" / "ops" / "project_json_merge.py"
spec = importlib.util.spec_from_file_location("project_json_merge", TOOL)
pjm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pjm)


def item(i, status="planned"):
    return {"id": i, "status": status}


def test_two_lanes_closing_different_items_both_land():
    base = {"items": [item("a"), item("b")]}
    ours = {"items": [item("a"), item("b"), item("x", "done")]}
    lane = {"items": [item("a"), item("b"), item("y", "done")]}
    assert pjm.merge(base, ours, lane)["items"] == [item("a"), item("b"), item("x", "done"), item("y", "done")]


def test_lane_removal_and_status_change_are_replayed():
    base = {"items": [item("a"), item("b")], "schema_version": 1}
    ours = {"items": [item("a"), item("b"), item("c")], "schema_version": 1}
    lane = {"items": [item("b", "done")], "schema_version": 1}
    assert pjm.merge(base, ours, lane)["items"] == [item("b", "done"), item("c")]


def test_classification_keys_from_both_sides_are_kept():
    base = {"backlog_classifications": {"a": "java_feature"}}
    ours = {"backlog_classifications": {"a": "java_feature", "x": "java_debt"}}
    lane = {"backlog_classifications": {"a": "java_feature", "y": "java_feature"}}
    assert pjm.merge(base, ours, lane)["backlog_classifications"] == {
        "a": "java_feature", "x": "java_debt", "y": "java_feature"}


def test_same_item_changed_both_ways_is_a_conflict():
    base = {"items": [item("a")]}
    with pytest.raises(pjm.Conflict):
        pjm.merge(base, {"items": [item("a", "done")]}, {"items": [item("a", "dropped")]})


def test_cli_writes_canonical_json_and_refuses_clash(tmp_path):
    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)

    f = tmp_path / "project" / "backlog.json"
    f.parent.mkdir()
    git("init", "-q")
    git("config", "user.email", "t@example.invalid")
    git("config", "user.name", "t")

    def commit(data, msg):
        f.write_text(json.dumps(data, indent=2) + "\n")
        git("add", "-A")
        git("commit", "-q", "-m", msg)

    commit({"items": [item("a")]}, "base")
    git("branch", "lane")
    commit({"items": [item("a"), item("x")]}, "main")
    git("checkout", "-q", "lane")
    commit({"items": [item("a"), item("y")]}, "lane")
    git("checkout", "-q", "-")
    rc = subprocess.run(["python3", str(TOOL), "lane~1", "lane", "project/backlog.json"], cwd=tmp_path).returncode
    assert rc == 0
    assert json.loads(f.read_text())["items"] == [item("a"), item("x"), item("y")]
    assert f.read_text().endswith("}\n")

    git("checkout", "-q", "--", ".")
    commit({"items": [item("a", "done"), item("x")]}, "main2")
    git("checkout", "-q", "lane")
    commit({"items": [item("a", "dropped"), item("y")]}, "lane2")
    git("checkout", "-q", "-")
    rc = subprocess.run(["python3", str(TOOL), "lane~2", "lane", "project/backlog.json"], cwd=tmp_path,
                        capture_output=True).returncode
    assert rc == 1
