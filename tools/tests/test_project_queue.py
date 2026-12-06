"""GOV.ORCH.5 -- tools/delivery/project_queue.py.

docs/design/GOV_ORCH_5_PROJECT_QUEUE_AND_COLD_START_DIET.md AC-1..AC-4.
All read/write exercises run against fixture copies under tmp_path; the one
exception (a read-only pure-function render) runs on the real repository
files and writes nothing.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import project_queue as pq  # noqa: E402


#: GOV.ORCH.9: the fixture now mirrors the real active-set/terminal-reserve
#: split -- open items in `_backlog_active_fixture`, terminal items in
#: `_backlog_terminal_fixture`.
def _backlog_active_fixture() -> dict:
    return {
        "schema_version": "1.0",
        "items": [
            {
                "id": "item_open_p1",
                "category": "Cat A",
                "title": "An open P1 item in progress",
                "status": "in_progress",
                "priority": "P1",
                "target": "target A",
                "note": "some in-flight note, stays in JSON while open",
            },
            {
                "id": "item_open_p0",
                "category": "Cat B",
                "title": "An open P0 item, planned",
                "status": "planned",
                "priority": "P0 -- extra text",
                "target": "target B",
                "note": "",
            },
        ],
    }


def _backlog_terminal_fixture() -> dict:
    return {
        "schema_version": "1.0",
        "items": [
            {
                "id": "item_done",
                "category": "Cat C",
                "title": "A done item",
                "status": "done",
                "priority": "P2",
                "target": "target C",
                "note": "DONE narrative that must move verbatim to history.",
            },
            {
                "id": "item_deferred",
                "category": "Cat D",
                "title": "A deferred item",
                "status": "deferred",
                "priority": "P3",
                "target": "target D",
                "note": "DEFERRED narrative.",
            },
        ],
    }


def _backlog_fixture() -> dict:
    """Combined shape, kept for the few call sites that still want every
    fixture item in one dict (e.g. id-set assertions)."""
    return {
        "schema_version": "1.0",
        "items": _backlog_active_fixture()["items"] + _backlog_terminal_fixture()["items"],
    }


def _roadmap_fixture() -> dict:
    return {
        "schema_version": "1.0",
        "current_build": "build_x",
        "current_track": "0.1.x",
        "now_next": {
            "now": {"build": "build_x", "title": "Now title", "status": "in_progress"},
            "next": {"build": "build_y", "title": "Next title", "status": "planned"},
        },
        "open_decisions": [
            {"id": "dec_open", "status": "open", "question": "An open question?"},
            {"id": "dec_decided", "status": "decided", "question": "Already decided?",
             "decision": "DECIDED already."},
        ],
    }


def _build_history_fixture() -> dict:
    return {
        "schema_version": "1.0",
        "builds": [
            {"build": "build_x", "title": "Now title", "status": "in_progress",
             "movement": "", "docs": {}, "summary": "Short summary."},
        ],
    }


@pytest.fixture
def queue_env(tmp_path, monkeypatch):
    project_dir = tmp_path / "project"
    project_dir.mkdir()
    archive_dir = project_dir / "archive"
    archive_dir.mkdir()
    backlog_path = project_dir / "backlog.json"
    backlog_terminal_path = archive_dir / "backlog_terminal.json"
    roadmap_path = project_dir / "roadmap.json"
    build_history_path = project_dir / "build_history.json"
    feature_registry_path = project_dir / "feature_registry.json"
    queue_path = project_dir / "QUEUE.md"
    history_dir = tmp_path / "docs" / "history" / "backlog"
    history_builds_dir = tmp_path / "docs" / "history" / "builds"

    backlog_path.write_text(pq.canonical_dump(_backlog_active_fixture()), encoding="utf-8")
    backlog_terminal_path.write_text(pq.canonical_dump(_backlog_terminal_fixture()), encoding="utf-8")
    roadmap_path.write_text(pq.canonical_dump(_roadmap_fixture()), encoding="utf-8")
    build_history_path.write_text(pq.canonical_dump(_build_history_fixture()), encoding="utf-8")
    feature_registry_path.write_text(pq.canonical_dump({"schema_version": "1.0", "features": []}), encoding="utf-8")

    monkeypatch.setattr(pq, "BACKLOG", backlog_path)
    monkeypatch.setattr(pq, "ARCHIVE_BACKLOG_TERMINAL", backlog_terminal_path)
    monkeypatch.setattr(pq, "ROADMAP", roadmap_path)
    monkeypatch.setattr(pq, "BUILD_HISTORY", build_history_path)
    monkeypatch.setattr(pq, "FEATURE_REGISTRY", feature_registry_path)
    monkeypatch.setattr(pq, "QUEUE", queue_path)
    monkeypatch.setattr(pq, "HISTORY_BACKLOG_DIR", history_dir)
    monkeypatch.setattr(pq, "HISTORY_BUILDS_DIR", history_builds_dir)

    return {
        "backlog": backlog_path,
        "backlog_terminal": backlog_terminal_path,
        "roadmap": roadmap_path,
        "build_history": build_history_path,
        "feature_registry": feature_registry_path,
        "queue": queue_path,
        "history_dir": history_dir,
        "history_builds_dir": history_builds_dir,
    }


# --- AC-1: render ------------------------------------------------------

def test_render_produces_four_sections_open_items_only(queue_env):
    rc = pq.main(["render"])
    assert rc == 0
    content = queue_env["queue"].read_text(encoding="utf-8")

    for heading in ("## Now", "## Next", "## Open backlog", "## Open decisions"):
        assert heading in content

    # Only open (in_progress/planned) backlog items appear.
    assert "item_open_p1" in content
    assert "item_open_p0" in content
    assert "item_done" not in content
    # A deferred row is held work, not finished work: it is rendered, in its
    # own section, so a standing hold (for example a Product Owner gate on
    # collection scope) stays visible in the one planning file read at cold
    # start. Its reason lives in docs/history/backlog/<id>.md, so only the id
    # and priority appear here.
    assert "## Deferred" in content
    deferred_line = next(
        (l for l in content.split("\n") if l.startswith("- ") and "item_deferred" in l), None)
    assert deferred_line is not None, "a deferred item must still be rendered"
    assert deferred_line.strip().endswith("item_deferred"), (
        "a deferred row carries id and priority only, never a repeated title or target")
    deferred_index = content.index("item_deferred")
    assert deferred_index > content.index("## Deferred"), (
        "a deferred item must appear under the Deferred heading, never in the open backlog")

    # Only open decisions appear.
    assert "dec_open" in content
    assert "dec_decided" not in content
    assert "Already decided" not in content

    # No note text anywhere.
    assert "stays in JSON while open" not in content
    assert "DONE narrative" not in content

    assert len(content.split()) < 1500


def test_render_open_backlog_sorted_priority_then_status(queue_env):
    pq.main(["render"])
    content = queue_env["queue"].read_text(encoding="utf-8")
    lines = [l for l in content.splitlines() if l.startswith("- item_open") or
             (l.startswith("- P") and "item_open" in l)]
    idx_p0 = next(i for i, l in enumerate(lines) if "item_open_p0" in l)
    idx_p1 = next(i for i, l in enumerate(lines) if "item_open_p1" in l)
    assert idx_p0 < idx_p1  # P0 sorts before P1


def test_render_on_real_repository_is_read_only_and_under_budget():
    """The one exercise against the real files: a pure render, nothing
    written. Also proves the repaired backlog.json loads and the real
    QUEUE.md content stays within the word budget."""
    backlog, backlog_terminal = pq.load_backlog_both()
    roadmap = pq.load_json(pq.ROADMAP)
    pq.validate_backlog_split(backlog, backlog_terminal)
    content = pq.render_queue_md(backlog, roadmap, backlog_terminal, generated="1970-01-01T00:00:00Z")
    assert content.startswith("# Project queue")
    assert len(content.split()) < 1500
    for heading in ("## Now", "## Next", "## Open backlog", "## Open decisions"):
        assert heading in content


# --- AC-2: check ---------------------------------------------------------

def test_check_exits_0_after_render(queue_env):
    pq.main(["render"])
    assert pq.main(["check"]) == 0
    current = queue_env["queue"].read_text()
    queue_env["queue"].write_text(current.replace(
        "run: py tools/delivery/project_queue.py render)",
        "run: py scripts/project_queue.py render)", 1))
    assert pq.main(["check"]) == 0
    queue_env["queue"].write_text(queue_env["queue"].read_text() + "\nChanged record\n")
    assert pq.main(["check"]) == 1


def test_check_exits_1_after_manual_edit(queue_env, capsys):
    pq.main(["render"])
    queue_env["queue"].write_text(
        queue_env["queue"].read_text(encoding="utf-8") + "\nmanually added line\n",
        encoding="utf-8",
    )
    assert pq.main(["check"]) == 1


def test_check_exits_1_when_backlog_does_not_load(queue_env, capsys):
    pq.main(["render"])
    raw = queue_env["backlog"].read_text(encoding="utf-8")
    broken = raw.replace('"items"', '"items"', 1)[:-5]  # truncate -> malformed JSON
    queue_env["backlog"].write_text(broken, encoding="utf-8")
    rc = pq.main(["check"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "line" in out and "column" in out


# --- AC-3: add / status / note / decide round-trip -----------------------

def test_add_round_trips_and_refuses_duplicate(queue_env):
    rc = pq.main([
        "add", "--id", "new_item", "--title", "A new item",
        "--priority", "P2", "--category", "Cat E", "--target", "target E",
    ])
    assert rc == 0
    data = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    added = next(i for i in data["items"] if i["id"] == "new_item")
    assert added["status"] == "planned"
    assert added["title"] == "A new item"
    assert added["note"] == ""

    content = queue_env["queue"].read_text(encoding="utf-8")
    assert "new_item" in content

    rc_dup = pq.main([
        "add", "--id", "new_item", "--title", "dup", "--priority", "P2", "--category", "x",
    ])
    assert rc_dup != 0
    data_after = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    assert sum(1 for i in data_after["items"] if i["id"] == "new_item") == 1


# --- GOV.ORCH.9 acceptance item 7: add lands in the file the status selects

def test_add_with_open_status_lands_in_active_set(queue_env):
    rc = pq.main([
        "add", "--id", "new_open_item", "--title", "A new open item",
        "--priority", "P2", "--category", "Cat E",
    ])
    assert rc == 0
    active = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    assert any(i["id"] == "new_open_item" for i in active["items"])
    terminal = json.loads(queue_env["backlog_terminal"].read_text(encoding="utf-8"))
    assert all(i["id"] != "new_open_item" for i in terminal["items"])


def test_add_with_terminal_status_lands_in_reserve(queue_env):
    rc = pq.main([
        "add", "--id", "new_terminal_item", "--title", "A new terminal item",
        "--priority", "P2", "--category", "Cat E", "--status", "done",
    ])
    assert rc == 0
    terminal = json.loads(queue_env["backlog_terminal"].read_text(encoding="utf-8"))
    added = next(i for i in terminal["items"] if i["id"] == "new_terminal_item")
    assert added["status"] == "done"
    active = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    assert all(i["id"] != "new_terminal_item" for i in active["items"])

    content = queue_env["queue"].read_text(encoding="utf-8")
    assert "new_terminal_item" not in content  # terminal items never render as open backlog


def test_status_round_trips(queue_env):
    rc = pq.main(["status", "--id", "item_open_p0", "--set", "in_progress", "--target", "new target"])
    assert rc == 0
    data = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    item = next(i for i in data["items"] if i["id"] == "item_open_p0")
    assert item["status"] == "in_progress"
    assert item["target"] == "new target"

    rc_unknown = pq.main(["status", "--id", "does_not_exist", "--set", "done"])
    assert rc_unknown != 0


def test_note_appends_to_history_file_never_to_json(queue_env):
    before = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    before_note = next(i for i in before["items"] if i["id"] == "item_open_p1")["note"]

    rc = pq.main(["note", "--id", "item_open_p1", "--text", "A fresh progress note."])
    assert rc == 0

    after = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    after_note = next(i for i in after["items"] if i["id"] == "item_open_p1")["note"]
    assert after_note == before_note  # JSON note field untouched

    history_file = queue_env["history_dir"] / "item_open_p1.md"
    assert history_file.exists()
    assert "A fresh progress note." in history_file.read_text(encoding="utf-8")

    # A second note appends rather than overwriting.
    pq.main(["note", "--id", "item_open_p1", "--text", "A second note."])
    text = history_file.read_text(encoding="utf-8")
    assert "A fresh progress note." in text
    assert "A second note." in text


def test_decide_closes_an_open_decision(queue_env):
    rc = pq.main(["decide", "--id", "dec_open", "--decision", "DECIDED: option one."])
    assert rc == 0
    data = json.loads(queue_env["roadmap"].read_text(encoding="utf-8"))
    dec = next(d for d in data["open_decisions"] if d["id"] == "dec_open")
    assert dec["status"] == "decided"
    assert dec["decision"] == "DECIDED: option one."

    content = queue_env["queue"].read_text(encoding="utf-8")
    assert "dec_open" not in content

    rc_again = pq.main(["decide", "--id", "dec_open", "--decision", "second try"])
    assert rc_again != 0


# --- AC-4: terminal-status note move ---------------------------------------

def test_status_transition_to_terminal_moves_note_to_history(queue_env):
    original_note = "In-flight note about to become history."
    # Seed the JSON note directly (as legacy hand-authored data would carry it).
    data = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    item = next(i for i in data["items"] if i["id"] == "item_open_p1")
    item["note"] = original_note
    queue_env["backlog"].write_text(pq.canonical_dump(data), encoding="utf-8")

    rc = pq.main(["status", "--id", "item_open_p1", "--set", "done"])
    assert rc == 0

    # GOV.ORCH.9 acceptance item 6: the item crossed the terminal boundary,
    # so it now lives in the reserve, not the active set.
    active_after = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    assert all(i["id"] != "item_open_p1" for i in active_after["items"])
    terminal_after = json.loads(queue_env["backlog_terminal"].read_text(encoding="utf-8"))
    after_item = next(i for i in terminal_after["items"] if i["id"] == "item_open_p1")
    assert after_item["status"] == "done"
    assert after_item["note"] == "see docs/history/backlog/item_open_p1.md"

    history_file = queue_env["history_dir"] / "item_open_p1.md"
    text = history_file.read_text(encoding="utf-8")
    assert original_note in text
    # GOV.ORCH.11 N-4/acceptance item 6: the heading's status line reflects
    # the item's new status, not its pre-closure status.
    assert "status: done" in text
    assert "status: in_progress" not in text


# --- GOV.ORCH.11: closing an item must not destroy its history -------------

def test_status_close_with_self_referential_pointer_note_preserves_narrative_verbatim(queue_env):
    """Acceptance item 3 (the decisive test): an item whose JSON `note` is
    already the pointer to its own history file must not have that pointer
    written into the file, and the narrative already there must survive
    verbatim. Pre-fix, `_move_note_to_history` overwrote the file with
    `header + pointer`, destroying the narrative -- this is the test the
    defect would have failed."""
    queue_env["history_dir"].mkdir(parents=True, exist_ok=True)
    history_file = queue_env["history_dir"] / "item_open_p1.md"
    narrative_line = (
        "Pre-existing narrative that must survive verbatim, including PR numbers "
        "and open items recorded for the Product Owner."
    )
    history_file.write_text(
        "# An open P1 item in progress\n\nstatus: in_progress · target: target A\n\n"
        f"{narrative_line}\n",
        encoding="utf-8",
    )

    data = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    item = next(i for i in data["items"] if i["id"] == "item_open_p1")
    item["note"] = "see docs/history/backlog/item_open_p1.md"
    queue_env["backlog"].write_text(pq.canonical_dump(data), encoding="utf-8")

    rc = pq.main(["status", "--id", "item_open_p1", "--set", "done"])
    assert rc == 0

    text = history_file.read_text(encoding="utf-8")
    assert narrative_line in text
    # The pointer carries no information about itself and must never be
    # written into the file it points at.
    assert "see docs/history/backlog/item_open_p1.md" not in text
    assert "status: done" in text


def test_status_close_with_real_note_appends_without_removing_existing_content(queue_env):
    """Acceptance item 4: the ordinary case -- a real JSON note reaches the
    history file on closure without removing what was already there."""
    queue_env["history_dir"].mkdir(parents=True, exist_ok=True)
    history_file = queue_env["history_dir"] / "item_open_p1.md"
    history_file.write_text(
        "# An open P1 item in progress\n\nstatus: in_progress · target: target A\n\n"
        "Earlier narrative already recorded.\n",
        encoding="utf-8",
    )

    data = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    item = next(i for i in data["items"] if i["id"] == "item_open_p1")
    item["note"] = "A real closing note with real information."
    queue_env["backlog"].write_text(pq.canonical_dump(data), encoding="utf-8")

    rc = pq.main(["status", "--id", "item_open_p1", "--set", "done"])
    assert rc == 0

    text = history_file.read_text(encoding="utf-8")
    assert "Earlier narrative already recorded." in text
    assert "A real closing note with real information." in text
    assert "status: done" in text


def test_note_then_status_done_sequence_preserves_appended_note(queue_env):
    """Acceptance item 5: `note` followed by `status --set done` is the
    sequence a worker naturally uses, and the sequence that lost data
    pre-fix -- the appended note must survive closure."""
    rc_note = pq.main(["note", "--id", "item_open_p1", "--text", "Progress note before closing."])
    assert rc_note == 0

    rc_status = pq.main(["status", "--id", "item_open_p1", "--set", "done"])
    assert rc_status == 0

    history_file = queue_env["history_dir"] / "item_open_p1.md"
    text = history_file.read_text(encoding="utf-8")
    assert "Progress note before closing." in text
    assert "status: done" in text


def test_status_close_updates_status_line_in_place_without_duplicate_heading(queue_env):
    """Acceptance item 6: the heading's status line is updated in place,
    never left stale and never duplicated by a second heading block."""
    queue_env["history_dir"].mkdir(parents=True, exist_ok=True)
    history_file = queue_env["history_dir"] / "item_open_p1.md"
    history_file.write_text(
        "# An open P1 item in progress\n\nstatus: in_progress · target: target A\n\n"
        "Some narrative.\n",
        encoding="utf-8",
    )

    data = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    item = next(i for i in data["items"] if i["id"] == "item_open_p1")
    item["note"] = "Closing note."
    queue_env["backlog"].write_text(pq.canonical_dump(data), encoding="utf-8")

    rc = pq.main(["status", "--id", "item_open_p1", "--set", "done"])
    assert rc == 0

    text = history_file.read_text(encoding="utf-8")
    assert text.count("status: in_progress") == 0
    assert text.count("status: done") == 1
    assert text.count("# An open P1 item in progress") == 1  # no duplicate heading block


# --- GOV.ORCH.9 acceptance item 6: status moves across the terminal boundary,
# each direction with its own test -----------------------------------------

def test_status_open_to_terminal_moves_item_to_reserve(queue_env):
    rc = pq.main(["status", "--id", "item_open_p0", "--set", "automated_validated"])
    assert rc == 0

    active_after = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    assert all(i["id"] != "item_open_p0" for i in active_after["items"])

    terminal_after = json.loads(queue_env["backlog_terminal"].read_text(encoding="utf-8"))
    moved = next(i for i in terminal_after["items"] if i["id"] == "item_open_p0")
    assert moved["status"] == "automated_validated"
    assert moved["title"] == "An open P0 item, planned"  # row content otherwise unchanged


def test_status_terminal_reopening_moves_item_back_to_active_set(queue_env):
    rc = pq.main(["status", "--id", "item_done", "--set", "in_progress"])
    assert rc == 0

    terminal_after = json.loads(queue_env["backlog_terminal"].read_text(encoding="utf-8"))
    assert all(i["id"] != "item_done" for i in terminal_after["items"])

    active_after = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    reopened = next(i for i in active_after["items"] if i["id"] == "item_done")
    assert reopened["status"] == "in_progress"
    assert reopened["title"] == "A done item"  # row content otherwise unchanged


# --- GOV.ORCH.9 amendment 2026-11-14: cold shards of the terminal reserve ---

def _ids(path):
    return [i["id"] for i in json.loads(path.read_text(encoding="utf-8"))["items"]]


def test_rotate_moves_oldest_reserve_rows_into_a_cold_shard(queue_env):
    hot_before = json.loads(queue_env["backlog_terminal"].read_text(encoding="utf-8"))["items"]
    assert pq.main(["rotate-backlog-terminal", "--into", "2026", "--keep", "1"]) == 0

    shard = queue_env["backlog_terminal"].parent / "backlog_terminal_2026.json"
    assert json.loads(shard.read_text(encoding="utf-8"))["items"] == hot_before[:-1]
    assert _ids(queue_env["backlog_terminal"]) == [hot_before[-1]["id"]]


def test_rotate_rejects_a_bad_shard_label(queue_env):
    with pytest.raises(pq.QueueToolError):
        pq.cmd_rotate_backlog_terminal(pq.build_parser().parse_args(
            ["rotate-backlog-terminal", "--into", "../x", "--keep", "0"]))


def test_new_terminal_rows_go_to_the_hot_reserve_and_shard_rows_stay_put(queue_env):
    assert pq.main(["rotate-backlog-terminal", "--into", "2026", "--keep", "0"]) == 0
    shard = queue_env["backlog_terminal"].parent / "backlog_terminal_2026.json"
    shard_ids = _ids(shard)

    assert pq.main(["status", "--id", "item_open_p0", "--set", "done"]) == 0

    assert _ids(shard) == shard_ids
    assert _ids(queue_env["backlog_terminal"]) == ["item_open_p0"]
    active, terminal = pq.load_backlog_both()
    assert {i["id"] for i in terminal["items"]} == set(shard_ids) | {"item_open_p0"}


def test_reopening_a_cold_shard_row_moves_it_back_to_the_active_set(queue_env):
    assert pq.main(["rotate-backlog-terminal", "--into", "2026", "--keep", "0"]) == 0
    shard = queue_env["backlog_terminal"].parent / "backlog_terminal_2026.json"

    assert pq.main(["status", "--id", "item_done", "--set", "in_progress"]) == 0

    assert "item_done" not in _ids(shard)
    assert "item_done" not in _ids(queue_env["backlog_terminal"])
    assert "item_done" in _ids(queue_env["backlog"])


def test_retitle_priority_re_rates_an_item_and_keeps_its_status(queue_env):
    assert pq.main(["retitle", "--id", "item_open_p0", "--priority", "P2"]) == 0
    item = next(i for i in json.loads(queue_env["backlog"].read_text(encoding="utf-8"))["items"]
                if i["id"] == "item_open_p0")
    assert item["priority"] == "P2"
    assert item["status"] == "planned"
    assert item["title"] == "An open P0 item, planned"


# --- GOV.ORCH.5 amendment (proposed, section 8): migrate-open-notes -------

def test_migrate_open_notes_requires_include_open_flag(queue_env):
    with pytest.raises(SystemExit):
        pq.build_parser().parse_args(["migrate-open-notes"])


def test_migrate_open_notes_moves_open_item_note_and_leaves_pointer(queue_env):
    before = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    before_note = next(i for i in before["items"] if i["id"] == "item_open_p1")["note"]

    rc = pq.main(["migrate-open-notes", "--include-open"])
    assert rc == 0

    after = json.loads(queue_env["backlog"].read_text(encoding="utf-8"))
    item = next(i for i in after["items"] if i["id"] == "item_open_p1")
    assert item["note"] == "see docs/history/backlog/item_open_p1.md"
    # Never touches status, priority, title or target.
    assert item["status"] == "in_progress"
    assert item["title"] == "An open P1 item in progress"

    history_file = queue_env["history_dir"] / "item_open_p1.md"
    assert history_file.exists()
    assert before_note in history_file.read_text(encoding="utf-8")

    # A planned item with an empty note is left alone (nothing to move).
    untouched = next(i for i in after["items"] if i["id"] == "item_open_p0")
    assert untouched["note"] == ""
    assert not (queue_env["history_dir"] / "item_open_p0.md").exists()

    # A terminal item's note is out of scope for this command -- it lives in
    # the reserve, not the active file this command reads.
    terminal = json.loads(queue_env["backlog_terminal"].read_text(encoding="utf-8"))
    done_item = next(i for i in terminal["items"] if i["id"] == "item_done")
    assert done_item["note"] == "DONE narrative that must move verbatim to history."


def test_migrate_open_notes_appends_under_dated_heading_to_existing_file(queue_env):
    queue_env["history_dir"].mkdir(parents=True, exist_ok=True)
    existing_path = queue_env["history_dir"] / "item_open_p1.md"
    existing_path.write_text("# An open P1 item in progress\n\nstatus: in_progress\n\nEarlier note text.\n",
                              encoding="utf-8")

    rc = pq.main(["migrate-open-notes", "--include-open"])
    assert rc == 0

    text = existing_path.read_text(encoding="utf-8")
    assert "Earlier note text." in text  # nothing pre-existing is lost
    assert "some in-flight note, stays in JSON while open" in text
    assert re.search(r"## \d{4}-\d{2}-\d{2}", text), "moved note must land under a dated heading"


def test_migrate_open_notes_is_idempotent_and_never_double_moves(queue_env):
    rc1 = pq.main(["migrate-open-notes", "--include-open"])
    assert rc1 == 0
    history_file = queue_env["history_dir"] / "item_open_p1.md"
    first_pass = history_file.read_text(encoding="utf-8")

    rc2 = pq.main(["migrate-open-notes", "--include-open"])
    assert rc2 == 0
    second_pass = history_file.read_text(encoding="utf-8")
    assert first_pass == second_pass  # already a pointer -- nothing left to move


# --- GOV.ORCH.8: redaction --------------------------------------------

def test_redact_narrative_replaces_private_ip_and_device_hostname():
    text = "endpoint 10.1.2.3 is FW-CKP-ARKTEST-01 on the estate."
    out = pq.redact_narrative(text)
    assert "10.1.2.3" not in out and "<PRIVATE_IP>" in out
    assert "FW-CKP-ARKTEST-01" not in out and "<DEVICE_NAME>" in out


def test_redact_narrative_keeps_loopback_and_documentation_ip():
    text = "see 127.0.0.1 and 192.0.2.10 in the fixture."
    out = pq.redact_narrative(text)
    assert "127.0.0.1" in out
    assert "192.0.2.10" in out


def test_redact_narrative_honours_privacy_terms_file(tmp_path, monkeypatch):
    terms_file = tmp_path / "privacy_terms.txt"
    terms_file.write_text("ACMECORP\n# a comment\n\n", encoding="utf-8")
    monkeypatch.setattr(pq, "PRIVACY_TERMS_FILE", terms_file)
    out = pq.redact_narrative("the ACMECORP estate was scanned.")
    assert "ACMECORP" not in out
    assert "<ORG>" in out


def test_redact_narrative_no_privacy_terms_file_is_a_no_op(tmp_path, monkeypatch):
    monkeypatch.setattr(pq, "PRIVACY_TERMS_FILE", tmp_path / "missing.txt")
    assert pq.redact_narrative("plain text, nothing to redact.") == "plain text, nothing to redact."


# --- GOV.ORCH.8 AC-4: build/decision subcommands round-trip ---------------

def test_build_add_status_note_round_trip(queue_env):
    rc = pq.main([
        "build", "add", "--build", "new_build", "--title", "A new build",
        "--status", "in_progress", "--advance-now", "--summary",
        "First sentence stays. Extra evidence prose " + ("and more of it " * 30),
    ])
    assert rc == 0
    data = json.loads(queue_env["build_history"].read_text(encoding="utf-8"))
    added = next(b for b in data["builds"] if b["build"] == "new_build")
    assert added["status"] == "in_progress"
    assert len(added["summary"]) <= pq.SUMMARY_TRUNCATE
    assert added["detail"] == "docs/history/builds/new_build.md"
    doc = queue_env["history_builds_dir"] / "new_build.md"
    assert doc.exists()
    assert "and more of it" in doc.read_text(encoding="utf-8")

    rc_status = pq.main(["build", "status", "--build", "new_build", "--set", "done"])
    assert rc_status == 0
    data2 = json.loads(queue_env["build_history"].read_text(encoding="utf-8"))
    assert next(b for b in data2["builds"] if b["build"] == "new_build")["status"] == "done"

    rc_note = pq.main(["build", "note", "--build", "new_build", "--text", "A follow-up note."])
    assert rc_note == 0
    assert "A follow-up note." in doc.read_text(encoding="utf-8")


def test_build_add_refuses_duplicate(queue_env):
    pq.main(["build", "add", "--build", "dup_build", "--title", "x",
             "--status", "planned", "--advance-now"])
    rc = pq.main(["build", "add", "--build", "dup_build", "--title", "y",
                  "--status", "planned", "--advance-now"])
    assert rc != 0


def test_decision_open_and_decide_round_trip(queue_env):
    rc = pq.main([
        "decision", "open", "--id", "dec_new", "--question", "A new open question?",
        "--decide-by", "build_z",
    ])
    assert rc == 0
    data = json.loads(queue_env["roadmap"].read_text(encoding="utf-8"))
    dec = next(d for d in data["open_decisions"] if d["id"] == "dec_new")
    assert dec["status"] == "open"
    assert dec["decide_by"] == "build_z"

    rc_decide = pq.main(["decision", "decide", "--id", "dec_new", "--decision", "DECIDED: chose it."])
    assert rc_decide == 0
    data2 = json.loads(queue_env["roadmap"].read_text(encoding="utf-8"))
    dec2 = next(d for d in data2["open_decisions"] if d["id"] == "dec_new")
    assert dec2["status"] == "decided"


def test_render_includes_recent_builds_section(queue_env):
    pq.main(["render"])
    content = queue_env["queue"].read_text(encoding="utf-8")
    assert "## Recent builds" in content
    assert "build_x" in content


def test_json_load_failure_reports_line_and_column(queue_env, capsys):
    queue_env["backlog"].write_text('{"items": [ { "id": "x" ]}', encoding="utf-8")
    rc = pq.main(["render"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "line" in err and "column" in err


# --- The defect: `build add` must leave project/ internally consistent ------
#
# backlog `project_queue_cannot_write_roadmap_now_next`: build_history.json is
# newest-first, so a record inserted at its head IS the current build, and
# tools.delivery.project_plan rule R1 requires roadmap now_next.now.build (R2:
# current_build too) to equal it. `build add` used to write only the history
# record, so a clean invocation reddened
# tests/test_architecture_convergence.py and the only repair was hand-editing
# roadmap.json -- forbidden by GOV.ORCH.5 / GOV.ORCH.8.

def _warnings_for(env) -> list[str]:
    from tools.delivery.project_plan import _cross_authority_warnings

    roadmap = json.loads(env["roadmap"].read_text(encoding="utf-8"))
    history = json.loads(env["build_history"].read_text(encoding="utf-8"))
    features = json.loads(env["feature_registry"].read_text(encoding="utf-8"))
    backlog = json.loads(env["backlog"].read_text(encoding="utf-8"))
    backlog_terminal = json.loads(env["backlog_terminal"].read_text(encoding="utf-8"))
    return _cross_authority_warnings(
        roadmap, features.get("features") or [], history.get("builds") or [],
        (backlog.get("items") or []) + (backlog_terminal.get("items") or []),
    )


def test_build_add_leaves_no_cross_authority_contradiction(queue_env):
    """A `build add` through the real CLI must produce a project state the
    cross-authority gate accepts, with no hand-editing of roadmap.json."""
    before = set(_warnings_for(queue_env))

    rc = pq.main([
        "build", "add", "--build", "build_z", "--title", "A recorded build",
        "--status", "in_progress", "--movement", "DOCS", "--advance-now",
        "--summary", "One sentence summary.",
    ])
    assert rc == 0

    introduced = [w for w in _warnings_for(queue_env) if w not in before]
    assert introduced == [], introduced

    roadmap = json.loads(queue_env["roadmap"].read_text(encoding="utf-8"))
    history = json.loads(queue_env["build_history"].read_text(encoding="utf-8"))
    assert history["builds"][0]["build"] == "build_z"        # newest-first head
    assert roadmap["now_next"]["now"]["build"] == "build_z"  # R1
    assert roadmap["current_build"] == "build_z"             # R2

    # Historical outcomes are appended to, never rewritten.
    assert any(b["build"] == "build_x" for b in history["builds"])
    assert next(b for b in history["builds"] if b["build"] == "build_x")["status"] == "in_progress"

    # Canonical on-disk form preserved for both files.
    for key in ("roadmap", "build_history"):
        raw = queue_env[key].read_text(encoding="utf-8")
        assert raw == pq.canonical_dump(json.loads(raw))


def test_build_add_requires_explicit_pointer_advance(queue_env):
    """The pointer move is never implicit: the caller states it on the command
    line, because a head insert necessarily redefines the current build."""
    with pytest.raises(SystemExit):
        pq.build_parser().parse_args([
            "build", "add", "--build", "build_z", "--title", "t", "--status", "planned",
        ])


def test_build_add_promotes_next_when_next_becomes_now(queue_env):
    """If the build becoming NOW is the one roadmap called NEXT, NEXT moves on
    rather than duplicating NOW."""
    roadmap = json.loads(queue_env["roadmap"].read_text(encoding="utf-8"))
    roadmap["now_next"]["upcoming"] = [
        {"build": "build_later", "title": "Later", "status": "planned"},
    ]
    queue_env["roadmap"].write_text(pq.canonical_dump(roadmap), encoding="utf-8")

    rc = pq.main([
        "build", "add", "--build", "build_y", "--title", "Next title",
        "--status", "in_progress", "--advance-now", "--summary", "Promoted.",
    ])
    assert rc == 0
    after = json.loads(queue_env["roadmap"].read_text(encoding="utf-8"))
    assert after["now_next"]["now"]["build"] == "build_y"
    assert after["now_next"]["next"]["build"] == "build_later"
    assert after["now_next"]["upcoming"] == []


def test_build_add_enforces_record_contract_summary_and_status(queue_env):
    """build_history.json's own record_contract: summary <= 2 sentences, status
    inside tools.delivery.project_plan STATUS_VALUES. Nothing is written when either
    fails."""
    original = queue_env["build_history"].read_text(encoding="utf-8")

    rc_long = pq.main([
        "build", "add", "--build", "x", "--title", "t", "--status", "planned",
        "--advance-now", "--summary", "One. Two. Three.",
    ])
    assert rc_long != 0
    rc_status = pq.main([
        "build", "add", "--build", "y", "--title", "t", "--status", "almost_done",
        "--advance-now", "--summary", "Fine.",
    ])
    assert rc_status != 0
    assert queue_env["build_history"].read_text(encoding="utf-8") == original


# --- automatic rotation of the hot reserve (80 % -> 50 % of the limit) ---

def _big_terminal_row(n: int, size: int) -> dict:
    return {"id": f"item_big_{n:03d}", "category": "Cat A", "title": f"Big {n}",
            "status": "done", "priority": "P2", "target": "t", "note": "x" * size}


def test_status_write_rotates_a_full_hot_reserve_into_the_current_month_shard(queue_env, monkeypatch):
    monkeypatch.setattr(pq, "BACKLOG_TERMINAL_LIMIT", 10_000)
    monkeypatch.setattr(pq, "_auto_rotate_label", lambda: "2026_12")
    doc = json.loads(queue_env["backlog_terminal"].read_text(encoding="utf-8"))
    doc["items"] = [_big_terminal_row(n, 600) for n in range(12)]
    queue_env["backlog_terminal"].write_text(pq.canonical_dump(doc), encoding="utf-8")
    before = {i["id"] for i in doc["items"]}

    assert pq.main(["status", "--id", "item_open_p0", "--set", "done"]) == 0

    hot_path = queue_env["backlog_terminal"]
    shard = hot_path.parent / "backlog_terminal_2026_12.json"
    assert shard.exists()
    assert len(hot_path.read_bytes()) < 10_000 * 0.5
    shard_ids = _ids(shard)
    assert shard_ids == [f"item_big_{n:03d}" for n in range(len(shard_ids))]  # oldest first
    assert "item_open_p0" in _ids(hot_path)
    _, terminal = pq.load_backlog_both()
    assert {i["id"] for i in terminal["items"]} == before | {"item_open_p0"}


def test_status_write_below_the_high_water_mark_does_not_rotate(queue_env, monkeypatch):
    monkeypatch.setattr(pq, "_auto_rotate_label", lambda: "2026_12")
    assert pq.main(["status", "--id", "item_open_p0", "--set", "done"]) == 0
    assert not (queue_env["backlog_terminal"].parent / "backlog_terminal_2026_12.json").exists()


def test_budget_test_and_tool_share_one_limit():
    import test_project_files_budget as budget
    assert budget.BACKLOG_TERMINAL_LIMIT is pq.BACKLOG_TERMINAL_LIMIT or \
        budget.BACKLOG_TERMINAL_LIMIT == pq.BACKLOG_TERMINAL_LIMIT
