#!/usr/bin/env python3
"""Single authority for tool-rendered bookkeeping files: re-render at ship merge and guard against hand edits.

Rendered files (derived deterministically from repository sources):
  - project/QUEUE.md                                 (tools/delivery/project_queue.py)
  - docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md   (tools/delivery/successor_index.py)
  - docs/history/INDEX.md                            (tools/delivery/build_history_index.py)
  - docs/repo_inventory.csv                          (tools/delivery/lane_harness.py::repo_inventory_plan)
  - tools/security/aiview_leak_audit/routes.json     (tools/security/aiview_leak_audit/gen_routes.py)

At ship time, a lane's own diff to these files is dropped before merge ("ours = re-render") and `render` re-renders
them on the merged tree. In lane validation, `guard` fails any lane whose diff edits a rendered file by hand, with
the message to use `project_queue.py` instead.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
for _p in (REPO, HERE):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_history_index  # noqa: E402
import project_queue as pq  # noqa: E402
import successor_index  # noqa: E402

QUEUE_PATH = "project/QUEUE.md"
SUCCESSOR_INDEX_PATH = "docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md"
BUILD_HISTORY_INDEX_PATH = "docs/history/INDEX.md"
REPO_INVENTORY_PATH = "docs/repo_inventory.csv"
AIVIEW_ROUTES_PATH = "tools/security/aiview_leak_audit/routes.json"
ROUTE_GOLDEN_PATH = "ui2/service/src/test/resources/authorization/route-authorization-decision-table.golden.txt"

RENDERED_PATHS: tuple[str, ...] = (
    QUEUE_PATH,
    SUCCESSOR_INDEX_PATH,
    BUILD_HISTORY_INDEX_PATH,
    REPO_INVENTORY_PATH,
    AIVIEW_ROUTES_PATH,
)

SOURCE_PATTERNS: dict[str, re.Pattern[str]] = {
    QUEUE_PATH: re.compile(
        r"^(project/(backlog\.json|archive/backlog_terminal[^/]*\.json|roadmap\.json|build_history\.json)"
        r"|tools/delivery/(project_queue|rendered_files)\.py)$"
    ),
    SUCCESSOR_INDEX_PATH: re.compile(
        r"^(docs/design/(?!DECISION_RECORD_SUCCESSOR_INDEX\.md$)[^/]+\.md|[^/]+\.md"
        r"|tools/delivery/(successor_index|rendered_files)\.py)$"
    ),
    BUILD_HISTORY_INDEX_PATH: re.compile(
        r"^(project/(build_history\.json|archive/build_history_[^/]*\.json)"
        r"|tools/delivery/(build_history_index|project_queue|rendered_files)\.py)$"
    ),
    REPO_INVENTORY_PATH: re.compile(
        r"^tools/(tests/test_[^/]*\.py|delivery/(lane_harness|rendered_files)\.py|[^/]+/[^/]+\.py)$"
    ),
    AIVIEW_ROUTES_PATH: re.compile(
        r"^(ui2/service/src/test/resources/authorization/route-authorization-.*\.golden\.txt"
        r"|tools/security/aiview_leak_audit/gen_routes\.py|tools/delivery/rendered_files\.py)$"
    ),
}

PINNED_TOOL_TESTS = frozenset({
    "test_gov_po_3_ci_privacy_gate_baseline.py",
    "test_live_project_governance.py",
    "test_live_tooling_discovery.py",
})

INVENTORY_ROW = (
    "tests/{name},false,true,true,file,LIVE_TOOLING,tools/tests/{name},live-test; discovery,"
    ".github/workflows/validation.yml:375,Tests live Java delivery/governance or a retained tool; "
    "retain coverage outside history."
)

_GENERATED_RE = re.compile(r"Generated:\s*(\S+)")


def _hand_edit_msg(path: str, detail: str, extra_tool: str = "") -> str:
    suffix = f" (or `{extra_tool}` for `{path}`)" if extra_tool else ""
    return (
        f"{path} is a rendered file and was edited by hand ({detail}); "
        f"do not edit rendered files by hand — use project_queue.py instead "
        f"(`python3 tools/delivery/project_queue.py`){suffix}."
    )


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)


def _git_show(root: Path, ref: str, path: str) -> str | None:
    proc = _git(root, "show", f"{ref}:{path}")
    return proc.stdout if proc.returncode == 0 else None


def _git_ls_names(root: Path, ref: str, prefix: str) -> list[str]:
    proc = _git(root, "ls-tree", "-r", "--name-only", ref, prefix)
    if proc.returncode != 0:
        return []
    return [line for line in proc.stdout.splitlines() if line]


def _extract_generated(text: str) -> str | None:
    match = _GENERATED_RE.search(text or "")
    return match.group(1) if match else None


# ---------------------------------------------------------------------------
# Renderers operating on an arbitrary repository root
# ---------------------------------------------------------------------------


def _load_queue_inputs_from_disk(root: Path) -> tuple[dict, dict, dict, list[dict]] | None:
    backlog_path = root / "project" / "backlog.json"
    roadmap_path = root / "project" / "roadmap.json"
    if not backlog_path.is_file() or not roadmap_path.is_file():
        return None
    backlog = pq.load_json(backlog_path)
    roadmap = pq.load_json(roadmap_path)
    term_path = root / "project" / "archive" / "backlog_terminal.json"
    terminal = pq.load_json(term_path) if term_path.is_file() else pq._empty_backlog_doc()
    cold: list[dict] = []
    archive_dir = root / "project" / "archive"
    if archive_dir.is_dir():
        for shard_path in sorted(archive_dir.glob("backlog_terminal_*.json")):
            shard = pq.load_json(shard_path)
            cold.extend(shard.get("items") or [])
    terminal = {**terminal, "items": cold + list(terminal.get("items") or [])}
    pq.validate_backlog_split(backlog, terminal)
    bh_path = root / "project" / "build_history.json"
    builds: list[dict] = []
    if bh_path.is_file():
        builds = list((pq.load_json(bh_path).get("builds") or [])[:5])
    return backlog, terminal, roadmap, builds


def _render_queue_from_inputs(
    backlog: dict,
    terminal: dict,
    roadmap: dict,
    recent_builds: list[dict],
    generated: str | None = None,
) -> str:
    orig_recent = pq._recent_builds
    pq._recent_builds = lambda limit=5: recent_builds[:limit]
    try:
        return pq.render_queue_md(backlog, roadmap, terminal, generated=generated)
    finally:
        pq._recent_builds = orig_recent


def render_project_queue(root: Path, generated: str | None = None) -> str | None:
    inputs = _load_queue_inputs_from_disk(root)
    if inputs is None:
        return None
    backlog, terminal, roadmap, builds = inputs
    return _render_queue_from_inputs(backlog, terminal, roadmap, builds, generated=generated)


def _queue_current_at_ref(root: Path, ref: str) -> bool:
    queue_text = _git_show(root, ref, QUEUE_PATH)
    backlog_raw = _git_show(root, ref, "project/backlog.json")
    roadmap_raw = _git_show(root, ref, "project/roadmap.json")
    if queue_text is None or backlog_raw is None or roadmap_raw is None:
        return False
    try:
        backlog = json.loads(backlog_raw)
        roadmap = json.loads(roadmap_raw)
        term_raw = _git_show(root, ref, "project/archive/backlog_terminal.json")
        terminal = json.loads(term_raw) if term_raw is not None else pq._empty_backlog_doc()
        cold: list[dict] = []
        for p in sorted(_git_ls_names(root, ref, "project/archive")):
            name = Path(p).name
            if name.startswith("backlog_terminal_") and name.endswith(".json"):
                s_raw = _git_show(root, ref, p)
                if s_raw is not None:
                    cold.extend(json.loads(s_raw).get("items") or [])
        terminal = {**terminal, "items": cold + list(terminal.get("items") or [])}
        pq.validate_backlog_split(backlog, terminal)
        bh_raw = _git_show(root, ref, "project/build_history.json")
        builds = list((json.loads(bh_raw).get("builds") or [])[:5]) if bh_raw is not None else []
    except (ValueError, pq.QueueToolError):
        return False
    expected = _render_queue_from_inputs(
        backlog, terminal, roadmap, builds, generated=_extract_generated(queue_text)
    )
    prev = expected.replace(
        "run: py tools/delivery/project_queue.py render)",
        "run: py scripts/project_queue.py render)",
        1,
    )
    return queue_text in (expected, prev)


def _successor_records_at(root: Path) -> list[successor_index.Record] | None:
    design = root / "docs" / "design"
    if not design.is_dir():
        return None
    index_path = design / "DECISION_RECORD_SUCCESSOR_INDEX.md"
    md_files = [p for p in sorted(design.glob("*.md")) if p != index_path]
    if not md_files and not index_path.exists():
        return None
    docs = {p.name for p in md_files}
    docs.update(p.name for p in root.glob("*.md"))
    result: list[successor_index.Record] = []
    for path in md_files:
        text = path.read_text(encoding="utf-8")
        block = successor_index._status_block(text)
        match = successor_index.RELATION.search(block)
        relation, target = "standalone", ""
        if match:
            candidate_relation = " ".join(match.group(1).lower().split())
            candidates = re.findall(r"[A-Za-z0-9_.-]+\.md", block[match.end():])
            target = next((Path(v).name for v in candidates if Path(v).name in docs), "")
            if target:
                relation = candidate_relation
        date_match = successor_index.DATE.search(block)
        result.append(successor_index.Record(
            path.name,
            successor_index._subject(text, path.stem),
            date_match.group(1) if date_match else "—",
            relation,
            target,
        ))
    return result


def _format_successor_index(rows: list[successor_index.Record]) -> str:
    bad = successor_index.unresolved(rows)
    if bad:
        raise ValueError("unresolved status relation(s): " + ", ".join(r.name for r in bad))
    lines = [
        "# Decision-record successor index",
        "",
        "Generated by `python3 tools/delivery/successor_index.py render`; do not edit by hand.",
        "",
        "## Records",
        "",
        "| Record | Relation | Target | Date | Subject |",
        "| --- | --- | --- | --- | --- |",
    ]
    for record in rows:
        target = f"`{record.target}`" if record.target else "—"
        lines.append(f"| `{record.name}` | {record.relation} | {target} | {record.date} | {record.subject} |")
    lines.extend(["", "## Chains", ""])
    targets = sorted({record.target for record in rows if record.target})
    for target in targets:
        lines.extend([f"### `{target}`", ""])
        for record in rows:
            if record.target == target:
                lines.append(f"- `{record.name}` — {record.relation} ({record.date})")
        lines.append("")
    standalone = [record for record in rows if record.relation == "standalone"]
    lines.extend(["### Standalone", ""])
    lines.extend(f"- `{record.name}` ({record.date})" for record in standalone)
    return "\n".join(lines).rstrip() + "\n"


def render_successor_index(root: Path) -> str | None:
    rows = _successor_records_at(root)
    if rows is None:
        return None
    return _format_successor_index(rows)


def _format_build_history_index(builds: list[dict]) -> str:
    rows = []
    for build in builds:
        summary = build_history_index._cell(build.get("summary"))
        if len(summary) > build_history_index.SUMMARY_LIMIT:
            summary = summary[:build_history_index.SUMMARY_LIMIT].rstrip() + "…"
        rows.append(
            f"| `{build_history_index._cell(build.get('build'))}` "
            f"| {build_history_index._cell(build.get('status')) or '—'} "
            f"| {build_history_index._dates(build)} | {build_history_index._cell(build.get('title'))} "
            f"| {summary} | {build_history_index._docs(build)} |"
        )
    return build_history_index.HEADER + "\n".join(rows) + "\n"


def render_build_history_index(root: Path) -> str | None:
    history_path = root / "project" / "build_history.json"
    if not history_path.is_file():
        return None
    builds = list(json.loads(history_path.read_text(encoding="utf-8")).get("builds") or [])
    archive_dir = root / "project" / "archive"
    if archive_dir.is_dir():
        for path in sorted(archive_dir.glob("build_history_*.json")):
            builds.extend(json.loads(path.read_text(encoding="utf-8")).get("builds") or [])
    return _format_build_history_index(builds)


def _build_history_index_current_at_ref(root: Path, ref: str) -> bool:
    idx_text = _git_show(root, ref, BUILD_HISTORY_INDEX_PATH)
    bh_raw = _git_show(root, ref, "project/build_history.json")
    if idx_text is None or bh_raw is None:
        return False
    try:
        builds = list(json.loads(bh_raw).get("builds") or [])
        for p in sorted(_git_ls_names(root, ref, "project/archive")):
            name = Path(p).name
            if name.startswith("build_history_") and name.endswith(".json"):
                a_raw = _git_show(root, ref, p)
                if a_raw is not None:
                    builds.extend(json.loads(a_raw).get("builds") or [])
    except ValueError:
        return False
    expected = _format_build_history_index(builds)
    legacy = expected.replace(
        "by `tools/delivery/build_history_index.py`",
        "by `scripts/build_history_index.py`",
        1,
    )
    return idx_text in (expected, legacy)


def repo_inventory_plan(root: Path) -> tuple[str | None, list[str], list[str]]:
    """Compute updated docs/repo_inventory.csv text for tools/tests/test_*.py (None when already current)."""
    path = root / REPO_INVENTORY_PATH
    tests_dir = root / "tools" / "tests"
    if not path.is_file() or not tests_dir.is_dir():
        return None, [], []
    text = path.read_text(encoding="utf-8")
    return _repo_inventory_plan_from_text(text, {p.name for p in tests_dir.glob("test_*.py")})


def _repo_inventory_plan_from_text(text: str, on_disk: set[str]) -> tuple[str | None, list[str], list[str]]:
    lines = text.splitlines()
    rows = list(csv.reader(io.StringIO(text)))
    if not rows or len(rows) != len(lines):
        raise ValueError("docs/repo_inventory.csv has empty or multi-line rows")
    header = rows[0]
    col = {name: i for i, name in enumerate(header)}
    for required in ("path", "classification", "proposed_destination"):
        if required not in col:
            raise ValueError(f"docs/repo_inventory.csv missing column {required!r}")
    live_rows: dict[str, int] = {}
    for index, row in enumerate(rows[1:], start=1):
        if len(row) != len(header):
            raise ValueError(f"docs/repo_inventory.csv row {index + 1} has {len(row)} columns, expected {len(header)}")
        if row[col["path"]].startswith("tests/test_") and row[col["classification"]] == "LIVE_TOOLING":
            live_rows[Path(row[col["path"]]).name] = index
    added = sorted(on_disk - set(live_rows) - set(PINNED_TOOL_TESTS))
    removed = sorted(
        n for n in set(live_rows) - on_disk
        if rows[live_rows[n]][col["proposed_destination"]].startswith("tools/tests/")
    )
    if not added and not removed:
        return None, [], []
    keep = [line for i, line in enumerate(lines) if not any(live_rows[n] == i for n in removed)]
    for name in added:
        new = INVENTORY_ROW.format(name=name)
        at = None
        for i, line in enumerate(keep):
            first = line.split(",", 1)[0]
            if first.startswith("tests/test_") and first <= "tests/" + name:
                at = i + 1
        if at is None:
            at = next((i for i, line in enumerate(keep) if line.startswith("tests/")), len(keep))
        keep.insert(at, new)
    return "\n".join(keep) + "\n", added, removed


def render_aiview_routes(root: Path) -> str | None:
    golden = root / ROUTE_GOLDEN_PATH
    if not golden.is_file():
        return None
    from tools.security.aiview_leak_audit import gen_routes

    return gen_routes.render(gen_routes.derive(golden.read_text(encoding="utf-8")))


# ---------------------------------------------------------------------------
# Re-render on merged tree & staleness check
# ---------------------------------------------------------------------------


def render_all(root: Path, preserve_generated_from: str | None = None) -> list[str]:
    """Re-render all applicable rendered files on `root`; return repo-relative paths whose contents changed."""
    root = root.resolve()
    updated: list[str] = []

    # 1. project/QUEUE.md
    if (root / "project" / "backlog.json").is_file() and (root / "project" / "roadmap.json").is_file():
        q_file = root / QUEUE_PATH
        current = q_file.read_text(encoding="utf-8") if q_file.is_file() else ""
        existing_gen = _extract_generated(current)
        expected_existing = render_project_queue(root, generated=existing_gen)
        if expected_existing is not None:
            prev_header = expected_existing.replace(
                "run: py tools/delivery/project_queue.py render)",
                "run: py scripts/project_queue.py render)",
                1,
            )
            if current not in (expected_existing, prev_header):
                ref_gen = None
                if preserve_generated_from:
                    ref_queue = _git_show(root, preserve_generated_from, QUEUE_PATH)
                    ref_gen = _extract_generated(ref_queue or "")
                rendered = render_project_queue(root, generated=ref_gen)
                if rendered is not None and rendered != current:
                    q_file.parent.mkdir(parents=True, exist_ok=True)
                    q_file.write_text(rendered, encoding="utf-8")
                    updated.append(QUEUE_PATH)

    # 2. docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md
    succ = render_successor_index(root)
    if succ is not None:
        s_file = root / SUCCESSOR_INDEX_PATH
        current = s_file.read_text(encoding="utf-8") if s_file.is_file() else ""
        if current != succ:
            s_file.parent.mkdir(parents=True, exist_ok=True)
            s_file.write_text(succ, encoding="utf-8")
            updated.append(SUCCESSOR_INDEX_PATH)

    # 3. docs/history/INDEX.md
    bh_idx = render_build_history_index(root)
    if bh_idx is not None and ((root / BUILD_HISTORY_INDEX_PATH).is_file() or (root / "docs" / "history").is_dir()):
        i_file = root / BUILD_HISTORY_INDEX_PATH
        current = i_file.read_text(encoding="utf-8") if i_file.is_file() else ""
        legacy = bh_idx.replace(
            "by `tools/delivery/build_history_index.py`",
            "by `scripts/build_history_index.py`",
            1,
        )
        if current not in (bh_idx, legacy):
            i_file.parent.mkdir(parents=True, exist_ok=True)
            i_file.write_text(bh_idx, encoding="utf-8")
            updated.append(BUILD_HISTORY_INDEX_PATH)

    # 4. docs/repo_inventory.csv
    inv_text, _, _ = repo_inventory_plan(root)
    if inv_text is not None:
        inv_file = root / REPO_INVENTORY_PATH
        current = inv_file.read_text(encoding="utf-8") if inv_file.is_file() else ""
        if current != inv_text:
            inv_file.write_text(inv_text, encoding="utf-8")
            updated.append(REPO_INVENTORY_PATH)

    # 5. tools/security/aiview_leak_audit/routes.json
    routes_text = render_aiview_routes(root)
    if routes_text is not None and (root / "tools" / "security" / "aiview_leak_audit").is_dir():
        r_file = root / AIVIEW_ROUTES_PATH
        current = r_file.read_text(encoding="utf-8") if r_file.is_file() else ""
        if current != routes_text:
            r_file.write_text(routes_text, encoding="utf-8")
            updated.append(AIVIEW_ROUTES_PATH)

    return updated


def stale_rendered_files(root: Path) -> list[str]:
    """Return rendered file paths on `root` whose on-disk content does not match their renderer."""
    root = root.resolve()
    stale: list[str] = []

    if (root / "project" / "backlog.json").is_file() and (root / "project" / "roadmap.json").is_file():
        q_file = root / QUEUE_PATH
        current = q_file.read_text(encoding="utf-8") if q_file.is_file() else ""
        try:
            expected = render_project_queue(root, generated=_extract_generated(current))
        except pq.QueueToolError:
            expected = None
        if expected is None:
            stale.append(QUEUE_PATH)
        else:
            prev = expected.replace(
                "run: py tools/delivery/project_queue.py render)",
                "run: py scripts/project_queue.py render)",
                1,
            )
            if current not in (expected, prev):
                stale.append(QUEUE_PATH)

    if (root / SUCCESSOR_INDEX_PATH).is_file():
        try:
            succ = render_successor_index(root)
        except ValueError:
            succ = None
        if succ is None or (root / SUCCESSOR_INDEX_PATH).read_text(encoding="utf-8") != succ:
            stale.append(SUCCESSOR_INDEX_PATH)

    if (root / "project" / "build_history.json").is_file() and (root / BUILD_HISTORY_INDEX_PATH).is_file():
        try:
            bh_idx = render_build_history_index(root)
        except ValueError:
            bh_idx = None
        current = (root / BUILD_HISTORY_INDEX_PATH).read_text(encoding="utf-8")
        legacy = (bh_idx or "").replace(
            "by `tools/delivery/build_history_index.py`",
            "by `scripts/build_history_index.py`",
            1,
        )
        if bh_idx is None or current not in (bh_idx, legacy):
            stale.append(BUILD_HISTORY_INDEX_PATH)

    if (root / REPO_INVENTORY_PATH).is_file() and (root / "tools" / "tests").is_dir():
        try:
            inv_text, _, _ = repo_inventory_plan(root)
            if inv_text is not None:
                stale.append(REPO_INVENTORY_PATH)
        except ValueError:
            stale.append(REPO_INVENTORY_PATH)

    if (root / ROUTE_GOLDEN_PATH).is_file() and (root / AIVIEW_ROUTES_PATH).is_file():
        routes_text = render_aiview_routes(root)
        if routes_text is not None and (root / AIVIEW_ROUTES_PATH).read_text(encoding="utf-8") != routes_text:
            stale.append(AIVIEW_ROUTES_PATH)

    return stale


# ---------------------------------------------------------------------------
# Guard: fail a lane whose diff edits a rendered file by hand
# ---------------------------------------------------------------------------


_LISTED_RECORD_RE = re.compile(r"^\|\s*`([^`]+\.md)`\s*\|", re.MULTILINE)


def _check_successor_index_subset(root: Path) -> str | None:
    """Snapshot-safe check (when origin/main is absent, e.g. HOST-A pod): every record listed in
    DECISION_RECORD_SUCCESSOR_INDEX.md and its header/chains must equal successor_index's rendering of those records."""
    s_file = root / SUCCESSOR_INDEX_PATH
    if not s_file.is_file():
        return None
    current = s_file.read_text(encoding="utf-8")
    try:
        rows = _successor_records_at(root)
        if rows is None:
            return None
        by_name = {r.name: r for r in rows}
        listed = _LISTED_RECORD_RE.findall(current)
        if any(name not in by_name for name in listed):
            missing = [name for name in listed if name not in by_name]
            return f"lists nonexistent design record(s): {', '.join(missing[:5])}"
        subset = [by_name[name] for name in sorted(set(listed))]
        expected_subset = _format_successor_index(subset)
    except ValueError as exc:
        return str(exc)
    if current != expected_subset:
        return "content does not match successor_index.py output"
    return None


def _check_repo_inventory_diff(root: Path, base_text: str, head_text: str, changed: set[str]) -> str | None:
    """Check that any diff to docs/repo_inventory.csv only adds/removes valid rows for changed tools/ files."""
    try:
        new_text, added, removed = repo_inventory_plan(root)
    except ValueError as exc:
        return str(exc)
    if new_text is not None:
        return f"does not match tools/tests discovery (missing={added}, stale={removed})"
    if any(p in changed for p in ("tools/delivery/lane_harness.py", "tools/delivery/rendered_files.py",
                                  "tools/tests/test_live_tooling_discovery.py")):
        return None
    base_lines = set(base_text.splitlines())
    head_lines = set(head_text.splitlines())
    delta = (head_lines - base_lines) | (base_lines - head_lines)
    if not delta:
        return "modified whitespace/line order without row changes"
    header = head_text.splitlines()[0].split(",") if head_text.splitlines() else []
    col = {name: i for i, name in enumerate(header)}
    for line in sorted(delta):
        parsed = next(csv.reader([line]), [])
        if len(parsed) != len(header):
            return f"malformed CSV row ({len(parsed)} columns)"
        dest = parsed[col.get("proposed_destination", 0)]
        path_col = parsed[col.get("path", 0)]
        candidates = {dest, path_col, f"tools/{path_col}"}
        if not (candidates & changed):
            return f"edited row {path_col!r} without a corresponding tools/ file change"
    return None


def check_hand_edited_rendered_files(
    root: Path = REPO,
    base_ref: str | None = "origin/main",
    head_ref: str = "HEAD",
) -> list[str]:
    """Return human-readable failure messages for any rendered file edited by hand (empty list = clean)."""
    root = root.resolve()
    violations: list[str] = []
    seen_paths: set[str] = set()

    def flag(path: str, detail: str, extra_tool: str = "") -> None:
        if path not in seen_paths:
            seen_paths.add(path)
            violations.append(_hand_edit_msg(path, detail, extra_tool))

    # Resolve merge-base and lane diff when git history includes base_ref.
    mb: str | None = None
    changed: set[str] = set()
    if base_ref:
        mb_proc = _git(root, "merge-base", base_ref, head_ref)
        if mb_proc.returncode == 0 and mb_proc.stdout.strip():
            mb = mb_proc.stdout.strip()
            diff_proc = _git(root, "diff", "--name-only", "--no-renames", "-z", f"{mb}..{head_ref}")
            if diff_proc.returncode == 0:
                changed = {p for p in diff_proc.stdout.split("\0") if p}

    # 1. Tree-level checks on the current checkout (runs everywhere, including HOST-A snapshot pods).
    if head_ref == "HEAD":
        check_queue = mb is None or QUEUE_PATH in changed or any(SOURCE_PATTERNS[QUEUE_PATH].search(p) for p in changed)
        if check_queue and (root / "project" / "backlog.json").is_file() and (root / "project" / "roadmap.json").is_file():
            q_file = root / QUEUE_PATH
            if not q_file.is_file():
                flag(QUEUE_PATH, "missing project/QUEUE.md")
            else:
                current = q_file.read_text(encoding="utf-8")
                try:
                    expected = render_project_queue(root, generated=_extract_generated(current))
                except pq.QueueToolError as exc:
                    flag(QUEUE_PATH, str(exc))
                    expected = None
                if expected is not None:
                    allowed = {expected}
                    if QUEUE_PATH not in changed:
                        allowed.add(expected.replace(
                            "run: py tools/delivery/project_queue.py render)",
                            "run: py scripts/project_queue.py render)",
                            1,
                        ))
                    if current not in allowed:
                        flag(QUEUE_PATH, "content does not match project/*.json")

        check_bh = (
            mb is None
            or BUILD_HISTORY_INDEX_PATH in changed
            or any(SOURCE_PATTERNS[BUILD_HISTORY_INDEX_PATH].search(p) for p in changed)
        )
        if check_bh and (root / "project" / "build_history.json").is_file() and (root / BUILD_HISTORY_INDEX_PATH).is_file():
            current = (root / BUILD_HISTORY_INDEX_PATH).read_text(encoding="utf-8")
            try:
                expected = render_build_history_index(root)
            except ValueError as exc:
                flag(BUILD_HISTORY_INDEX_PATH, str(exc), "python3 tools/delivery/build_history_index.py")
                expected = None
            if expected is not None:
                allowed = {expected}
                if BUILD_HISTORY_INDEX_PATH not in changed:
                    allowed.add(expected.replace(
                        "by `tools/delivery/build_history_index.py`",
                        "by `scripts/build_history_index.py`",
                        1,
                    ))
                if current not in allowed:
                    flag(
                        BUILD_HISTORY_INDEX_PATH,
                        "content does not match project/build_history.json",
                        "python3 tools/delivery/build_history_index.py",
                    )

        if mb is None:
            succ_err = _check_successor_index_subset(root)
            if succ_err:
                flag(SUCCESSOR_INDEX_PATH, succ_err, "python3 tools/delivery/successor_index.py render")
            if (root / REPO_INVENTORY_PATH).is_file() and (root / "tools" / "tests").is_dir():
                try:
                    _, _, removed = repo_inventory_plan(root)
                    if removed:
                        flag(
                            REPO_INVENTORY_PATH,
                            f"lists nonexistent live test(s): {', '.join(removed[:5])}",
                            "python3 tools/delivery/rendered_files.py render",
                        )
                except ValueError as exc:
                    flag(REPO_INVENTORY_PATH, str(exc), "python3 tools/delivery/rendered_files.py render")

    # 2. Diff-level checks on rendered files modified between merge-base and head_ref.
    if mb is None or not changed:
        return violations

    def has_source_change(rendered_path: str) -> bool:
        pat = SOURCE_PATTERNS[rendered_path]
        return any(pat.search(p) for p in changed)

    if QUEUE_PATH in changed and QUEUE_PATH not in seen_paths:
        if not has_source_change(QUEUE_PATH) and _queue_current_at_ref(root, mb):
            flag(QUEUE_PATH, "modified in lane diff without any project/*.json source change")

    if BUILD_HISTORY_INDEX_PATH in changed and BUILD_HISTORY_INDEX_PATH not in seen_paths:
        if not has_source_change(BUILD_HISTORY_INDEX_PATH) and _build_history_index_current_at_ref(root, mb):
            flag(
                BUILD_HISTORY_INDEX_PATH,
                "modified in lane diff without any project/build_history*.json source change",
                "python3 tools/delivery/build_history_index.py",
            )

    if SUCCESSOR_INDEX_PATH in changed and SUCCESSOR_INDEX_PATH not in seen_paths:
        s_file = root / SUCCESSOR_INDEX_PATH
        try:
            expected_succ = render_successor_index(root)
        except ValueError as exc:
            flag(SUCCESSOR_INDEX_PATH, str(exc), "python3 tools/delivery/successor_index.py render")
            expected_succ = None
        if expected_succ is not None:
            head_succ = s_file.read_text(encoding="utf-8") if (head_ref == "HEAD" and s_file.is_file()) else (
                _git_show(root, head_ref, SUCCESSOR_INDEX_PATH) or ""
            )
            if head_succ != expected_succ:
                flag(
                    SUCCESSOR_INDEX_PATH,
                    "content does not match successor_index.py render",
                    "python3 tools/delivery/successor_index.py render",
                )
            elif not has_source_change(SUCCESSOR_INDEX_PATH) and _git_show(root, mb, SUCCESSOR_INDEX_PATH) == expected_succ:
                flag(
                    SUCCESSOR_INDEX_PATH,
                    "modified in lane diff without any design-record source change",
                    "python3 tools/delivery/successor_index.py render",
                )

    if REPO_INVENTORY_PATH in changed and REPO_INVENTORY_PATH not in seen_paths:
        base_inv = _git_show(root, mb, REPO_INVENTORY_PATH) or ""
        inv_file = root / REPO_INVENTORY_PATH
        head_inv = inv_file.read_text(encoding="utf-8") if (head_ref == "HEAD" and inv_file.is_file()) else (
            _git_show(root, head_ref, REPO_INVENTORY_PATH) or ""
        )
        base_tests = {Path(p).name for p in _git_ls_names(root, mb, "tools/tests") if Path(p).name.startswith("test_") and p.endswith(".py")}
        base_was_current = False
        if base_inv:
            try:
                base_plan, _, _ = _repo_inventory_plan_from_text(base_inv, base_tests)
                base_was_current = base_plan is None
            except ValueError:
                base_was_current = False
        if not has_source_change(REPO_INVENTORY_PATH) and base_was_current:
            flag(
                REPO_INVENTORY_PATH,
                "modified in lane diff without any tools/ file change",
                "python3 tools/delivery/rendered_files.py render",
            )
        elif base_was_current:
            inv_err = _check_repo_inventory_diff(root, base_inv, head_inv, changed)
            if inv_err:
                flag(REPO_INVENTORY_PATH, inv_err, "python3 tools/delivery/rendered_files.py render")
        else:
            try:
                inv_plan, added, removed = repo_inventory_plan(root)
                if inv_plan is not None:
                    flag(
                        REPO_INVENTORY_PATH,
                        f"does not match tools/tests discovery (missing={added}, stale={removed})",
                        "python3 tools/delivery/rendered_files.py render",
                    )
            except ValueError as exc:
                flag(REPO_INVENTORY_PATH, str(exc), "python3 tools/delivery/rendered_files.py render")

    if AIVIEW_ROUTES_PATH in changed and AIVIEW_ROUTES_PATH not in seen_paths:
        expected_routes = render_aiview_routes(root)
        if expected_routes is not None:
            r_file = root / AIVIEW_ROUTES_PATH
            head_routes = r_file.read_text(encoding="utf-8") if (head_ref == "HEAD" and r_file.is_file()) else (
                _git_show(root, head_ref, AIVIEW_ROUTES_PATH) or ""
            )
            if head_routes != expected_routes:
                flag(
                    AIVIEW_ROUTES_PATH,
                    "content does not match gen_routes.py",
                    "python3 tools/security/aiview_leak_audit/gen_routes.py",
                )
            elif not has_source_change(AIVIEW_ROUTES_PATH) and _git_show(root, mb, AIVIEW_ROUTES_PATH) == expected_routes:
                flag(
                    AIVIEW_ROUTES_PATH,
                    "modified in lane diff without any route golden change",
                    "python3 tools/security/aiview_leak_audit/gen_routes.py",
                )

    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="alias for `check`")
    parser.add_argument("--root", type=Path, default=REPO)
    sub = parser.add_subparsers(dest="command")

    p_render = sub.add_parser("render", help="re-render all rendered bookkeeping files on --root")
    p_render.add_argument("--root", dest="sub_root", type=Path, default=None)
    p_render.add_argument("--preserve-generated-from", default=None)

    p_check = sub.add_parser("check", help="exit 1 if any rendered file on --root is stale")
    p_check.add_argument("--root", dest="sub_root", type=Path, default=None)

    p_guard = sub.add_parser("guard", help="fail if the lane diff edited any rendered file by hand")
    p_guard.add_argument("--root", dest="sub_root", type=Path, default=None)
    p_guard.add_argument("--base", default="origin/main")
    p_guard.add_argument("--head", default="HEAD")

    sub.add_parser("paths", help="print the closed list of rendered file paths")

    args = parser.parse_args(argv)
    root: Path = getattr(args, "sub_root", None) or args.root

    if args.check or args.command == "check":
        stale = stale_rendered_files(root)
        for path in stale:
            print(path)
        return 1 if stale else 0

    if args.command == "paths":
        for path in RENDERED_PATHS:
            print(path)
        return 0

    if args.command == "guard":
        violations = check_hand_edited_rendered_files(root, base_ref=args.base, head_ref=args.head)
        for msg in violations:
            print(msg, file=sys.stderr)
        return 1 if violations else 0

    preserve = getattr(args, "preserve_generated_from", None)
    for path in render_all(root, preserve_generated_from=preserve):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
