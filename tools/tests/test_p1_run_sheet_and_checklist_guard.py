"""Static drift guard for the P1 counts-only run sheet and the four real-environment checklists.

These five DRAFT documents are the Product Owner's working instructions for the next real-environment session.
This test reads files and runs `bash -n` only: it executes no harness, contacts no pod and no device, and does not
prove the SQL (another lane executes it); it keeps the cited paths, harness file lists, the "copied verbatim"
command block and the section 4 column names true as the repository moves.
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DESIGN = ROOT / "docs" / "design"
SHEET = DESIGN / "P1_COUNTS_ONLY_RUN_SHEET_2026_11_26.md"
README = ROOT / "tools" / "security" / "aiview_leak_audit" / "README.md"
MEASUREMENT = ROOT / "scripts" / "measurement"
MIGRATIONS = ROOT / "ui2" / "service" / "src" / "main" / "resources" / "db" / "migration"
DOCS = [
    SHEET,
    DESIGN / "SCRIPT_EXECUTION_REAL_ENV_VALIDATION_CHECKLIST_2026_11_23.md",
    DESIGN / "ZONE_MATRIX_REAL_ENV_ACCEPTANCE_CHECKLIST_2026_11_26.md",
    DESIGN / "ASA_FORTIGATE_POLICY_REAL_ENV_VALIDATION_CHECKLIST_2026_11_26.md",
    DESIGN / "ACI_STEP1_REAL_ENV_ACCEPTANCE_CHECKLIST_2026_11_26.md",
]

PATH_PREFIXES = ("ui2/", "tools/", "scripts/", "docs/", "project/", "deploy/")

# Tokens that start with a repository prefix but are not repository paths, matched exactly. An entry needs a reason.
NOT_A_PATH = {
    "deploy/ui2-service": "Kubernetes resource name (kubectl deploy/<name>), not the repository deploy/ directory",
}
# Characters that mark a token as a pattern or placeholder, not a literal path.
PLACEHOLDER_MARKS = ("...", "<", "*", "{", "$")
# Repository paths a document may cite although they do not exist (document-relative or intentionally removed).
# Empty on purpose: every entry needs a reason string.
MISSING_PATH_ALLOW_LIST: dict[str, str] = {}

REQUIRED_HARNESS_FILES = ("README.md", "selftest.sh", "show_safe.sh", "measure_run.sh", "run_in_pod.sh")
# (directory, required file) pairs a harness legitimately lacks. Every entry needs a reason; do not weaken the rule.
HARNESS_EXCEPTIONS: dict[tuple[str, str], str] = {
    ("asa_fgt_policy_shape", "selftest.sh"): "2026-11-14 harness: no offline self-test script",
    ("asa_policy_mapper_validation", "selftest.sh"): "2026-11-14 harness: no offline self-test script",
    ("asa_policy_mapper_validation", "measure_run.sh"): "driver is named validate_run.sh in this directory",
    ("asa_policy_evaluation", "selftest.sh"): "2026-11-14 harness: no offline self-test script",
    ("asa_policy_evaluation", "measure_run.sh"): "driver is named evaluation_run.sh in this directory",
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _strip_fences(text: str) -> str:
    return re.sub(r"^```.*?^```", "", text, flags=re.S | re.M)


def _cited_paths(text: str) -> set[str]:
    """Backticked tokens (outside fenced blocks) that start with a repository prefix."""
    return {m for m in re.findall(r"`([^`\n]+)`", _strip_fences(text)) if m.startswith(PATH_PREFIXES)}


def _is_skipped(token: str) -> bool:
    return token in NOT_A_PATH or any(mark in token for mark in PLACEHOLDER_MARKS)


def test_guard_found_the_documents_paths_and_harness_directories():
    assert len(DOCS) == 5 and all(d.is_file() for d in DOCS), [d.name for d in DOCS if not d.is_file()]
    distinct = set().union(*(_cited_paths(_read(d)) for d in DOCS))
    assert len(distinct) >= 40, f"only {len(distinct)} distinct paths found; the path regex may match nothing"
    assert len(_sheet_harnesses()) >= 6, sorted(_sheet_harnesses())


def test_cited_repository_paths_exist():
    misses = []
    for doc in DOCS:
        for token in sorted(_cited_paths(_read(doc))):
            if _is_skipped(token) or token in MISSING_PATH_ALLOW_LIST:
                continue
            if not (ROOT / token).exists():
                misses.append((doc.name, token))
    assert not misses, "cited paths that do not exist (document, token):\n" + "\n".join(f"  {d}  {t}" for d, t in misses)


def test_allow_lists_carry_reasons():
    for table in (NOT_A_PATH, MISSING_PATH_ALLOW_LIST, HARNESS_EXCEPTIONS):
        assert all(isinstance(v, str) and v.strip() for v in table.values())


def _sheet_harnesses() -> dict[str, list[str]]:
    """Harness directory -> the bare file names the sheet lists for it in parentheses right after the directory."""
    found: dict[str, list[str]] = {}
    pattern = re.compile(r"`scripts/measurement/([a-z0-9_]+)/`\s*\(((?:\s*`[^`\n]+`\s*(?:,|and)?)+)\)")
    for m in pattern.finditer(_read(SHEET)):
        files = re.findall(r"`([^`\n]+)`", m.group(2))
        found.setdefault(m.group(1), [])
        for f in files:
            if f not in found[m.group(1)]:
                found[m.group(1)].append(f)
    return found


def test_harness_directories_hold_the_listed_files_and_the_standard_set():
    harnesses = _sheet_harnesses()
    problems = []
    for name, listed in sorted(harnesses.items()):
        d = MEASUREMENT / name
        if not d.is_dir():
            problems.append(f"{name}: directory missing")
            continue
        for f in listed:
            if not (d / f).is_file():
                problems.append(f"{name}: sheet lists {f}, not present")
        for f in REQUIRED_HARNESS_FILES:
            if (name, f) not in HARNESS_EXCEPTIONS and not (d / f).is_file():
                problems.append(f"{name}: required {f} missing (no recorded exception)")
        if not list(d.glob("*.java")):
            problems.append(f"{name}: no *.java file")
    assert not problems, "\n".join(problems)


def test_harness_exceptions_are_still_real():
    """An exception whose file now exists, or whose directory the sheet no longer names, must be removed."""
    harnesses = _sheet_harnesses()
    stale = [
        (name, f) for (name, f) in HARNESS_EXCEPTIONS
        if name not in harnesses or (MEASUREMENT / name / f).is_file()
    ]
    assert not stale, f"stale harness exceptions: {stale}"


def test_harness_shell_scripts_are_valid_bash():
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash not available")
    failures = []
    for name in sorted(_sheet_harnesses()):
        for script in sorted((MEASUREMENT / name).glob("*.sh")):
            r = subprocess.run([bash, "-n", str(script)], capture_output=True, text=True, timeout=30)
            if r.returncode != 0:
                failures.append(f"{script.relative_to(ROOT)}: {r.stderr.strip()[:200]}")
    assert not failures, "\n".join(failures)


def _section(text: str, number: int) -> str:
    m = re.search(rf"^## {number}\. .*?(?=^## |\Z)", text, flags=re.S | re.M)
    assert m, f"section {number} not found in the run sheet"
    return m.group(0)


def _fenced_blocks(text: str, lang: str) -> list[str]:
    return re.findall(rf"^```{lang}\n(.*?)^```", text, flags=re.S | re.M)


def _command_lines(block: str) -> list[str]:
    """Non-comment, non-blank lines with backslash continuations joined and whitespace normalised."""
    lines, cur = [], ""
    for raw in block.splitlines():
        s = raw.strip()
        if not cur and (not s or s.startswith("#")):
            continue
        if s.endswith("\\"):
            cur += s[:-1].rstrip() + " "
            continue
        lines.append(" ".join((cur + s).split()))
        cur = ""
    if cur:
        lines.append(" ".join(cur.split()))
    return lines


def test_section_5_commands_are_copied_verbatim_from_the_readme():
    blocks = _fenced_blocks(_section(_read(SHEET), 5), "sh")
    assert len(blocks) == 1, f"section 5 must hold exactly one sh block, found {len(blocks)}"
    sheet_lines = _command_lines(blocks[0])
    assert len(sheet_lines) >= 6, sheet_lines
    readme_lines = set()
    for block in _fenced_blocks(_read(README), "sh") + _fenced_blocks(_read(README), "bash") + _fenced_blocks(_read(README), ""):
        readme_lines.update(_command_lines(block))
    missing = [line for line in sheet_lines if line not in readme_lines]
    assert not missing, "section 5 lines not found in the README commands:\n" + "\n".join(f"  {m}" for m in missing)


def _migration_columns_of(files: list[str]) -> dict[str, set[str]]:
    """table -> columns from CREATE TABLE and ALTER TABLE ... ADD COLUMN lines of the named migrations (textual)."""
    tables: dict[str, set[str]] = {}
    for name in files:
        path = next(iter(MIGRATIONS.glob(f"{name}__*.sql")), None)
        assert path is not None, f"migration {name} not found"
        text = re.sub(r"--[^\n]*", "", _read(path))
        for m in re.finditer(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?\"?([a-z_0-9]+)\"?\s*\(", text, flags=re.I):
            depth, i = 1, m.end()
            while depth and i < len(text):
                depth += (text[i] == "(") - (text[i] == ")")
                i += 1
            body, parts, cur, d = text[m.end():i - 1], [], "", 0
            for ch in body:
                d += (ch == "(") - (ch == ")")
                if ch == "," and d == 0:
                    parts.append(cur)
                    cur = ""
                else:
                    cur += ch
            parts.append(cur)
            cols = tables.setdefault(m.group(1), set())
            for part in parts:
                words = part.split()
                if words and words[0].upper() not in ("PRIMARY", "UNIQUE", "CONSTRAINT", "FOREIGN", "CHECK", "EXCLUDE", "LIKE"):
                    cols.add(words[0].strip('"'))
        for m in re.finditer(r"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:public\.)?\"?([a-z_0-9]+)\"?\s+([^;]*);", text, flags=re.I | re.S):
            for a in re.finditer(r"ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?\"?([a-z_0-9]+)\"?", m.group(2), flags=re.I):
                tables.setdefault(m.group(1), set()).add(a.group(1))
    return tables


SQL_KEYWORDS = {
    "begin", "transaction", "read", "only", "select", "count", "filter", "where", "and", "or", "as", "coalesce", "sum",
    "max", "from", "rollback", "public", "not", "null", "in", "is",
}


def test_section_4_sql_names_only_columns_of_asa_config_relation():
    blocks = _fenced_blocks(_section(_read(SHEET), 4), "sql")
    assert len(blocks) == 1, f"section 4 must hold exactly one sql block, found {len(blocks)}"
    columns = _migration_columns_of(["V250", "V253"])["asa_config_relation"]
    assert {"relation", "lines_differing", "lines_equal_by_mask", "derived_at"} <= columns, columns
    sql = re.sub(r"--[^\n]*", "", blocks[0])
    sql = re.sub(r"'[^']*'", "''", sql)  # string literals are values, not identifiers
    aliases = set(re.findall(r"\bAS\s+([a-z_0-9]+)", sql, flags=re.I))
    tables = set(re.findall(r"\bFROM\s+(?:public\.)?([a-z_0-9]+)", sql, flags=re.I))
    assert tables == {"asa_config_relation"}, tables
    identifiers = {w for w in re.findall(r"\b[a-z_][a-z_0-9]*\b", sql, flags=re.I) if not w.isdigit()}
    unknown = {w for w in identifiers if w.lower() not in SQL_KEYWORDS and w not in aliases and w not in tables
               and w not in columns}
    assert not unknown, f"section 4 SQL names identifiers that are not columns of asa_config_relation: {sorted(unknown)}"
    assert aliases, "no result aliases parsed from the SQL block"


@pytest.mark.parametrize("doc", DOCS, ids=lambda d: d.name)
def test_documents_are_still_draft(doc):
    text = _read(doc)
    m = re.search(r"^(?:##\s+Status\s*\n+|\*\*Status:\s*)(.*?)(?=\n\s*\n|\n##)", text, flags=re.S | re.M)
    assert m, f"{doc.name}: no status line or section found"
    status = m.group(0)
    assert re.search(r"\bDRAFT\b", status), f"{doc.name}: status section no longer says DRAFT: {status[:120]!r}"
    # Only the status section is inspected; prose elsewhere may quote the status vocabulary as a rule.
    claimed = re.search(r"\b(?:Status|status)\b[^\n]*\b(?:REAL_ENV_VALIDATED|DONE)\b", status)
    assert not claimed, f"{doc.name}: status section claims a validated status: {claimed.group(0)[:120]!r}"
