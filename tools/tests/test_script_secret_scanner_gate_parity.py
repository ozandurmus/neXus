"""Parity guard: the Java script-upload secret scanner against the repository privacy gate.

``ScriptSecretScanner`` (ui2/service) states that it mirrors ``_PRIVATE_KEY_RE``,
``_HIGH_RISK_ASSIGNMENT_RE``, ``_SAFE_LITERAL_VALUES`` and ``_is_prose_not_secret`` of
``tools/privacy/repository_privacy.py``. PO decision 2026-11-18
(``PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md`` section 1) names the gate patterns as
the reference for the upload warning. This test makes the claim checkable:

1. the two regex texts and the safe-literal set, extracted from the Java source, equal the gate's;
2. a table of synthetic lines gives the same verdict in the gate and in a transcription of
   ``ScriptSecretScanner.scanText``;
3. differences that exist today are recorded as OBSERVED differences (strict xfail plus a pin of both
   sides), never hidden. The PO owns which side follows the other;
4. the Java warning text is built from line numbers and pattern classes only.

All secret-shaped values are assembled at runtime. Regex texts compared here are public pattern text.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import unicodedata
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE_PATH = REPO_ROOT / "tools" / "privacy" / "repository_privacy.py"
JAVA_SCANNER_PATH = (
    REPO_ROOT / "ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/script/ScriptSecretScanner.java"
)
JAVA_FINDING_PATH = (
    REPO_ROOT / "ui2/persistence-script/src/main/java/com/securityexpert/nexus/ui2/persistence/script/ScriptSecretFinding.java"
)

RULE_KEY = "PRIVATE_KEY_MATERIAL"
RULE_CRED = "CREDENTIAL_LITERAL"


def _load_gate():
    name = "_script_scanner_parity_gate"
    spec = importlib.util.spec_from_file_location(name, GATE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


gate = _load_gate()
JAVA_SOURCE = JAVA_SCANNER_PATH.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Java source extraction
# ---------------------------------------------------------------------------

_JAVA_STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_JAVA_ESCAPES = {"\\": "\\", '"': '"', "'": "'", "t": "\t", "n": "\n", "r": "\r"}


def _unescape_java(literal: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(literal):
        ch = literal[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        nxt = literal[i + 1]
        if nxt not in _JAVA_ESCAPES:
            raise AssertionError(f"unsupported Java escape \\{nxt} in a mirrored constant")
        out.append(_JAVA_ESCAPES[nxt])
        i += 2
    return "".join(out)


def _java_initializer(source: str, start_token: str) -> str:
    """Text between ``start_token`` and the terminating ``);`` of the declaration."""
    start = source.index(start_token) + len(start_token)
    end = source.index(");", start)
    return source[start:end]


def _java_literals(expression: str) -> list[str]:
    literals = [_unescape_java(raw) for raw in _JAVA_STRING_RE.findall(expression)]
    leftover = _JAVA_STRING_RE.sub("", expression)
    assert re.fullmatch(r"[\s+,]*", leftover), "constant initializer holds more than string literals"
    return literals


def _java_pattern_text(constant: str) -> str:
    expression = _java_initializer(JAVA_SOURCE, f"Pattern {constant} = Pattern.compile(")
    return "".join(_java_literals(expression))


def _java_safe_literals() -> set[str]:
    expression = _java_initializer(JAVA_SOURCE, "Set<String> SAFE_LITERAL_VALUES = Set.of(")
    members = _java_literals(expression)
    assert len(members) == len(set(members)), "duplicate member in SAFE_LITERAL_VALUES"
    return set(members)


# ---------------------------------------------------------------------------
# 1. Constant parity
# ---------------------------------------------------------------------------

def _assert_same(constant: str, java_form, gate_form) -> None:
    assert java_form == gate_form, (
        f"{constant} differs between the Java scanner and the repository privacy gate.\n"
        f"  Java: {java_form!r}\n  gate: {gate_form!r}\n"
        "The Product Owner decides whether the product scanner follows the gate or the reverse."
    )


def test_private_key_regex_text_matches_gate():
    _assert_same("_PRIVATE_KEY_RE", _java_pattern_text("PRIVATE_KEY_RE"), gate._PRIVATE_KEY_RE.pattern)


def _canonical_quote_escape(pattern_text: str) -> str:
    """Representation-only step: the gate source writes the double quote inside its character classes as
    ``\\"`` (Python raw string), the Java source as ``"`` (after undoing Java string escaping). A backslash
    before a non-alphanumeric character is that literal character in both regex engines, so the two forms
    match the same text. Nothing else is normalised."""
    assert "\\\\" not in pattern_text, "an escaped backslash would make the quote rewrite ambiguous"
    return pattern_text.replace('\\"', '"')


def test_high_risk_assignment_regex_text_matches_gate():
    _assert_same(
        "_HIGH_RISK_ASSIGNMENT_RE",
        _canonical_quote_escape(_java_pattern_text("HIGH_RISK_ASSIGNMENT_RE")),
        _canonical_quote_escape(gate._HIGH_RISK_ASSIGNMENT_RE.pattern),
    )


def test_safe_literal_values_match_gate():
    _assert_same("_SAFE_LITERAL_VALUES", sorted(_java_safe_literals()), sorted(gate._SAFE_LITERAL_VALUES))


def test_java_patterns_take_no_compile_flags():
    # Pattern.compile(text, flags) would change semantics without changing the text compared above.
    for constant in ("PRIVATE_KEY_RE", "HIGH_RISK_ASSIGNMENT_RE"):
        expression = _java_initializer(JAVA_SOURCE, f"Pattern {constant} = Pattern.compile(")
        assert "Pattern." not in expression and "," not in _JAVA_STRING_RE.sub("", expression)


def test_gate_pattern_compile_flags_are_inline_only():
    # The gate compiles both patterns with no flag argument (case folding is the inline (?i)), so the
    # pattern text is the whole semantics on the gate side too.
    assert gate._PRIVATE_KEY_RE.flags == re.compile(gate._PRIVATE_KEY_RE.pattern).flags
    assert gate._HIGH_RISK_ASSIGNMENT_RE.flags == re.compile(gate._HIGH_RISK_ASSIGNMENT_RE.pattern).flags


# ---------------------------------------------------------------------------
# 2. Behaviour: gate verdict and a transcription of ScriptSecretScanner.scanText
# ---------------------------------------------------------------------------

def gate_findings(text: str) -> set[tuple[int, str]]:
    """The gate's own per-line logic (scan_repository, non-test, non-scanner file): one credential
    verdict per line from the FIRST assignment match only; lines from ``str.splitlines``."""
    found: set[tuple[int, str]] = set()
    for line_no, line in enumerate(text.splitlines(), 1):
        if gate._PRIVATE_KEY_RE.search(line):
            found.add((line_no, RULE_KEY))
        match = gate._HIGH_RISK_ASSIGNMENT_RE.search(line)
        if match:
            normalized = match.group(2).strip().lower()
            if (
                normalized not in gate._SAFE_LITERAL_VALUES
                and not normalized.startswith("[")
                and not gate._is_prose_not_secret(match.group(2))
            ):
                found.add((line_no, RULE_CRED))
    return found


# Java 21 semantics that differ from Python's defaults, modelled so the transcription is faithful:
# String.split("\\R"), Character.isWhitespace (String.strip), Character.isLetterOrDigit, ASCII "\\s".
_JAVA_LINE_SPLIT_RE = re.compile("\r\n|[\n\x0b\x0c\r\x85  ]")
_JAVA_ASCII_SPACE_RE = re.compile(r"[ \t\n\x0b\x0c\r]+")
_JAVA_NON_BREAKING_SPACES = {" ", " ", " "}


def _java_is_whitespace(ch: str) -> bool:
    if ch in "\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f":
        return True
    return unicodedata.category(ch) in {"Zs", "Zl", "Zp"} and ch not in _JAVA_NON_BREAKING_SPACES


def _java_strip(value: str) -> str:
    start, end = 0, len(value)
    while start < end and _java_is_whitespace(value[start]):
        start += 1
    while end > start and _java_is_whitespace(value[end - 1]):
        end -= 1
    return value[start:end]


def _java_is_letter_or_digit(ch: str) -> bool:
    category = unicodedata.category(ch)
    return category.startswith("L") or category == "Nd"


def _java_is_prose_not_secret(value: str) -> bool:
    stripped = _java_strip(value)
    if not any(_java_is_letter_or_digit(ch) for ch in stripped):
        return True
    if value != stripped:
        return True
    return len(_JAVA_ASCII_SPACE_RE.split(stripped)) >= 4


# Java's inline (?i) is ASCII-only without UNICODE_CASE, and \b/\w are ASCII since JDK 19: re.ASCII.
_JAVA_PRIVATE_KEY = re.compile(_java_pattern_text("PRIVATE_KEY_RE"), re.ASCII)
_JAVA_ASSIGNMENT = re.compile(_java_pattern_text("HIGH_RISK_ASSIGNMENT_RE"), re.ASCII)
_JAVA_SAFE = _java_safe_literals()


def java_findings(text: str) -> set[tuple[int, str]]:
    """Transcription of ScriptSecretScanner.scanText: every line from split("\\R", -1); the private-key
    pattern per line; ``while (assignment.find())`` over ALL assignment matches, first credential hit
    wins, then ``break``."""
    found: set[tuple[int, str]] = set()
    for line_no, line in enumerate(_JAVA_LINE_SPLIT_RE.split(text), 1):
        if _JAVA_PRIVATE_KEY.search(line):
            found.add((line_no, RULE_KEY))
        for match in _JAVA_ASSIGNMENT.finditer(line):
            raw_value = match.group(2)
            normalized = _java_strip(raw_value).lower()
            if (
                normalized not in _JAVA_SAFE
                and not normalized.startswith("[")
                and not _java_is_prose_not_secret(raw_value)
            ):
                found.add((line_no, RULE_CRED))
                break
    return found


def test_transcription_follows_the_java_control_flow():
    # The transcription above is hand-written; pin the control-flow facts it relies on in the Java text.
    assert 'text.split("\\\\R", -1)' in JAVA_SOURCE
    assert "while (assignment.find())" in JAVA_SOURCE
    assert JAVA_SOURCE.count("break;") == 2  # one in isProseNotSecret, one after the first credential hit
    assert "SAFE_LITERAL_VALUES.contains(normalized)" in JAVA_SOURCE
    assert 'normalized.startsWith("[")' in JAVA_SOURCE
    assert "rawValue.strip().toLowerCase(Locale.ROOT)" in JAVA_SOURCE
    assert 'stripped.split("\\\\s+").length >= 4' in JAVA_SOURCE


# Synthetic values are assembled at runtime; no secret-shaped literal sits in this file.
KW_PASSWORD = "pass" + "word"
KW_SECRET = "sec" + "ret"
KW_API_KEY = "api" + "_key"
KW_ACCESS_TOKEN = "access" + "-token"
KW_PSK = "p" + "sk"
KW_COMMUNITY = "comm" + "unity"
TOKEN = "".join(["Ab", "12", "x", "Q"])
TOKEN2 = "".join(["Zy", "98", "w", "R"])
KEY_HEADER = "-----BEGIN " + "{}PRIVATE" + " KEY-----"


def _assign(keyword: str, value: str, *, quote: str = '"', sep: str = " = ") -> str:
    return f"{keyword}{sep}{quote}{value}{quote}"


def _key_line(prefix: str = "RSA ") -> str:
    return KEY_HEADER.format(prefix)


# (case id, text). Both scanners must give the same findings on every row.
PARITY_CASES = [
    ("quoted-single-token", _assign(KW_PASSWORD, TOKEN)),
    ("single-quote-colon", _assign(KW_API_KEY, TOKEN, quote="'", sep=": ")),
    ("keyword-access-token-case", _assign(KW_ACCESS_TOKEN.upper(), TOKEN)),
    ("keyword-psk", _assign(KW_PSK, TOKEN)),
    ("keyword-community", _assign(KW_COMMUNITY, TOKEN)),
    ("keyword-secret-tight-separator", _assign(KW_SECRET, TOKEN, sep="=")),
    ("not-a-keyword", _assign("tok" + "en", TOKEN)),
    ("keyword-inside-identifier", _assign("my_" + KW_PASSWORD, TOKEN)),
    ("keyword-after-hyphen", _assign("my-" + KW_PASSWORD, TOKEN)),
    ("empty-quotes", _assign(KW_PASSWORD, "")),
    ("safe-literal-changeme-mixed-case", _assign(KW_PASSWORD, "Change" + "Me")),
    ("safe-literal-upper", _assign(KW_PASSWORD, "REDACTED")),
    ("safe-literal-null-title", _assign(KW_SECRET, "Null")),
    ("safe-literal-bracketed-upper", _assign(KW_SECRET, "[REDACTED]")),
    ("safe-literal-with-padding", _assign(KW_PASSWORD, "  test  ")),
    ("safe-literal-synthetic", _assign(KW_PASSWORD, "Synthetic-" + "Password")),
    ("value-starts-with-bracket", _assign(KW_PASSWORD, "[" + TOKEN + "]")),
    ("value-bracket-with-padding-only", _assign(KW_PASSWORD, " [" + TOKEN)),
    ("prose-three-words", _assign(KW_PASSWORD, "alpha beta gamma")),
    ("prose-four-words", _assign(KW_PASSWORD, "alpha beta gamma delta")),
    ("prose-four-words-tabs", _assign(KW_PASSWORD, "alpha\tbeta\tgamma\tdelta")),
    ("leading-space", _assign(KW_PASSWORD, " " + TOKEN)),
    ("trailing-space", _assign(KW_PASSWORD, TOKEN + " ")),
    ("no-alphanumeric-slash", _assign(KW_PASSWORD, "/")),
    ("no-alphanumeric-symbols", _assign(KW_SECRET, "***")),
    ("single-char-token", _assign(KW_PASSWORD, "x")),
    ("two-assignments-both-secret", _assign(KW_PASSWORD, TOKEN) + ", " + _assign(KW_SECRET, TOKEN2)),
    ("two-assignments-first-secret-second-safe", _assign(KW_PASSWORD, TOKEN) + ", " + _assign(KW_SECRET, "test")),
    ("two-assignments-both-safe", _assign(KW_PASSWORD, "test") + ", " + _assign(KW_SECRET, "none")),
    ("private-key-header", _key_line("RSA ")),
    ("private-key-header-bare", _key_line("")),
    ("private-key-header-openssh", _key_line("OPENSSH ")),
    ("private-key-header-encrypted-not-matched", _key_line("ENCRYPTED ")),
    ("private-key-and-credential-same-line", _key_line("EC ") + " " + _assign(KW_PASSWORD, TOKEN)),
    ("crlf-line-ends", _assign(KW_PASSWORD, TOKEN) + "\r\nclean line\r\n" + _assign(KW_SECRET, TOKEN2) + "\r\n"),
    ("cr-only-line-ends", "clean\r" + _assign(KW_PASSWORD, TOKEN) + "\r" + _assign(KW_SECRET, "test") + "\r"),
    ("mixed-line-ends", "a\n" + _assign(KW_PASSWORD, TOKEN) + "\r\nb\r" + _assign(KW_PSK, TOKEN2)),
    ("vertical-tab-and-form-feed", _assign(KW_PASSWORD, TOKEN) + "\x0b" + _assign(KW_SECRET, TOKEN2) + "\x0c" + _key_line()),
    ("next-line-and-unicode-separators", _assign(KW_PASSWORD, TOKEN) + "\x85" + _assign(KW_SECRET, TOKEN2) + " " + _key_line() + " " + "tail"),
    ("trailing-newline-only", "\n\n"),
    ("empty-text", ""),
]


@pytest.mark.parametrize("case_id,text", PARITY_CASES, ids=[c[0] for c in PARITY_CASES])
def test_java_scanner_and_gate_agree(case_id, text):
    assert java_findings(text) == gate_findings(text), (
        f"verdict differs on case {case_id}: Java {sorted(java_findings(text))} vs gate {sorted(gate_findings(text))}"
    )


def test_parity_table_exercises_both_verdicts():
    outcomes = {bool(gate_findings(text)) for _case, text in PARITY_CASES}
    assert outcomes == {True, False}
    classes = {rule for _case, text in PARITY_CASES for _line, rule in gate_findings(text)}
    assert classes == {RULE_KEY, RULE_CRED}


def test_gate_logic_here_equals_gate_scan_repository(tmp_path):
    """The per-line logic transcribed in gate_findings is the one scan_repository runs: every case is
    written to its own file and the gate itself is run over the directory."""
    cases = PARITY_CASES + [(case_id, text) for case_id, text, *_ in OBSERVED_DIFFERENCES]
    for index, (_case, text) in enumerate(cases):
        (tmp_path / f"case_{index:03d}.md").write_bytes(text.encode("utf-8"))
    report = gate.scan_repository(tmp_path)
    by_file: dict[str, set[tuple[int, str]]] = {}
    for finding in report.findings:
        if finding.rule in (RULE_KEY, RULE_CRED):
            by_file.setdefault(finding.path, set()).add((finding.line, finding.rule))
    for index, (case_id, text) in enumerate(cases):
        # scan_repository reads text mode (universal newlines); str.splitlines sees the same lines either way.
        assert by_file.get(f"case_{index:03d}.md", set()) == gate_findings(text), case_id


# ---------------------------------------------------------------------------
# 3. OBSERVED differences (reported, not fixed: the Product Owner owns the direction)
#
# Each row: (id, text, Java findings, gate findings). The Java column was confirmed by compiling and
# running ScriptSecretScanner on Java 21 on 2026-11-29. test_observed_difference_* is a strict xfail:
# the day the two scanners agree on a row it XPASSes and fails, which forces this table to be updated.
# test_observed_difference_is_pinned_on_both_sides keeps the current behaviour of each side explicit.
# ---------------------------------------------------------------------------

_L1_CRED = {(1, RULE_CRED)}

OBSERVED_DIFFERENCES = [
    (
        # Java scans every assignment on a line; the gate looks at the first match only.
        "several-assignments-first-safe-second-secret",
        _assign(KW_PASSWORD, "test") + ", " + _assign(KW_SECRET, TOKEN),
        _L1_CRED,
        set(),
    ),
    (
        # Python splitlines also breaks on U+001C; Java \R does not, so the Java line number is 1, not 2.
        "file-separator-control-character-is-a-line-end-in-the-gate-only",
        _assign(KW_PASSWORD, "test") + "\x1c" + _assign(KW_SECRET, TOKEN),
        _L1_CRED,
        {(2, RULE_CRED)},
    ),
    (
        # U+00A0 is whitespace for str.strip and str.split, not for Character.isWhitespace or ASCII \s.
        "no-break-space-around-value",
        _assign(KW_PASSWORD, " " + TOKEN),
        _L1_CRED,
        set(),
    ),
    (
        "no-break-space-separated-four-words",
        _assign(KW_PASSWORD, " ".join(["alpha", "beta", "gamma", "delta"])),
        _L1_CRED,
        set(),
    ),
    (
        # str.isalnum is true for a superscript digit, Character.isLetterOrDigit is not.
        "superscript-digit-only-value",
        _assign(KW_PASSWORD, "²"),
        set(),
        _L1_CRED,
    ),
    (
        # Python (?i) folds U+017F to s; Java (?i) without UNICODE_CASE does not.
        "long-s-keyword-case-folding",
        _assign("ſ" + KW_SECRET[1:], TOKEN),
        set(),
        _L1_CRED,
    ),
]


@pytest.mark.parametrize(
    "case_id,text,_java,_gate",
    [pytest.param(*row, id=row[0], marks=pytest.mark.xfail(strict=True, reason="OBSERVED difference, PO owns direction")) for row in OBSERVED_DIFFERENCES],
)
def test_observed_difference_scanners_do_not_agree(case_id, text, _java, _gate):
    assert java_findings(text) == gate_findings(text)


@pytest.mark.parametrize("case_id,text,java_expected,gate_expected", OBSERVED_DIFFERENCES, ids=[r[0] for r in OBSERVED_DIFFERENCES])
def test_observed_difference_is_pinned_on_both_sides(case_id, text, java_expected, gate_expected):
    assert java_findings(text) == java_expected
    assert gate_findings(text) == gate_expected
    assert java_expected != gate_expected


# ---------------------------------------------------------------------------
# 4. The Java warning text never carries a matched value
# ---------------------------------------------------------------------------

def _method_body(source: str, signature: str) -> str:
    scrubbed = _JAVA_STRING_RE.sub('""', source)
    start = scrubbed.index(signature)
    pos = scrubbed.index("{", start)
    first, depth = pos, 0
    while True:
        if scrubbed[pos] == "{":
            depth += 1
        elif scrubbed[pos] == "}":
            depth -= 1
            if depth == 0:
                return scrubbed[first : pos + 1]
        pos += 1


def test_format_warning_uses_only_line_and_pattern_class():
    body = _method_body(JAVA_SOURCE, "public static String formatWarning(")
    accessors = set(re.findall(r"ScriptSecretFinding::(\w+)", body))
    assert accessors == {"line", "patternClass"}, accessors
    # No regex machinery, raw text or captured group is reachable from the warning builder.
    for forbidden in ("Matcher", "matcher", "group(", "rawValue", "normalized", "PRIVATE_KEY_RE", "HIGH_RISK_ASSIGNMENT_RE", "text", "bytes"):
        assert forbidden not in body, forbidden
    # The only inputs: the findings list parameter.
    assert re.search(r"formatWarning\(List<ScriptSecretFinding> findings\)", JAVA_SOURCE)


def test_finding_record_cannot_carry_a_value():
    source = JAVA_FINDING_PATH.read_text(encoding="utf-8")
    assert re.search(r"public record ScriptSecretFinding\(int line, String patternClass\)", source)


def test_scan_text_adds_findings_from_line_number_and_class_only():
    constructed = re.findall(r"new ScriptSecretFinding\(([^;]*)\)\);", JAVA_SOURCE)
    assert sorted(constructed) == ["lineNo, RULE_CREDENTIAL_LITERAL", "lineNo, RULE_PRIVATE_KEY_MATERIAL"]
