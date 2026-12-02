"""tools/testreport/failure_excerpt.py: the first lines of every failing Java and vitest test reach the pretest log."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "testreport"))
import failure_excerpt as fx  # noqa: E402

TOOL = Path(__file__).resolve().parents[1] / "testreport" / "failure_excerpt.py"


def write_result(ui2, module, name, body):
    d = ui2 / module / "build" / "test-results" / "test"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"TEST-{name}.xml").write_text(body)


def junit(cls, cases):
    inner = ""
    for test, kind, message, stack in cases:
        if kind is None:
            inner += f'<testcase name="{test}" classname="{cls}" time="0.1"/>'
        else:
            inner += (f'<testcase name="{test}" classname="{cls}" time="0.1"><{kind} message="{message}" type="X">'
                      f"{stack}</{kind}></testcase>")
    return f'<testsuite name="{cls}" tests="{len(cases)}" failures="1">{inner}</testsuite>'


def test_java_failure_keeps_first_twenty_lines_of_the_stack(tmp_path):
    first = "org.opentest4j.AssertionFailedError: execution exceeded timeout of 2000 ms by 1300 ms"
    stack = "\n".join([first]
                      + [f"\tat com.example.Frame{i}(Frame.java:{i})" for i in range(1, 40)])
    write_result(tmp_path, "worker", "a.ReadTest", junit("a.ReadTest", [
        ("readsBigOutput", "failure", first, stack), ("ok", None, "", "")]))
    out = fx.java_excerpts(str(tmp_path))
    assert out[0] == "FAILDETAIL ReadTest.readsBigOutput"
    body = [line for line in out[1:] if not line.startswith("    ...")]
    assert len(body) == 20
    assert "exceeded timeout of 2000 ms" in out[1]
    assert out[-1] == "    ... (20 more lines)"          # 40 stack lines + the message line above, 20 shown


def test_java_passing_run_prints_nothing_and_unreadable_file_is_reported(tmp_path):
    write_result(tmp_path, "service", "b.OkTest", junit("b.OkTest", [("fine", None, "", "")]))
    assert fx.java_excerpts(str(tmp_path)) == []
    write_result(tmp_path, "worker", "c.Broken", "<testsuite")
    assert fx.java_excerpts(str(tmp_path)) == ["FAILDETAIL TEST-c.Broken.xml (result file unreadable)"]


def test_java_error_without_text_falls_back_to_the_message_and_caps_the_test_count(tmp_path):
    cases = [(f"t{i}", "error", f"boom {i}", "") for i in range(5)]
    write_result(tmp_path, "worker", "d.ManyTest", junit("d.ManyTest", cases))
    out = fx.java_excerpts(str(tmp_path), max_tests=2)
    assert out[:2] == ["FAILDETAIL ManyTest.t0", "    boom 0"]
    assert out[-1] == "FAILDETAIL ... +3 more failing tests not shown (max 2)"


VITEST_LOG = """\x1b[1m\x1b[7m\x1b[36m RUN \x1b[39m\x1b[27m\x1b[22m v2.1.9 /x

 ❯ tests/ZoneMatrixEvaluateTabContract.test.tsx (13 tests | 1 failed) 28364ms

 Test Files  1 failed (1)
      Tests  1 failed | 12 passed (13)

\x1b[31m⎯⎯⎯⎯⎯⎯⎯\x1b[39m Failed Tests 2 \x1b[31m⎯⎯⎯⎯⎯⎯⎯\x1b[39m

\x1b[41m\x1b[1m FAIL \x1b[22m\x1b[49m tests/ZoneMatrixEvaluateTabContract.test.tsx > EvaluateTab contract > never renders green
TestingLibraryElementError: Unable to find an element by: [data-testid="evaluation-headline"]
<body>
""" + "\n".join(f"  line {i}" for i in range(1, 40)) + """
 ❯ tests/ZoneMatrixEvaluateTabContract.test.tsx:200:10

\x1b[31m⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯\x1b[39m[1/2]\x1b[31m⎯\x1b[39m

 FAIL  tests/Other.test.tsx > Other > second
AssertionError: expected 1 to be 2

⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯[2/2]⎯
"""


def test_vitest_log_keeps_first_twenty_lines_per_failure_and_ignores_ansi():
    out = fx.vitest_excerpts(VITEST_LOG)
    assert out[0] == "FAILDETAIL tests/ZoneMatrixEvaluateTabContract.test.tsx > EvaluateTab contract > never renders green"
    assert out[1].strip().startswith("TestingLibraryElementError: Unable to find an element")
    first_block = out[1:out.index("FAILDETAIL tests/Other.test.tsx > Other > second")]
    assert len([ln for ln in first_block if not ln.startswith("    ...")]) == 20
    assert first_block[-1].startswith("    ... (")
    assert out[-2:] == ["FAILDETAIL tests/Other.test.tsx > Other > second",
                        "    AssertionError: expected 1 to be 2"]
    assert "\x1b" not in "\n".join(out)


def test_vitest_log_without_failures_prints_nothing_and_cli_modes(tmp_path):
    assert fx.vitest_excerpts(" Test Files  1 passed (1)\n") == []
    log = tmp_path / "v.log"
    log.write_text(VITEST_LOG)
    cli = subprocess.run([sys.executable, str(TOOL), "vitest", str(log), "--lines", "2"], capture_output=True, text=True)
    assert cli.returncode == 0
    assert cli.stdout.splitlines()[0].startswith("FAILDETAIL tests/ZoneMatrixEvaluateTabContract")
    assert "    ... (" in cli.stdout
    missing = subprocess.run([sys.executable, str(TOOL), "vitest", str(tmp_path / "none.log")], capture_output=True, text=True)
    assert missing.returncode == 0 and "unreadable" in missing.stdout
    write_result(tmp_path, "worker", "e.T", junit("e.T", [("x", "failure", "m", "stack line")]))
    java = subprocess.run([sys.executable, str(TOOL), "java", str(tmp_path)], capture_output=True, text=True)
    assert java.stdout.splitlines()[:3] == ["FAILDETAIL T.x", "    m", "    stack line"]
