"""The integration classes a diff can break (pretest_scope.affected_integration_tests).

2026-12-23: a Policy Insights DEFINITION_VERSION change (1 to 2) reached main with integration tests that fail on it: the
lane gate's quick profile left the suite to the ship, and the ship neither ran it nor waited for GitHub's job."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import pretest_scope  # noqa: E402

PKG = "com/securityexpert/nexus/ui2/service/policy/"
NS = "com.securityexpert.nexus.ui2.service.policy."
MAIN = "ui2/service/src/main/java/" + PKG
TESTS = pretest_scope.INTEGRATION_TEST_ROOT + PKG


def write(repo, rel, text):
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def java(name, body="", annotated=False, package="com.securityexpert.nexus.ui2.service.policy", imports=""):
    inner = "    @Test void works() { %s }\n" % body if annotated else "    %s\n" % body
    return "package %s;\n%sclass %s {\n%s}\n" % (package, imports, name, inner)


def tree(tmp_path, **tests):
    write(tmp_path, MAIN + "Counts.java", java("Counts", "public static final int DEFINITION_VERSION = 1;"))
    write(tmp_path, MAIN + "Reader.java", java("Reader", "int v() { return Counts.DEFINITION_VERSION; }"))
    for name, text in tests.items():
        write(tmp_path, TESTS + name + ".java", text)
    return tmp_path


def names(verdict):
    return [c.rpartition(".")[2] for c in verdict["classes"]]


def test_a_changed_constant_selects_the_tests_of_its_class_and_of_the_classes_that_read_it(tmp_path):
    repo = tree(tmp_path, CountsPostgresTest=java("CountsPostgresTest", "new Counts();", True),
                ReaderPostgresTest=java("ReaderPostgresTest", "new Reader();", True),
                OtherPostgresTest=java("OtherPostgresTest", "// Counts is only mentioned in a comment", True))
    git(repo, "init", "-q", "-b", "main")
    for key, value in (("user.name", "Test"), ("user.email", "test@example.invalid"), ("commit.gpgsign", "false")):
        git(repo, "config", key, value)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    write(repo, MAIN + "Counts.java", java("Counts", "public static final int DEFINITION_VERSION = 2;"))
    git(repo, "commit", "-q", "-a", "-m", "version 2")
    paths = [MAIN + "Counts.java"]
    constants = pretest_scope.changed_constants(repo, base, "HEAD", paths)
    assert constants == {paths[0]: {"DEFINITION_VERSION"}}
    verdict = pretest_scope.affected_integration_tests(paths, repo, constants)
    assert verdict["run"] and names(verdict) == ["CountsPostgresTest", "ReaderPostgresTest"]
    assert names(pretest_scope.affected_integration_tests(paths, repo)) == ["CountsPostgresTest"]
    assert pretest_scope.changed_constants(repo, "no-such-ref", "HEAD", paths) is None


def test_this_repository_selects_the_two_tests_that_broke_for_the_policy_insights_version():
    path = MAIN + "PolicyInsightCounts.java"
    verdict = pretest_scope.affected_integration_tests([path], ROOT, {path: {"DEFINITION_VERSION"}})
    assert verdict["run"]
    assert {NS + "PolicyInsightCountsPostgresTest", NS + "PolicyInsightFleetPostgresTest"} <= set(verdict["classes"])
    assert len(verdict["classes"]) <= pretest_scope.INTEGRATION_MAX_CLASSES


def test_documentation_and_frontend_changes_select_none():
    for paths in (["docs/design/NOTE.md", "README.md"], ["ui2/frontend/src/estate/Lens.tsx", "ui2/frontend/tests/a.test.tsx"],
                  ["tools/delivery/x.py"], []):
        verdict = pretest_scope.affected_integration_tests(paths, ROOT)
        assert (verdict["run"], verdict["classes"]) == (False, []), paths


def test_a_class_of_another_package_needs_an_import_or_its_qualified_name(tmp_path):
    other = "com.securityexpert.nexus.ui2.integration"
    repo = tree(tmp_path)
    for name, body, imports in (("ImportedTest", "new Counts();", "import %sCounts;\n" % NS),
                                ("WildcardTest", "new Counts();", "import %s*;\n" % NS),
                                ("QualifiedTest", "new %sCounts();" % NS, ""),
                                ("NamesakeTest", "new Counts();", "import org.example.Counts;\n")):
        write(repo, pretest_scope.INTEGRATION_TEST_ROOT + other.replace(".", "/") + "/" + name + ".java",
              java(name, body, True, other, imports))
    verdict = pretest_scope.affected_integration_tests([MAIN + "Counts.java"], repo)
    assert names(verdict) == ["ImportedTest", "QualifiedTest", "WildcardTest"]


def test_a_changed_integration_test_runs_itself(tmp_path):
    repo = tree(tmp_path, EditedPostgresTest=java("EditedPostgresTest", "", True))
    verdict = pretest_scope.affected_integration_tests([TESTS + "EditedPostgresTest.java"], repo)
    assert verdict["run"] and names(verdict) == ["EditedPostgresTest"]


def test_more_than_the_maximum_runs_none_and_says_so(tmp_path):
    repo = tree(tmp_path, **{"T%02dTest" % i: java("T%02dTest" % i, "new Counts();", True) for i in range(13)})
    verdict = pretest_scope.affected_integration_tests([MAIN + "Counts.java"], repo)
    assert not verdict["run"] and len(verdict["classes"]) == 13
    assert "13 integration classes" in verdict["why"] and "none run" in verdict["why"]


def test_a_class_named_only_by_a_helper_is_reported_as_not_determined(tmp_path):
    repo = tree(tmp_path, CountsFixture=java("CountsFixture", "Counts counts;"),
                PlainTest=java("PlainTest", "", True))
    verdict = pretest_scope.affected_integration_tests([MAIN + "Counts.java"], repo)
    assert not verdict["run"] and verdict["why"].startswith("cannot be determined") and "Counts" in verdict["why"]
