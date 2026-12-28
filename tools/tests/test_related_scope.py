"""By day only the tests related to a change (PO 2026-12-25; tools/delivery/related_scope.py): one test per rule, over a
small synthetic repository, and the readers of the answer (hosta_test_run, the job env, the harness plan, the ship pretest)."""
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OPS, ROOT  # noqa: E402
from test_hosta_test_run import IMAGE, JAVA, RUN_NAME, calls, pod, run_pod, template  # noqa: E402,F401

sys.path.insert(0, str(OPS))
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import hosta_test_run as driver  # noqa: E402
import hosta_test_run_remote as remote  # noqa: E402
import jt_hosta  # noqa: E402
import lane_harness  # noqa: E402
import pretest_scope  # noqa: E402
import related_scope  # noqa: E402
import test_shards  # noqa: E402

BASE_PACKAGE = "com.securityexpert.nexus.ui2."
MODULE_MAP = """version: 1
all_deploy_targets: [service]
ui_deploy_targets: [service]
always_gradle_tests: []
general_fallback_targets: [service]
shared_suffixes: [build.gradle.kts]
modules:
  core: {gradle_tests: [":service:test"], deploy_targets: [service], ui_bundle: false, shared: false}
paths:
  - {prefix: ui2/service/, module: core}
test_scopes:
  - {prefix: project/, kind: bookkeeping}
  - {prefix: tools/, kind: tools}
  - {prefix: ui2/architecture-tests/, kind: architecture}
"""
NOW = dt.datetime(2026, 12, 26, 12, 0, tzinfo=dt.timezone.utc)


def jpath(module, tree, name):
    return "ui2/%s/src/%s/java/com/securityexpert/nexus/ui2/%s.java" % (module, tree, name.replace(".", "/"))


def main_class(package, name, body=""):
    return "package %s%s;\nclass %s { %s }\n" % (BASE_PACKAGE, package, name, body)


def java_test(package, name, body="", imports=(), head=""):
    lines = "".join("import %s%s;\n" % (BASE_PACKAGE, i) for i in imports)
    return "package %s%s;\n%s%sclass %s { @Test void works() { %s } }\n" % (BASE_PACKAGE, package, lines, head, name, body)


class Repo:
    def __init__(self, root: Path):
        self.root = root
        self.git("init", "-q", "-b", "main")
        self.write("ui2/settings.gradle.kts", 'include(\n  "service", "engine", "architecture-tests", "integration-tests"\n)\n')
        for module in ("service", "engine", "architecture-tests", "integration-tests"):
            self.write("ui2/%s/build.gradle.kts" % module, "// %s\n" % module)
        self.write("ui2/MODULE_MAP.yaml", MODULE_MAP)
        # Changed -> used directly by User -> used by Far (two steps: not selected).
        self.write(jpath("service", "main", "core.Changed"), main_class("core", "Changed"))
        self.write(jpath("service", "main", "core.User"), main_class("core", "User", "Changed changed;"))
        self.write(jpath("service", "main", "core.Far"), main_class("core", "Far", "User user;"))
        for name in ("ChangedTest", "UserTest", "FarTest", "UnrelatedTest", "OtherTest", "ThirdTest"):
            body = {"ChangedTest": "Changed c;", "UserTest": "User u;", "FarTest": "Far f;"}.get(name, "")
            self.write(jpath("service", "test", "core." + name), java_test("core", name, body))
        self.write(jpath("service", "test", "service.security.LoginTest"), java_test("service.security", "LoginTest"))
        self.write(jpath("service", "test", "api.ViewMaskingTest"), java_test("api", "ViewMaskingTest"))
        self.write(jpath("service", "test", "boot.StartTest"), java_test("boot", "StartTest", head="@SpringBootTest\n"))
        self.write(jpath("service", "test", "scan.ScanTest"),
                   java_test("scan", "ScanTest", 'Files.walk(Path.of("src/main"));'))
        self.write(jpath("service", "test", "db.StoreMigrationTest"), java_test("db", "StoreMigrationTest"))
        for i in range(3):
            self.write(jpath("engine", "test", "engine.Engine%dTest" % i), java_test("engine", "Engine%dTest" % i))
        self.write(jpath("architecture-tests", "test", "architecture.ArchTest"), java_test("architecture", "ArchTest"))
        self.write("ui2/frontend/src/Panel.tsx", "export const Panel = 1;\n")
        self.write("ui2/frontend/src/Page.tsx", "import { Panel } from './Panel';\nexport const Page = Panel;\n")
        self.write("ui2/frontend/src/theme.css", "a {}\n")
        self.write("ui2/frontend/tests/Panel.test.tsx", "import '../src/Panel';\nit('a', () => {});\n")
        self.write("ui2/frontend/tests/Other.test.tsx", "it('b', () => {});\n")
        self.write("ui2/frontend/tests/previewMasking.test.ts", "it('c', () => {});\n")
        self.write("ui2/frontend/tests/lint.test.ts", "readdirSync('.'); it('d', () => {});\n")
        self.write("ui2/frontend/tests/words.test.ts", "readFileSync('../src/Page.tsx'); it('e', () => {});\n")
        self.write("ui2/frontend/tests/setup.ts", "export {};\n")
        self.commit("base")
        self.git("tag", "base")

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t" + "@" + "localhost", *args],
                       check=True, capture_output=True)

    def write(self, path, text):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)

    def commit(self, message="change"):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def select(self, scope="scoped", frontend=True, tasks=(":service:test", ":architecture-tests:test")):
        wide = {"scope": scope, "gradle_tasks": list(tasks), "frontend": frontend}
        return related_scope.select_paths(wide, self.root, "base")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    return Repo(root)


def names(selection, task=":service:test"):
    return sorted(n.rpartition(".")[2] for n in selection["test_filters"].get(task, []))


ALWAYS = ["LoginTest", "ScanTest", "StartTest", "ViewMaskingTest"]


# ---- Java -------------------------------------------------------------------------------------------------------------

def test_a_changed_class_selects_its_tests_one_step_further_and_the_always_set(repo):
    repo.write(jpath("service", "main", "core.Changed"), main_class("core", "Changed", "int a;"))
    repo.commit()
    selection = repo.select()
    assert names(selection) == sorted(["ChangedTest", "UserTest"] + ALWAYS)          # FarTest is two steps away
    assert selection["tasks"] == [":service:test", ":architecture-tests:test"]        # architecture runs whole
    assert ":architecture-tests:test" not in selection["test_filters"]
    assert selection["compile"] == [":service:testClasses"]                           # the wide modules still compile


def test_the_selection_never_runs_a_module_the_wide_set_leaves_out(repo):
    repo.write("ui2/frontend/src/Panel.tsx", "export const Panel = 2;\n")
    repo.commit()
    wide = {"scope": "scoped", "gradle_tasks": [":architecture-tests:test"], "frontend": True}
    assert related_scope.select_paths(wide, repo.root, "base")["tasks"] == [":architecture-tests:test"]


def test_added_and_changed_tests_run(repo):
    repo.write(jpath("service", "test", "core.OtherTest"), java_test("core", "OtherTest", "int changed;"))
    repo.write(jpath("service", "test", "core.NewTest"), java_test("core", "NewTest"))
    repo.commit()
    assert names(repo.select()) == sorted(["NewTest", "OtherTest"] + ALWAYS)


def test_a_test_that_reads_a_source_by_name_a_migration_and_a_project_change_add_their_tests(repo):
    repo.write(jpath("service", "test", "core.OtherTest"), java_test("core", "OtherTest", 'read("core/Changed.java");'))
    repo.write(jpath("service", "test", "plan.ProjectPlanReaderTest"), java_test("plan", "ProjectPlanReaderTest"))
    repo.commit()
    repo.git("tag", "-f", "base")
    repo.write(jpath("service", "main", "core.Changed"), main_class("core", "Changed", "int a;"))
    repo.write("ui2/service/src/main/resources/db/migration/V7__x.sql", "select 1;\n")
    repo.write("project/backlog.json", "{}\n")
    repo.commit()
    selection = repo.select(frontend=False)
    assert {"OtherTest", "StoreMigrationTest", "ProjectPlanReaderTest"} <= set(names(selection))
    assert selection["vitest_related"] == []


def test_a_module_that_is_nearly_all_selected_runs_whole_and_nested_classes_are_named(repo):
    for i in range(3):
        repo.write(jpath("engine", "test", "engine.Engine%dTest" % i), java_test("engine", "Engine%dTest" % i, "int a;"))
    repo.write(jpath("service", "test", "core.NewTest"), java_test("core", "NewTest", head="@Nested\n"))
    repo.commit()
    selection = repo.select(tasks=[":service:test", ":engine:test", ":architecture-tests:test"])
    assert ":engine:test" in selection["tasks"] and ":engine:test" not in selection["test_filters"]
    nested = BASE_PACKAGE + "core.NewTest"
    assert {nested, nested + "$*"} <= set(selection["test_filters"][":service:test"])


# ---- ui2/test-support: compiled into every module's test sources -------------------------------------------------------

def support(name):
    return "ui2/test-support/java/com/securityexpert/nexus/ui2/testsupport/%s.java" % name


def support_class(name, body=""):
    return main_class("testsupport", name, body)


def support_tree(repo):
    """Sim <- Manager (test-support) <- Calls (module helper) <- CallsTest; committed and tagged as the base."""
    repo.write(support("Sim"), support_class("Sim"))
    repo.write(support("Manager"), support_class("Manager", "Sim sim;"))
    repo.write(support("Other"), support_class("Other"))
    uses = ["testsupport.Sim"], ["testsupport.Manager"], ["testsupport.Other"]
    repo.write(jpath("service", "test", "core.ChangedTest"), java_test("core", "ChangedTest", "Sim s;", uses[0]))
    repo.write(jpath("engine", "test", "engine.Engine0Test"), java_test("engine", "Engine0Test", "Manager m;", uses[1]))
    repo.write(jpath("service", "test", "core.Calls"),
               "package %score;\nimport %stestsupport.Manager;\nclass Calls { Manager m; }\n" % ((BASE_PACKAGE,) * 2))
    repo.write(jpath("service", "test", "core.UserTest"), java_test("core", "UserTest", "Calls c;"))
    repo.write(jpath("service", "test", "core.OtherTest"), java_test("core", "OtherTest", "Other o;", uses[2]))
    repo.commit()
    repo.git("tag", "-f", "base")


def changed_sim(repo, **kwargs):
    repo.write(support("Sim"), support_class("Sim", "int a;"))
    repo.commit()
    return repo.select(scope="full", tasks=(), **kwargs)


def test_a_changed_support_class_selects_the_tests_of_every_module_that_reach_it(repo):
    support_tree(repo)
    selection = changed_sim(repo, frontend=False)
    assert names(selection) == sorted(["ChangedTest", "UserTest"] + ALWAYS)       # through Manager, then through Calls
    assert names(selection, ":engine:test") == ["Engine0Test"]                     # OtherTest and Engine1Test do not reach it
    assert ":integration-tests:testClasses" in selection["compile"]                # it compiles the directory too
    assert ":engine:testClasses" in selection["compile"]


def test_a_support_change_does_not_widen_the_frontend(repo):
    support_tree(repo)
    repo.write("ui2/frontend/src/Panel.tsx", "export const Panel = 2;\n")
    selection = changed_sim(repo)
    assert selection["vitest_related"] == [] and "tests/Panel.test.tsx" in selection["vitest_files"]
    assert "tests/Other.test.tsx" not in selection["vitest_files"]


@pytest.mark.parametrize("path,text,why", [
    (support("package-info"), "package x;\n", "package-level"),
    ("ui2/test-support/java/com/securityexpert/nexus/ui2/testsupport/data.json", "{}\n", "no related rule knows"),
    (support("Unused"), "package x;\nclass Unused {}\n", "no test names"),
    (support("Sim"), "class Sim { @Test void works() {} }\n", "holds tests"),
    (support("Sim"), "@Generated class Sim {}\n", "generated code"),
])
def test_a_support_change_whose_reach_cannot_be_determined_is_wide(repo, path, text, why):
    support_tree(repo)
    repo.write(path, text)
    repo.commit()
    with pytest.raises(related_scope.Wide, match=why):
        repo.select()


@pytest.mark.parametrize("path,text", [
    (jpath("service", "test", "core.Loader"), 'class Loader { String n = "%stestsupport.Sim"; }\n' % BASE_PACKAGE),
    ("ui2/service/src/test/resources/META-INF/services/a.Spi", BASE_PACKAGE + "testsupport.Sim\n"),
])
def test_a_support_class_named_in_a_string_or_a_service_file_is_wide(repo, path, text):
    support_tree(repo)
    repo.write(path, text)
    repo.commit()
    repo.git("tag", "-f", "base")
    with pytest.raises(related_scope.Wide, match="reflection or a service loader"):
        changed_sim(repo)


def test_a_deleted_or_renamed_support_class_is_wide(repo):
    support_tree(repo)
    (repo.root / support("Other")).rename(repo.root / support("Renamed"))
    repo.commit()
    with pytest.raises(related_scope.Wide, match="deleted or renamed shared test class"):
        repo.select()


def test_a_support_class_used_by_more_tests_than_the_limit_is_wide(repo, monkeypatch):
    support_tree(repo)
    monkeypatch.setattr(related_scope, "MAX_TEST_CLASSES", 2)
    with pytest.raises(related_scope.Wide, match="used by more than 2"):
        changed_sim(repo)


def test_a_support_readme_adds_only_the_tests_that_name_it(repo):
    support_tree(repo)
    repo.write("ui2/test-support/README.md", "x\n")
    repo.commit()
    assert names(repo.select(scope="full", tasks=())) == ALWAYS
    repo.write(jpath("service", "test", "core.OtherTest"), java_test("core", "OtherTest", 'read("test-support/README.md");'))
    repo.commit()
    repo.git("tag", "-f", "base")
    repo.write("ui2/test-support/README.md", "y\n")
    repo.commit()
    assert names(repo.select(scope="full", tasks=())) == sorted(["OtherTest"] + ALWAYS)


# ---- a module's own test sources: the same walk, over what can see them ------------------------------------------------

def helper(package, name, body="", head=""):
    return "package %s%s;\n%sclass %s { %s }\n" % (BASE_PACKAGE, package, head, name, body)


def helper_tree(repo):
    """Fix <- Base (abstract) <- DeepTest and Fix <- Wrap <- UserTest in service; engine has a Fix of its own."""
    repo.write(jpath("service", "test", "core.Fix"), helper("core", "Fix"))
    repo.write(jpath("service", "test", "core.Wrap"), helper("core", "Wrap", "Fix fix;"))
    repo.write(jpath("service", "test", "core.Base"), "package %score;\nabstract class Base { Fix fix; }\n" % BASE_PACKAGE)
    repo.write(jpath("service", "test", "core.UserTest"), java_test("core", "UserTest", "Wrap w;"))
    repo.write(jpath("service", "test", "deep.DeepTest"),
               java_test("deep", "DeepTest", head="import %score.Base;\n" % BASE_PACKAGE).replace("{ @Test", "extends Base { @Test"))
    repo.write(jpath("engine", "test", "core.Fix"), helper("core", "Fix"))
    repo.write(jpath("engine", "test", "core.EngineUserTest"), java_test("core", "EngineUserTest", "Fix f;"))
    repo.commit()
    repo.git("tag", "-f", "base")


def changed_fix(repo):
    repo.write(jpath("service", "test", "core.Fix"), helper("core", "Fix", "int a;"))
    repo.commit()
    return repo.select(scope="full", tasks=(), frontend=False)


def test_a_changed_module_helper_selects_the_tests_that_reach_it_in_its_module_only(repo):
    helper_tree(repo)
    selection = changed_fix(repo)
    assert names(selection) == sorted(["DeepTest", "UserTest"] + ALWAYS)
    assert ":engine:test" not in selection["tasks"]                 # its Fix is another class


def test_a_test_directory_that_another_build_file_compiles_is_seen_there(repo):
    repo.write("ui2/engine/build.gradle.kts", 'tasks.compileTestJava { source(fileTree("../legacy/src/test/java") '
                                              '{ include("**/core/Fix.java", "**/core/LegacyTest.java") }) }\n')
    repo.write(jpath("legacy", "test", "core.Fix"), helper("core", "Fix"))
    repo.write(jpath("legacy", "test", "core.LegacyTest"), java_test("core", "LegacyTest", "int a;"))
    repo.write(jpath("engine", "test", "core.TakerTest"), java_test("core", "TakerTest", "Fix f;"))
    repo.commit()
    repo.git("tag", "-f", "base")
    repo.write(jpath("legacy", "test", "core.Fix"), helper("core", "Fix", "int a;"))
    repo.write(jpath("legacy", "test", "core.LegacyTest"), java_test("core", "LegacyTest", "int b;"))
    repo.commit()
    selection = repo.select(scope="full", tasks=(), frontend=False)
    assert names(selection, ":engine:test") == ["LegacyTest", "TakerTest"]


def test_a_changed_test_that_other_tests_use_selects_them(repo):
    repo.write(jpath("service", "test", "core.ThirdTest"), java_test("core", "ThirdTest", "OtherTest.sample();"))
    repo.commit()
    repo.git("tag", "-f", "base")
    repo.write(jpath("service", "test", "core.OtherTest"), java_test("core", "OtherTest", "int changed;"))
    repo.commit()
    assert names(repo.select()) == sorted(["OtherTest", "ThirdTest"] + ALWAYS)


def test_an_architecture_helper_needs_no_walk_because_the_suite_runs_whole(repo):
    repo.write(jpath("architecture-tests", "test", "architecture.Rules"), helper("architecture", "Rules"))
    repo.commit()
    assert repo.select()["tasks"] == [":service:test", ":architecture-tests:test"]


@pytest.mark.parametrize("path,text,why", [
    (jpath("service", "test", "core.package-info"), "package x;\n", "package-level"),
    (jpath("service", "test", "core.Unused"), helper("core", "Unused"), "no test names"),
    (jpath("service", "test", "core.Fix"), "@Generated class Fix {}\n", "generated code"),
    (jpath("service", "testFixtures", "core.Shared"), helper("core", "Shared"), "shared test fixture"),
])
def test_a_module_helper_whose_reach_cannot_be_determined_is_wide(repo, path, text, why):
    helper_tree(repo)
    repo.write(path, text)
    repo.commit()
    with pytest.raises(related_scope.Wide, match=why):
        repo.select()


@pytest.mark.parametrize("path,text", [
    (jpath("service", "test", "core.Loader"), helper("core", "Loader", 'String n = "%score.Fix";' % BASE_PACKAGE)),
    (jpath("engine", "test", "core.Loader"), helper("core", "Loader", 'String n = "%score/Wrap";'
                                                     % BASE_PACKAGE.replace(".", "/"))),
    ("ui2/service/src/test/resources/META-INF/services/a.Spi", BASE_PACKAGE + "core.Fix\n"),
])
def test_a_module_helper_or_its_user_named_in_a_string_or_a_service_file_is_wide(repo, path, text):
    helper_tree(repo)
    repo.write(path, text)
    repo.commit()
    repo.git("tag", "-f", "base")
    with pytest.raises(related_scope.Wide, match="reflection or a service loader"):
        changed_fix(repo)


def test_a_deleted_or_renamed_module_helper_is_wide(repo):
    helper_tree(repo)
    (repo.root / jpath("engine", "test", "core.Fix")).rename(repo.root / jpath("engine", "test", "core.Renamed"))
    repo.commit()
    with pytest.raises(related_scope.Wide, match="deleted or renamed shared test class"):
        repo.select()


def test_a_module_helper_used_by_more_tests_than_the_limit_is_wide(repo, monkeypatch):
    helper_tree(repo)
    monkeypatch.setattr(related_scope, "MAX_TEST_CLASSES", 1)
    with pytest.raises(related_scope.Wide, match="used by more than 1"):
        changed_fix(repo)


# ---- frontend ---------------------------------------------------------------------------------------------------------

def test_the_frontend_gets_the_related_test_files_the_sweeps_and_the_readers_by_name(repo):
    repo.write("ui2/frontend/src/Panel.tsx", "export const Panel = 2;\n")
    repo.write("ui2/frontend/src/Page.tsx", "export const Page = 2;\n")
    repo.commit()
    selection = repo.select()
    assert selection["vitest_files"] == ["tests/Panel.test.tsx", "tests/lint.test.ts",
                                         "tests/previewMasking.test.ts", "tests/words.test.ts"]
    assert selection["vitest_related"] == [] and selection["vitest_walk"] == ""


@pytest.mark.parametrize("path,text,why", [
    ("ui2/frontend/tests/setup.ts", "export const a = 1;\n", "shared test fixture"),
    ("ui2/frontend/vite.config.ts", "export default {};\n", "build file"),
    ("ui2/frontend/public/a.svg", "<svg/>\n", "build file"),
])
def test_a_frontend_change_the_selection_cannot_follow_is_wide(repo, path, text, why):
    repo.write(path, text)
    repo.commit()
    with pytest.raises(related_scope.Wide, match=why):
        repo.select()


def test_a_style_a_test_reads_and_a_deleted_file_that_is_still_imported_are_wide(repo):
    repo.write("ui2/frontend/tests/style.test.ts", "readFileSync('../src/theme.css'); it('f', () => {});\n")
    repo.commit()
    repo.git("tag", "-f", "base")
    repo.write("ui2/frontend/src/theme.css", "a { b: c }\n")
    repo.commit()
    with pytest.raises(related_scope.Wide, match="resource read by name"):
        repo.select()
    repo.git("tag", "-f", "base")
    (repo.root / "ui2/frontend/src/Panel.tsx").unlink()
    repo.commit()
    with pytest.raises(related_scope.Wide, match="still imported"):
        repo.select()


# ---- the import walk (G2858) ------------------------------------------------------------------------------------------

SWEEPS = ["tests/lint.test.ts", "tests/previewMasking.test.ts"]


def walk_tree(repo):
    """A shell, a re-export file and two module API clients; committed and tagged as the base."""
    front = {
        "src/Leaf.tsx": "export const Leaf = 1;\n",
        "src/Middle.tsx": "import { Leaf } from './Leaf';\nexport const Middle = Leaf;\n",
        "src/Lazy.tsx": "export const load = () => import('./Leaf');\n",
        "src/App.tsx": "const Screen = () => import('./Middle');\nexport const App = Screen;\n",
        "src/product-modules/policy/Screen.tsx": "export const Screen = 1;\n",
        "src/auth/adminApi.ts": "/** barrel */\nexport { call } from './apiClient';\n"
                                "export * from '../modules/policy/api';\nexport * from '../modules/backup/api';\n",
        "src/auth/apiClient.ts": "export function call(path: string, mode = 'a') { return path + mode; }\n",
        "src/modules/policy/api.ts": "export interface Rule { id: string }\n"
                                     "export async function listRules(type = 'x', days = 1) { return type + days; }\n",
        "src/modules/backup/api.ts": "export const listBackups = 1, restoreBackup = 2;\n",
        "tests/Leaf.test.tsx": "import { Leaf } from '../src/Leaf';\n",
        "tests/TwoSteps.test.tsx": "import { Middle } from '../src/Middle';\n",
        "tests/ShellOnly.test.tsx": "import { App } from '../src/App';\n"
                                    "import '../src/product-modules/policy/Screen';\n",
        "tests/ShellAndDirect.test.tsx": "import { App } from '../src/App';\nimport '../src/Leaf';\n"
                                         "import '../src/product-modules/policy/Screen';\n",
        "tests/Shell.test.tsx": "import { App } from '../src/App';\n",
        "tests/Dynamic.test.tsx": "import { load } from '../src/Lazy';\n",
        "tests/Raw.test.tsx": "import text from '../src/Leaf.tsx?raw';\n",
        "tests/TypeOnly.test.tsx": "import type { Leaf } from '../src/Leaf';\n// the last import (left out)\n",
        "tests/Rules.test.tsx": "import { listRules, type Rule } from '../src/auth/adminApi';\n",
        "tests/Backups.test.tsx": "import * as api from '../src/auth/adminApi';\nvi.spyOn(api, 'restoreBackup');\n",
        "tests/Mocked.test.tsx": "vi.mock('../src/auth/adminApi', () => ({ listBackups: 1 }));\n",
        "tests/Calls.test.tsx": "import { call } from '../src/auth/adminApi';\nconst type = call('days');\n",
    }
    for path, text in front.items():
        repo.write("ui2/frontend/" + path, text)
    repo.commit()
    repo.git("tag", "-f", "base")


def walked(repo, path, text):
    repo.write("ui2/frontend/" + path, text)
    repo.commit()
    selection = repo.select()
    assert selection["vitest_related"] == [], selection["vitest_walk"]
    return [f for f in selection["vitest_files"] if f not in SWEEPS]


def test_the_walk_takes_direct_two_step_dynamic_and_raw_imports_and_stops_at_the_shell(repo):
    walk_tree(repo)
    assert walked(repo, "src/Leaf.tsx", "export const Leaf = 2;\n") == [
        "tests/Dynamic.test.tsx", "tests/Leaf.test.tsx", "tests/Raw.test.tsx",
        "tests/Shell.test.tsx",                     # a test of the shell itself always runs
        "tests/ShellAndDirect.test.tsx", "tests/TwoSteps.test.tsx"]      # not ShellOnly, not TypeOnly


def test_a_re_export_file_is_followed_by_the_names_an_importer_mentions(repo):
    walk_tree(repo)
    found = walked(repo, "src/modules/policy/api.ts", "export const listRules = 2;\n")
    assert found == ["tests/Rules.test.tsx", "tests/Shell.test.tsx"]      # "type" and "days" are not its exports
    repo.git("tag", "-f", "base")
    found = walked(repo, "src/modules/backup/api.ts", "export const listBackups = 3, restoreBackup = 4;\n")
    assert found == ["tests/Backups.test.tsx", "tests/Mocked.test.tsx", "tests/Shell.test.tsx"]


@pytest.mark.parametrize("importer", [
    "import * as api from '../src/auth/adminApi';\nObject.keys(api);\n",
    "import * as api from '../src/auth/adminApi';\nconst f = api[name];\n",
    "import { somethingUnknown } from '../src/auth/adminApi';\n",
    "const api = await import('../src/auth/adminApi');\n",
])
def test_an_importer_that_can_use_any_name_gets_everything_behind_the_re_export_file(repo, importer):
    walk_tree(repo)
    repo.write("ui2/frontend/tests/Any.test.tsx", importer)
    repo.commit()
    repo.git("tag", "-f", "base")
    assert "tests/Any.test.tsx" in walked(repo, "src/modules/backup/api.ts", "export const listBackups = 5;\n")


@pytest.mark.parametrize("path,text,why", [
    ("src/App.tsx", "export const App = 2;\n", "listed shell or re-export file changed"),
    ("src/auth/adminApi.ts", "export * from '../modules/policy/api';\n", "listed shell or re-export file changed"),
    ("src/Leaf.tsx", "import './Nope';\nexport const Leaf = 2;\n", "unresolved import"),
    ("src/Leaf.tsx", "export const Leaf = (name: string) => import(name);\n", "computed name"),
    ("src/Leaf.tsx", "export const Leaf = import.meta.glob('./*.ts');\n", "import.meta.glob"),
    ("src/theme.css", "a { b: c }\n", "not code"),
])
def test_where_the_walk_gives_up_vitest_related_runs_as_before(repo, path, text, why):
    walk_tree(repo)
    repo.write("ui2/frontend/" + path, text)
    repo.commit()
    selection = repo.select()
    assert selection["vitest_files"] == [] and why in selection["vitest_walk"]
    assert "ui2/frontend/" + path in ["ui2/frontend/" + f for f in selection["vitest_related"]]
    assert set(SWEEPS) <= set(selection["vitest_related"])


def test_a_test_setup_that_reaches_the_change_keeps_the_wider_behaviour(repo):
    walk_tree(repo)
    repo.write("ui2/frontend/tests/setup.ts", "import '../src/Middle';\n")
    repo.commit()
    repo.git("tag", "-f", "base")
    repo.write("ui2/frontend/src/Leaf.tsx", "export const Leaf = 3;\n")
    repo.commit()
    assert "test setup" in repo.select()["vitest_walk"]


def test_the_listed_files_exist_and_the_walk_reads_the_whole_live_frontend():
    front = ROOT / "ui2" / "frontend"
    for path in list(related_scope.SHELL_FILES) + list(related_scope.NAMED_BARRELS) + list(related_scope.SETUP_FILES):
        assert (front / path).is_file(), path
    walk = related_scope.ImportWalk(front)
    assert all(walk.barrel(path) is not None and not walk.barrel(path)[3] for path in related_scope.NAMED_BARRELS)
    tests = [f.relative_to(front).as_posix() for f in front.glob("tests/**/*.test.ts*")]
    walk.reaching(tests, set())           # an import the walk cannot follow would make every frontend change wider


# ---- wide, fail closed ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path,text,why", [
    ("ui2/service/build.gradle.kts", "// changed\n", "build file"),
    ("ui2/service/gradle.lockfile", "a=1\n", "build file"),
    ("ui2/test-support/src/main/java/a/B.java", "class B {}\n", "shared test fixture"),
    ("ui2/service/src/testFixtures/java/a/B.java", "class B {}\n", "shared test fixture"),
    ("ui2/service/src/main/resources/application.yml", "a: 1\n", "resource read by name"),
    ("ui2/service/src/test/resources/golden.txt", "a\n", "resource read by name"),
    ("ui2/service/src/main/java/a/P.java", 'class P { @Value("${a.b}") String b; }\n', "configuration property"),
    ("ui2/service/src/main/java/a/G.java", "@Generated class G {}\n", "generated code"),
    ("deploy/ui2/x.yaml", "a: 1\n", "no related rule knows"),
])
def test_a_change_the_selection_cannot_follow_is_wide(repo, path, text, why):
    repo.write(path, text)
    repo.commit()
    with pytest.raises(related_scope.Wide, match=why):
        repo.select()


def test_a_deleted_class_is_followed_only_when_nothing_mentions_it_any_more(repo):
    (repo.root / jpath("service", "main", "core.Changed")).unlink()
    repo.commit()
    with pytest.raises(related_scope.Wide, match="still mentioned"):
        repo.select()
    (repo.root / jpath("service", "test", "core.ChangedTest")).unlink()
    repo.write(jpath("service", "main", "core.User"), main_class("core", "User"))
    repo.commit()
    selected = names(repo.select())
    assert {"UserTest", "FarTest"} <= set(selected) and "ThirdTest" not in selected     # User changed now: Far is one step


# ---- a test resource of the architecture tests -------------------------------------------------------------------------

TABLE = "ui2/architecture-tests/src/test/resources/module-role-grants/table-ownership.tsv"


def table_tree(repo):
    repo.write(TABLE, "a\n")
    repo.commit()
    repo.git("tag", "-f", "base")


def test_an_architecture_resource_with_a_migration_and_a_class_is_related(repo):
    table_tree(repo)
    repo.write(TABLE, "a\nb\n")
    repo.write("ui2/service/src/main/resources/db/migration/V7__x.sql", "-- table-ownership.tsv\nselect 1;\n")
    repo.write(jpath("service", "main", "core.Changed"), main_class("core", "Changed", "int a;"))
    repo.commit()
    selection = repo.select()
    assert ":architecture-tests:test" in selection["tasks"]
    assert ":architecture-tests:test" not in selection["test_filters"]
    assert {"ChangedTest", "StoreMigrationTest"} <= set(names(selection))


@pytest.mark.parametrize("path", [TABLE, "ui2/architecture-tests/src/test/resources/new.allowlist"])
def test_an_architecture_resource_changed_alone_is_related(repo, path):
    table_tree(repo)
    repo.write(path, "b\n")
    repo.write(jpath("service", "test", "core.OtherTest"),
               java_test("core", "OtherTest", 'read("x/%s");' % path.rsplit("/", 1)[1]))
    repo.commit()
    selection = repo.select(tasks=[":architecture-tests:test"])
    assert selection["tasks"] == [":architecture-tests:test"] and not selection["test_filters"]
    repo.git("tag", "-f", "base")
    repo.write(path, "c\n")
    repo.commit()
    selection = repo.select()                                       # a unit test of another module that names it runs
    assert "OtherTest" in names(selection) and ":architecture-tests:test" in selection["tasks"]
    assert ":architecture-tests:test" not in selection["test_filters"]


def test_a_deleted_architecture_resource_is_wide(repo):
    table_tree(repo)
    (repo.root / TABLE).unlink()
    repo.commit()
    with pytest.raises(related_scope.Wide, match="resource read by name"):
        repo.select()


@pytest.mark.parametrize("path,text", [
    (jpath("service", "main", "core.Reader"), main_class("core", "Reader", 'String f = "table-ownership.tsv";')),
    (jpath("engine", "main", "engine.Reader"), main_class("engine", "Reader", 'String d = "module-role-grants";')),
    (jpath("service", "test", "core.Helper"), main_class("core", "Helper", 'String d = "module-role-grants";')),
])
def test_an_architecture_resource_named_by_a_non_test_source_outside_the_module_is_wide(repo, path, text):
    repo.write(path, text)
    table_tree(repo)
    repo.write(TABLE, "b\n")
    repo.commit()
    with pytest.raises(related_scope.Wide, match="resource read by name"):
        repo.select()


# ---- the switch file and the nightly ----------------------------------------------------------------------------------

def gh(runs):
    """A fake `gh`: `runs` = [(id, hours old, full-regression conclusion or None)], newest first."""
    def run(argv, **_kwargs):
        if argv[1:3] == ["run", "list"]:
            listed = [{"databaseId": i, "createdAt": (NOW - dt.timedelta(hours=age)).isoformat().replace("+00:00", "Z")}
                      for i, age, _ in runs] if "schedule" in argv else []
            return subprocess.CompletedProcess(argv, 0, json.dumps(listed), "")
        jobs = [{"name": "full-regression", "conclusion": c} for i, _, c in runs if str(i) == argv[3] and c]
        return subprocess.CompletedProcess(argv, 0, json.dumps({"jobs": jobs}), "")
    return run


@pytest.mark.parametrize("runs,allowed", [
    ([(2, 8, "success"), (1, 32, "success")], True),
    ([(2, 8, "failure"), (1, 32, "success")], True),                        # one red night
    ([(2, 8, "success"), (1, 32, "failure")], True),
    ([(2, 8, "failure"), (1, 32, "failure")], False),                       # the last two not green
    ([(2, 8, "cancelled"), (1, 32, "failure")], False),
    ([(2, 49, "success"), (1, 73, "success")], False),                      # older than 48 hours
    ([(2, 8, "success")], True),
    ([(2, 8, "failure")], False),                                           # a missing answer is not green
    ([], False),
    ([(3, 1, None), (2, 8, "failure"), (1, 32, "failure")], False),         # a run without the verdict job is not counted
])
def test_the_nightly_state_decides(tmp_path, runs, allowed):
    ok, line = related_scope.nightly_state(tmp_path, gh(runs), NOW)
    assert ok is allowed and line.startswith("nightly: ")


def test_an_unreadable_nightly_counts_as_not_green(tmp_path):
    def broken(argv, **_kwargs):
        raise FileNotFoundError("gh")
    assert related_scope.nightly_state(tmp_path, broken, NOW) == (False, "nightly: unreadable (FileNotFoundError), counted as not green")


def test_select_answers_for_the_switch_the_nightly_and_any_error(repo, tmp_path):
    repo.write(jpath("service", "main", "core.Changed"), main_class("core", "Changed", "int a;"))
    repo.commit()
    state = tmp_path / "ops"
    state.mkdir()
    env = {"NEXUS_OPS_STATE": str(state)}
    wide = {"scope": "full", "gradle_tasks": [], "frontend": False}
    green, red = gh([(2, 8, "success"), (1, 32, "success")]), gh([(2, 8, "failure"), (1, 32, "failure")])
    answer = related_scope.select(wide, repo.root, "base", run=green, now=NOW, env=env)
    assert answer["on"] and answer["why"].startswith("related: ") and answer["nightly"].startswith("nightly: ")
    assert not related_scope.select(wide, repo.root, "base", run=red, now=NOW, env=env)["on"]
    failed = related_scope.select(wide, repo.root, "no-such-ref", run=green, now=NOW, env=env)
    assert not failed["on"] and failed["why"] == "git diff failed"
    (state / related_scope.SWITCH_FILE).write_text("")
    off = related_scope.select(wide, repo.root, "base", run=green, now=NOW, env=env)
    assert off == {"on": False, "why": "switched off by RELATED_TESTS_OFF", "nightly": "nightly: not asked"}


def test_the_command_line_keeps_the_wide_keys_and_adds_the_related_one(capsys, monkeypatch):
    monkeypatch.setattr(pretest_scope, "changed_paths", lambda *a: ["docs/x.md"])
    monkeypatch.setattr(pretest_scope, "related_of", lambda *a: {"on": False, "why": "no", "nightly": "nightly: x"})
    assert pretest_scope.main([]) == 0
    out = capsys.readouterr()
    verdict = json.loads(out.out)
    assert verdict["scope"] == "scoped" and verdict["related"]["on"] is False
    assert out.err == "test selection: wide (no) | nightly: x\n"


# ---- the readers ------------------------------------------------------------------------------------------------------

FQN = BASE_PACKAGE + "service."
RELATED = {"on": True, "why": "related", "nightly": "nightly: x", "tasks": [":service:test", ":architecture-tests:test"],
           "test_filters": {":service:test": [FQN + "FooTest", FQN + "BarTest$*"]}, "compile": [":service:testClasses"],
           "test_classes": 2, "vitest_related": ["src/Panel.tsx", "tests/previewMasking.test.ts"]}


def test_the_related_scope_reaches_the_job_env_the_shards_and_the_closed_form():
    scope, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False, tasks=RELATED["tasks"],
                                  compile_tasks=RELATED["compile"],
                                  test_classes=[":service:test=" + n for n in RELATED["test_filters"][":service:test"]],
                                  vitest_related=RELATED["vitest_related"])
    job = remote.render_job(template(), RUN_NAME, IMAGE, scope, 900)
    env = {e["name"]: e.get("value") for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["TEST_VITEST_RELATED"] == "src/Panel.tsx tests/previewMasking.test.ts" and env["TEST_VITEST"] == "1"
    assert env["TEST_CLASS_FILTERS"].endswith("BarTest$*")
    plan = test_shards.plan(scope, ["service", "architecture-tests"], {}, 60, 3, test_shards.load_quota(),
                            test_shards.load_pod_max(), test_shards.load_template())
    vitest, = [s for s in plan["shards"] if s["vitest"]]
    assert vitest["vitest_related"] == RELATED["vitest_related"]
    for shard in plan["shards"]:
        remote.validate_scope(shard)
    for bad in ({"vitest_related": []}, {"vitest_related": ["../x.ts"]}, {"vitest_related": ["--config=x.ts"]},
                {"vitest": False}, {"vitest_files": ["tests/a.test.ts"]},
                {"test_filters": {":service:test": [FQN + "FooTest$x"]}}):
        with pytest.raises(ValueError):
            remote.validate_scope(dict(scope, **bad))


def test_a_long_related_selection_still_fits_one_argument():
    many = [":service:test=%sarea%d.SomeQuiteLongBehaviourName%dSecurityRouteTest" % (FQN, i % 30, i) for i in range(900)]
    scope, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False, tasks=[":service:test"], test_classes=many)
    command = driver.remote_command(RUN_NAME, "a" * 40, "b" * 40, 2640, driver.payload(scope))
    assert len(command) < 118_000


def test_java_scoped_without_narrow_arguments_takes_the_related_selection(monkeypatch):
    wide = {"scope": "full", "gradle_tasks": [], "frontend": True, "why": "shared path"}
    monkeypatch.setattr(pretest_scope, "changed_paths", lambda *a: ["ui2/x"])
    monkeypatch.setattr(pretest_scope, "scope_for", lambda *a: wide)
    monkeypatch.setattr(pretest_scope, "related_of", lambda *a: RELATED)
    scope, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False)
    assert scope["java"] == "scoped" and scope["tasks"] == RELATED["tasks"] and scope["vitest_related"]
    plain = dict(RELATED, vitest_related=[], vitest_files=["tests/A.test.tsx"])
    monkeypatch.setattr(pretest_scope, "related_of", lambda *a: plain)
    scope, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False)
    assert scope["vitest"] and scope["vitest_files"] == ["tests/A.test.tsx"] and "vitest_related" not in scope
    assert jt_hosta.plan_for(dict(wide, related=plain), False)["vitest_files"] == ["tests/A.test.tsx"]
    monkeypatch.setattr(pretest_scope, "related_of", lambda *a: {"on": False, "why": "red"})
    scope, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False)
    assert scope == {"java": "full", "tasks": [], "integration": False, "vitest": False}


def test_the_harness_keeps_accept_tasks_whole_and_adds_the_plan_reader():
    reader = lane_harness.PROJECT_PLAN_READER_CLASS
    tasks, filters, compiled = lane_harness.related_java(RELATED, [":service:test", ":engine:test"], [":engine:test"])
    assert tasks == [":service:test", ":architecture-tests:test", ":engine:test"] and compiled == RELATED["compile"]
    assert filters[":service:test"][-1] == reader and ":engine:test" not in filters
    tasks, filters, _ = lane_harness.related_java(RELATED, [":service:test"], [":service:test"])
    assert ":service:test" not in filters                                       # the accept command asked for all of it
    other = dict(RELATED, tasks=[":architecture-tests:test"], test_filters={})
    assert lane_harness.related_java(other, [":service:test"], [])[1] == {":service:test": [reader]}


def test_the_ship_pretest_runs_the_check_s_selection_and_never_a_wider_one(tmp_path, monkeypatch):
    calls_ = []
    monkeypatch.setattr(jt_hosta, "call", lambda wt, base, plan, timeout, script=None: calls_.append(plan) or (3, {}, False))
    scope = {"scope": "full", "gradle_tasks": [], "frontend": True, "related": RELATED}
    old = tmp_path / "old.py"
    old.write_text("# knows --test-classes only\n")
    for script in (ROOT / "tools/delivery/hosta_test_run.py", old):
        jt_hosta.run(tmp_path, scope, "m", True, out=(tmp_path / "out").open("a"), script=script)
    assert calls_[0]["java"] == "scoped" and calls_[0]["tasks"] == RELATED["tasks"]
    assert calls_[0]["vitest_related"] == RELATED["vitest_related"] and calls_[0]["tsc"]
    assert calls_[0]["test_classes"][-1].endswith("ProjectPlanReaderTest")
    assert calls_[-1]["java"] == "full" and "test_classes" not in calls_[-1]      # that runner: the wide set
    off = dict(scope, related={"on": False, "why": "switch"})
    assert jt_hosta.plan_for(off, False)["java"] == "full"


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_the_pod_runs_vitest_related_and_passes_a_nested_filter_literally(pod, tmp_path):
    modules = tmp_path / "node_modules"
    (modules / ".bin").mkdir(parents=True)
    fake = modules / ".bin" / "vitest"
    fake.write_text('#!/bin/bash\necho "vitest $*" >> "$FAKE_LOG"\nfor a in "$@"; do case "$a" in --outputFile=*) out=${a#*=} ;; '
                    'esac; done\nprintf \'<testsuites><testsuite name="t" tests="1" failures="0" errors="0" skipped="0">'
                    '<testcase classname="tests/A.test.tsx" name="a"/></testsuite></testsuites>\\n\' > "$out"\n')
    fake.chmod(0o755)
    nested = "com.securityexpert.ui2.ATest$*"
    code, summary, stdout = run_pod(pod, TEST_INTEGRATION="0", TEST_VITEST="1", TEST_NODE_MODULES=str(modules),
                                    TEST_CLASS_FILTERS=":worker:test=" + nested,
                                    TEST_VITEST_RELATED="src/Panel.tsx tests/a.test.ts")
    assert code == 0, stdout
    ran, = [" ".join(c) for c in calls(pod) if c[0] == "vitest"]
    assert ran.startswith("vitest related --run --reporter=junit") and ran.endswith("src/Panel.tsx tests/a.test.ts")
    assert Path(str(pod["calls"]) + ".args").read_text().strip().endswith("--tests " + nested)
