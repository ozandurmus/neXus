"""PO decision 2026-12-06 (docs/design/PO_DECISION_RECORD_2026_12_06_GUARDED_PATH_AUTO_RELEASE.md): the checker that decides
whether a lane held only for guarded_paths is released to the ship queue. Real throw-away git repositories, synthetic names."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import guarded_auto_release as gar  # noqa: E402

SEC = "ui2/service/src/main/java/com/example/ui2/service/security"
REGISTRY = f"{SEC}/ActionRegistry.java"
ROUTES = f"{SEC}/routes/DevicesRoutes.java"
MIG = "ui2/service/src/main/resources/db/migration"
ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
           GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")

BASE_FILES = {
    REGISTRY: ("class ActionRegistry {\n"
               "    private void seedActions() {\n"
               "        register(new ActionDescriptor(DEVICE_READ, true, Optional.of(RoleToken.OPERATOR)));\n"
               "        register(new ActionDescriptor(POLICY_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN),\n"
               "                java.util.Set.of(RoleToken.ONBOARDING_ADMIN)));\n"
               "    }\n}\n"),
    ROUTES: ("class DevicesRoutes {\n"
             "    static final Map<String, String> ROUTES = Map.ofEntries(\n"
             "            Map.entry(\"GET /devices\", ActionRegistry.DEVICE_READ),\n"
             "            Map.entry(\"GET /devices/*\", ActionRegistry.DEVICE_READ)\n"
             "    );\n}\n"),
    f"{MIG}/V9__a.sql": "select 1;\n",
    f"{MIG}/V10__b.sql": "select 2;\n",
    "ui2/platform-core/src/main/java/com/example/ActionClass.java": "enum ActionClass { ZERO }\n",
    "tools/delivery/project_queue.py": "x = 1\n",
    "README.md": "x\n",
}


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, env=ENV, capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def lane(tmp_path):
    repo = tmp_path / "wt"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    for rel, text in BASE_FILES.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "-b", "lane")
    return repo


def commit(repo, changes, deletes=()):
    for rel, text in changes.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    for rel in deletes:
        (repo / rel).unlink()
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "lane")


def report(repo, checks=None, **extra):
    checks = checks if checks is not None else [{"id": "guarded_paths", "status": "held"}, {"id": "java_scoped", "status": "pass"},
                                               {"id": "secret_scan", "status": "pass"}]
    return dict({"exit_code": 20, "result": "HELD_FOR_PO", "head": git(repo, "rev-parse", "HEAD"), "checks": checks}, **extra)


def decide(repo, **kw):
    return gar.evaluate(report(repo, **kw), repo)


def append(repo, rel, text):
    return (repo / rel).read_text() + text


def with_line(repo, rel, anchor, new):
    return (repo / rel).read_text().replace(anchor, anchor + new, 1)


def test_release_for_additions_a_new_migration_and_a_tool_change(lane):
    reg = with_line(lane, REGISTRY, "    private void seedActions() {\n",
                    "        register(new ActionDescriptor(DEVICE_WRITE, true, Optional.of(RoleToken.OPERATION_ADMIN)));\n")
    route = with_line(lane, ROUTES, "ROUTES = Map.ofEntries(\n", "            Map.entry(\"POST /devices\", ActionRegistry.DEVICE_WRITE),\n")
    commit(lane, {REGISTRY: reg, ROUTES: route, f"{MIG}/V11__c.sql": "select 3;\n", "tools/delivery/project_queue.py": "x = 2\n"})
    ok, reasons, guarded = decide(lane)
    assert ok and reasons == [] and guarded == 4


def test_cli_prints_release_and_hold_lines(lane, tmp_path, capsys):
    commit(lane, {f"{MIG}/V11__c.sql": "select 3;\n"})
    path = tmp_path / "r.json"
    path.write_text(json.dumps(report(lane)))
    assert gar.main(["--report", str(path), "--worktree", str(lane)]) == 0
    out = capsys.readouterr().out.strip()
    assert out.startswith("RELEASE rules:") and "guarded:1" in out
    path.write_text(json.dumps(report(lane, checks=[{"id": "secret_scan", "status": "fail"}])))
    assert gar.main(["--report", str(path), "--worktree", str(lane)]) == 1
    assert capsys.readouterr().out.startswith("HOLD ")
    assert gar.main(["--report", str(tmp_path / "missing.json"), "--worktree", str(lane)]) == 1


@pytest.mark.parametrize("token", ["REPLAY_VIEWER", "VIEWER", "aiview"])
def test_a_viewer_or_aiview_grant_on_an_added_registry_line_holds(lane, token):
    reg = with_line(lane, REGISTRY, "    private void seedActions() {\n",
                    f"        register(new ActionDescriptor(DEVICE_WRITE, true, Optional.of(RoleToken.OPERATOR),\n"
                    f"                java.util.Set.of(RoleToken.{token})));\n")
    commit(lane, {REGISTRY: reg})
    ok, reasons, _ = decide(lane)
    assert not ok and "r2" in reasons[0] and "viewer/aiview" in reasons[0]


def test_an_added_route_line_that_names_a_viewer_token_holds(lane):
    route = with_line(lane, ROUTES, "ROUTES = Map.ofEntries(\n", "            Map.entry(\"GET /x\", ActionRegistry.REPLAY_VIEWER_READ),\n")
    commit(lane, {ROUTES: route})
    assert not decide(lane)[0]


def test_an_action_open_to_every_session_holds(lane):
    reg = with_line(lane, REGISTRY, "    private void seedActions() {\n",
                    "        register(new ActionDescriptor(OPEN_READ, true, Optional.empty()));\n")
    commit(lane, {REGISTRY: reg})
    ok, reasons, _ = decide(lane)
    assert not ok and "Optional.empty()" in reasons[0]


def test_a_removed_route_holds(lane):
    route = (lane / ROUTES).read_text().replace("            Map.entry(\"GET /devices/*\", ActionRegistry.DEVICE_READ)\n", "")
    commit(lane, {ROUTES: route})
    ok, reasons, _ = decide(lane)
    assert not ok and "additions only" in reasons[0]


def test_a_changed_register_line_holds(lane):
    reg = (lane / REGISTRY).read_text().replace("RoleToken.OPERATOR", "RoleToken.SECURITY_ADMIN")
    commit(lane, {REGISTRY: reg})
    ok, reasons, _ = decide(lane)
    assert not ok and "additions only" in reasons[0]


def test_a_deleted_route_file_holds(lane):
    commit(lane, {}, deletes=[ROUTES])
    ok, reasons, _ = decide(lane)
    assert not ok and "deleted" in reasons[0]


def test_a_modified_migration_holds(lane):
    commit(lane, {f"{MIG}/V10__b.sql": "select 22;\n"})
    ok, reasons, _ = decide(lane)
    assert not ok and "r4" in reasons[0] and "modified" in reasons[0]


def test_a_deleted_migration_holds(lane):
    commit(lane, {}, deletes=[f"{MIG}/V9__a.sql"])
    assert not decide(lane)[0]


@pytest.mark.parametrize("name", ["V10__dup.sql", "V9__older.sql", "V3__older.sql"])
def test_a_migration_version_not_above_the_base_holds(lane, name):
    commit(lane, {f"{MIG}/{name}": "select 3;\n"})
    ok, reasons, _ = decide(lane)
    assert not ok and any("not above" in r for r in reasons)


def test_a_migration_with_a_misshapen_name_holds(lane):
    commit(lane, {f"{MIG}/V12-oops.sql": "select 3;\n"})
    assert not decide(lane)[0]


def test_the_base_ref_decides_what_old_means(lane):
    git(lane, "checkout", "-q", "main")
    (lane / MIG / "V12__main_moved.sql").write_text("select 4;\n")
    git(lane, "add", "-A")
    git(lane, "commit", "-q", "-m", "main moves")
    git(lane, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(lane, "checkout", "-q", "lane")
    commit(lane, {f"{MIG}/V11__c.sql": "select 3;\n"})
    ok, reasons, _ = decide(lane)
    assert not ok and "V12" in reasons[0]


def test_a_secret_scan_fail_holds_even_when_the_diff_is_clean(lane):
    commit(lane, {f"{MIG}/V11__c.sql": "select 3;\n"})
    ok, reasons, _ = decide(lane, checks=[{"id": "guarded_paths", "status": "held"}, {"id": "secret_scan", "status": "fail"}])
    assert not ok and "secret_scan=fail" in reasons[0]


@pytest.mark.parametrize("checks", [
    [{"id": "guarded_paths", "status": "held"}, {"id": "java_scoped", "status": "error"}],
    [{"id": "guarded_paths", "status": "held"}, {"id": "port", "status": "conflict"}],
    [{"id": "guarded_paths", "status": "held"}, {"id": "infra", "status": "held"}],
    [{"id": "guarded_paths", "status": "pass"}],
    [],
])
def test_any_other_report_state_holds(lane, checks):
    commit(lane, {f"{MIG}/V11__c.sql": "select 3;\n"})
    assert not decide(lane, checks=checks)[0]


def test_a_report_for_another_head_holds(lane):
    commit(lane, {f"{MIG}/V11__c.sql": "select 3;\n"})
    ok, reasons, _ = decide(lane, head="0" * 40)
    assert not ok and "another head" in reasons[0]


def test_an_action_class_touch_holds(lane):
    commit(lane, {"ui2/platform-core/src/main/java/com/example/ActionClass.java": "enum ActionClass { ZERO, ONE }\n"})
    ok, reasons, _ = decide(lane)
    assert not ok and "ActionClass" in reasons[0]


@pytest.mark.parametrize("path", [
    "ui2/capability-registry/src/main/resources/capabilities/gate_registry_fixture.yaml",
    "ui2/worker/src/main/java/com/example/worker/failover/Step.java",
    "ui2/service/src/main/java/com/example/service/failover/Plan.java",
    "ui2/service/src/main/java/com/example/service/credential/Store.java",
    "ui2/service/src/main/java/com/example/service/credentialstore/Store.java",
    "ui2/service/src/main/java/com/example/service/trust/HostKeys.java",
    "ui2/worker/src/main/java/com/example/worker/ssh/Session.java",
    "ui2/service/src/main/java/com/example/service/transport/FooAllowlist.java",
    ".github/workflows/x.yml",
    "tools/delivery/ops/ship-runner.sh",
    "tools/delivery/checks.yaml",
    "tools/delivery/lane_harness.py",
    "tools/delivery/guarded_auto_release.py",
])
def test_rule_3_paths_hold(lane, path):
    commit(lane, {path: "x\n", f"{MIG}/V11__c.sql": "select 3;\n"})
    ok, reasons, _ = decide(lane)
    assert not ok and any(path in r for r in reasons)


@pytest.mark.parametrize("path", ["deploy/x.sh", "scripts/x.py", "security/x.yml", "ui2/sanitizer/A.java",
                                  f"{SEC}/GateChain.java", "ui2/service/src/main/java/com/example/service/authz/A.java"])
def test_a_guarded_path_outside_the_released_classes_holds(lane, path):
    commit(lane, {path: "x\n"})
    ok, reasons, _ = decide(lane)
    assert not ok and "outside the released classes" in reasons[0]


def test_unguarded_files_ride_along_and_guarded_count_is_reported(lane):
    commit(lane, {"README.md": "y\n", "ui2/frontend/src/a.ts": "x\n", f"{MIG}/V11__c.sql": "select 3;\n"})
    ok, _, guarded = decide(lane)
    assert ok and guarded == 1


def test_an_empty_diff_and_an_unusable_repository_hold(lane, tmp_path):
    assert not decide(lane)[0]
    ok, reasons, _ = gar.evaluate(report(lane), tmp_path / "nowhere")
    assert not ok and reasons[0].startswith("checker error")


def test_the_fallback_regex_mirrors_the_manifest():
    text = (ROOT / "tools" / "delivery" / "checks.yaml").read_text()
    line = next(l for l in text.splitlines() if l.startswith("guarded_paths:"))
    assert line.split("'", 1)[1].rsplit("'", 1)[0] == gar.FALLBACK_GUARDED
