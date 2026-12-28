"""PO 2026-12-05 fast delivery path: a small fix reaches live in about 30 minutes. Hotfix lane flag, pretest reuse when
main moved without touching the lane, no module for a change with no runtime path, module e2e `off`, and GitHub's PR
checks advisory. Local doubles only: no cluster, no GitHub, no host, no device."""
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import module_deploy as deploy  # noqa: E402
import standalone_orchestrate as sa  # noqa: E402
from delivery_ops_support import OPS, OpsEnv  # noqa: E402
from tools.tests.test_frontend_fast_path import deploy_doubles, raw, ship_args, ship_doubles, text  # noqa: E402
from tools.tests.test_ship_speed_1117 import run_main  # noqa: E402

sys.path.insert(0, str(OPS))
import pretest_reuse as reuse  # noqa: E402

J = "com/securityexpert/nexus/ui2/"
WORKER_POLICY = "ui2/worker-policy/src/main/java/" + J + "worker/policy/CheckPointPolicyRuleParser.java"
WORKER_POLICY_TEST = "ui2/worker-policy/src/test/java/" + J + "worker/policy/CheckPointPolicyRuleParserTest.java"
MIGRATION = "ui2/service/src/main/resources/db/migration/V999__synthetic.sql"
LANE = "20261205-1000-G1-D1-sample-hotfix"


# ------------------------------------------------------------------------ 4. deploy only what changed (no runtime path)

@pytest.mark.parametrize("path", [
    "tools/delivery/ops/shipq3.sh", "tools/tests/test_x.py", "docs/design/X.md", "docs/repo_inventory.csv",
    "project/QUEUE.md", "relay/NOTE.txt", "deploy/hosta/nexus-platform-backup.sh",
    "README.md", "ui2/frontend/README.md", WORKER_POLICY_TEST, "ui2/frontend/src/screens/PolicyScreen.test.tsx",
    "ui2/frontend/src/lib/format.test.ts", ".gitattributes", ".gitignore", ".gitleaks.toml", "pytest.ini",
    "requirements-dev.txt", "ui2/MODULE_MAP.yaml",
])
def test_no_runtime_paths(path):
    assert sa.is_no_runtime_path(path)


@pytest.mark.parametrize("path", [
    WORKER_POLICY, MIGRATION, "ui2/frontend/src/screens/PolicyScreen.tsx", "deploy/ui2/52-worker-deployment.yaml",
    "ui2/Containerfile", "scripts/standalone_orchestrate.py", "../tools/x", "/tools/x", "", "ui2/frontend/e2e/policy.spec.ts",
    ".dockerignore", "ui2/.gitattributes", "unknown-root-file",
])
def test_runtime_and_unusual_paths_are_not_no_runtime(path):
    assert not sa.is_no_runtime_path(path)


def test_a_batch_of_no_runtime_paths_deploys_nothing():
    plan = sa.deploy_plan(["tools/delivery/ops/shipq3.sh", "tools/tests/test_x.py", "docs/x.md", WORKER_POLICY_TEST])
    assert plan["all"] is False and plan["targets"] == () and plan["no_runtime"] is True
    assert sa.select_deploy_targets(plan, "a" * 40) == {"all": False, "targets": (), "none": True,
                                                         "why": "no runtime path"}


def test_a_mixed_batch_deploys_only_the_modules_its_runtime_paths_map_to():
    plan = sa.deploy_plan(["tools/delivery/module_deploy.py", "tools/tests/test_x.py", WORKER_POLICY, WORKER_POLICY_TEST])
    assert plan["all"] is False and plan["no_runtime"] is False
    assert plan["targets"] == ("policy",) and plan["modules"] == ["policy"]


def test_repository_setting_files_add_no_target():
    plan = sa.deploy_plan([".gitattributes", "tools/tests/test_x.py"])
    assert plan["targets"] == () and plan["no_runtime"] is True
    plan = sa.deploy_plan([".gitattributes", WORKER_POLICY])
    assert plan["targets"] == ("policy",) and plan["no_runtime"] is False


def test_an_unknown_runtime_path_or_a_shared_one_still_deploys_everything():
    for paths in (["tools/delivery/x.py", "deploy/ui2/52-worker-deployment.yaml"], ["tools/delivery/x.py", MIGRATION]):
        plan = sa.deploy_plan(paths)
        assert plan["all"] is True and len(plan["targets"]) == 9


def test_image_baked_project_files_still_reach_the_service():
    plan = sa.deploy_plan(["project/backlog.json", "tools/tests/test_x.py"])
    assert plan["targets"] == ("service",) and plan["no_runtime"] is False


def test_a_no_runtime_ship_skips_the_deploy_logs_why_and_still_runs_the_production_e2e(monkeypatch, capsys):
    events, deploys = [], []
    ship_doubles(monkeypatch, text("tools/delivery/ops/shipq3.sh", "tools/tests/test_x.py"), events, deploys=deploys)
    monkeypatch.setattr(sa, "_module_state", lambda: pytest.fail("no probe for a no-runtime change"))
    refreshed = []
    monkeypatch.setattr(sa, "_refresh_host_tree", lambda commit: refreshed.append(commit) or True)
    assert sa._ship(ship_args()) == 0
    assert deploys == []
    assert refreshed == ["a" * 40]
    out = capsys.readouterr().out
    assert "DEPLOY: none (no runtime path); host tree refreshed to " + "a" * 12 in out.splitlines()
    assert "DEPLOY_TARGETS 0/9  | no runtime path" in out.splitlines()
    assert any("tools/e2e/hosta_e2e.sh" in e for e in events if isinstance(e, tuple) and e and isinstance(e[0], str))
    assert '"e2e": "pass"' in out


def test_a_failed_host_tree_refresh_falls_back_to_the_full_deploy(monkeypatch, capsys):
    events, deploys = [], []
    ship_doubles(monkeypatch, text("tools/delivery/ops/shipq3.sh", "tools/tests/test_x.py"), events, deploys=deploys)
    monkeypatch.setattr(sa, "_refresh_host_tree", lambda commit: False)
    assert sa._ship(ship_args()) == 0
    assert len(deploys) == 1 and deploys[0][1].get("targets") is None
    assert "DEPLOY: host tree refresh failed; full deploy instead" in capsys.readouterr().out.splitlines()


def test_the_host_tree_refresh_is_true_only_when_the_tree_reaches_the_commit(monkeypatch):
    import subprocess as sp
    commit = "b" * 40
    monkeypatch.setenv("NEXUS_HOST", "synthetic-host")
    for rc, out, want in ((0, "x\n" + commit + "\n", True), (0, "c" * 40 + "\n", False), (1, commit, False)):
        monkeypatch.setattr(sa.subprocess, "run", lambda a, **k: sp.CompletedProcess(a, rc, out, ""))
        assert sa._refresh_host_tree(commit) is want
    monkeypatch.setattr(sa.subprocess, "run", lambda a, **k: (_ for _ in ()).throw(OSError()))
    assert sa._refresh_host_tree(commit) is False
    assert sa._refresh_host_tree("short") is False


# ------------------------------------------------------------- e2e runner sources only: no workload is rolled

E2E_SPEC = "ui2/frontend/e2e/screens.spec.ts"
E2E_JSON = "ui2/frontend/e2e/latency-allowlist.json"
E2E_WHY = "e2e runner sources only: the runner image is built, no workload is rolled"
E2E_DEPLOY = ((None,), {"targets": ("packet-analysis",), "packet_analysis_image": False})


@pytest.mark.parametrize("paths", [
    [E2E_JSON], [E2E_SPEC, E2E_JSON],
    [E2E_JSON, "ui2/frontend/tests/e2eLatency.test.ts", "ui2/frontend/tests/setup.ts", "tools/tests/test_x.py",
     "docs/x.md", WORKER_POLICY_TEST],
])
def test_a_change_of_only_e2e_runner_sources_rolls_no_workload_and_probes_nothing(monkeypatch, paths):
    monkeypatch.setattr(sa, "_module_state", lambda: pytest.fail("no probe for an e2e-only change"))
    plan = sa.deploy_plan(paths)
    assert plan["e2e_only"] is True and plan["targets"] == () and plan["all"] is False
    assert sa.select_deploy_targets(plan, "a" * 40) == {"all": False, "targets": (), "e2e_image": True, "why": E2E_WHY}


@pytest.mark.parametrize("other", [
    "ui2/frontend/src/screens/PolicyScreen.tsx", WORKER_POLICY, MIGRATION, "project/backlog.json",
    "ui2/frontend/Dockerfile.e2e", "ui2/frontend/playwright.config.ts", "ui2/frontend/package.json",
    "ui2/frontend/package-lock.json", "ui2/frontend/e2e/unknown.sh", "unknown-root-file",
])
def test_e2e_sources_mixed_with_any_other_runtime_path_are_not_e2e_only(other):
    assert "e2e_only" not in sa.deploy_plan([E2E_SPEC, other])


def test_the_runner_image_has_the_e2e_sources_and_the_service_image_does_not():
    runner = (ROOT / "ui2/frontend/Dockerfile.e2e").read_text()
    assert "COPY e2e/ ./e2e/" in runner
    final = (ROOT / "ui2/Containerfile").read_text().split("openjdk-21-runtime@", 1)[1]
    copies = [line for line in final.splitlines() if line.startswith("COPY ")]
    assert copies and not any("frontend" in line for line in copies)


def test_the_build_script_still_builds_the_runner_image_when_no_target_is_left():
    build = (ROOT / "deploy/ui2-image-build/run_build.sh").read_text()
    pruned = build.index('if [ -z "$PA_IMAGE" ]')
    nothing = build.index('if [ -z "$NEXUS_DEPLOY_TARGETS" ]; then')
    assert pruned < nothing < build.index('python3 "$REPO/tools/delivery/module_deploy.py" --targets')
    assert build.index('hosta_e2e_image.py" start') < pruned
    assert build.rindex('hosta_e2e_image.py" ensure') > nothing
    assert sa.E2E_IMAGE_ONLY_TARGETS == ("packet-analysis",)


@pytest.mark.parametrize("paths", [(E2E_SPEC,), (E2E_JSON, "tools/tests/test_x.py")])
def test_an_e2e_only_ship_builds_the_runner_image_rolls_nothing_and_still_runs_the_e2e(monkeypatch, capsys, paths):
    events, deploys = [], []
    ship_doubles(monkeypatch, text(*paths), events, deploys=deploys)
    monkeypatch.setattr(sa, "_module_state", lambda: pytest.fail("no probe for an e2e-only change"))
    monkeypatch.setattr(sa, "_refresh_host_tree", lambda commit: pytest.fail("the deploy updates the tree"))
    assert sa._ship(ship_args()) == 0
    assert deploys == [E2E_DEPLOY]
    out = capsys.readouterr().out
    assert "DEPLOY_TARGETS 0/9  | " + E2E_WHY in out.splitlines()
    assert '"deploy_targets": ["service"]' not in out
    assert any("tools/e2e/hosta_e2e.sh" in e for e in events)


@pytest.mark.parametrize("modes", [("100644", "120000"), ("100644", "100755")])
def test_a_link_or_odd_mode_under_e2e_rolls_as_before(monkeypatch, capsys, modes):
    events, deploys = [], []
    ship_doubles(monkeypatch, raw((*modes, E2E_SPEC)), events, deploys=deploys)
    monkeypatch.setattr(sa, "_module_state", lambda: (None, "host probe failed"))
    assert sa._ship(ship_args()) == 0
    assert deploys == [((None,), {})]                 # unreadable fleet: every target, as before
    assert E2E_WHY not in capsys.readouterr().out


def test_the_runner_image_only_deploy_builds_no_side_image_and_reports_no_target(monkeypatch, tmp_path, capsys):
    sys.path.insert(0, str(ROOT))
    calls, ssh_calls = [], []
    deploy_doubles(monkeypatch, tmp_path, calls, ssh_calls)
    sa._deploy(None, targets=sa.E2E_IMAGE_ONLY_TARGETS, packet_analysis_image=False)
    argv, kwargs = calls[0]
    assert argv == ["bash", "tools/delivery/hosta_deploy.sh", "--targets", "packet-analysis"]
    assert kwargs["env"]["NEXUS_BUILD_PACKET_ANALYSIS_IMAGE"] == "0"
    assert kwargs["env"]["NEXUS_BUILD_SCRIPT_EXEC_IMAGE"] == "0"
    assert ssh_calls == []                                                    # configuration keeps its image
    assert '"targets": []' in capsys.readouterr().out


# ------------------------------------------------------------------------------------------ 5. module e2e off

def test_off_is_a_module_e2e_mode_but_not_a_rollback_mode():
    assert "off" in deploy.MODULE_E2E_MODES and tuple(deploy.MODULE_E2E_MODES[:2]) == ("each", "edges")
    assert deploy.ROLLBACK_E2E_MODES == ("each", "edges")
    assert not any(deploy.e2e_after_step(i, 5, "off") for i in range(5))
    assert deploy.e2e_after_step(1, 5, "bogus")        # unknown modes still behave like "each"


def test_off_runs_no_module_e2e_and_marks_every_step_batched(monkeypatch, capsys):
    calls = run_main(monkeypatch, capsys, "off")
    assert calls and all(c == (c[0], True) for c in calls) and ("group-e2e",) not in calls
    assert capsys.readouterr().out.count('"e2e": "BATCHED"') >= 1


def test_the_default_module_e2e_is_unchanged(monkeypatch):
    monkeypatch.delenv("NEXUS_MODULE_E2E", raising=False)
    src = (ROOT / "tools/delivery/module_deploy.py").read_text()
    assert 'default=os.environ.get("NEXUS_MODULE_E2E", "each")' in src


def test_a_rollback_never_accepts_off(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["m", "--rollback", "--rollback-e2e", "off", "--snapshot", str(ROOT / "tools")])
    with pytest.raises(SystemExit) as exit_info:
        deploy.main()
    assert exit_info.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


# ------------------------------------------------------------------------------ 6. GitHub PR checks are advisory

@pytest.mark.parametrize("value,waits", [("1", False), ("0", True), ("", True), (None, True)])
def test_pr_checks_advisory_does_not_wait_and_prints_the_marker(monkeypatch, capsys, value, waits):
    events = []
    ship_doubles(monkeypatch, text(WORKER_POLICY), events, deploys=[])
    monkeypatch.setattr(sa, "_module_state", lambda: ("", ""))
    monkeypatch.setattr(sa, "_plan_since", lambda commit, target: {"all": False, "targets": (), "modules": [], "why": "x"})
    if value is None:
        monkeypatch.delenv("NEXUS_PR_CHECKS_ADVISORY", raising=False)
    else:
        monkeypatch.setenv("NEXUS_PR_CHECKS_ADVISORY", value)
    try:
        sa._ship(ship_args(full=True))
    except SystemExit:
        pass
    waited = any(e and e[0] == "checks" for e in events if isinstance(e, tuple))
    assert waited is waits
    marker = {"checks": "advisory", "pr": "https://example.invalid/pr/1"}
    assert (json.dumps(marker) in capsys.readouterr().out.splitlines()) is (not waits)


def test_shipq3_exports_the_advisory_setting_and_skips_the_preview_for_a_hotfix_batch():
    shipq3 = (OPS / "shipq3.sh").read_text()
    assert 'export NEXUS_PR_CHECKS_ADVISORY="$(ops_setting pr_checks_advisory 0)"' in shipq3
    assert '--no-preview-e2e "hotfix fast path (PO 2026-12-05)"' in shipq3 and "batch_all_hotfix" in shipq3


# ----------------------------------------------------------------- 3. hotfix batch skips the preview (shell function)

@pytest.fixture
def ops(tmp_path):
    e = OpsEnv(tmp_path)
    e.git_repo(e.repo)
    return e


def _items(tmp_path, *entries):
    d = tmp_path / "items"
    d.mkdir(exist_ok=True)
    for i, body in enumerate(entries):
        (d / f"{i}-lane.ship").write_text(body)
    return d


def _all_hotfix(ops, items):
    r = ops.source("shipq3.sh", f'batch_all_hotfix "{items}" && echo YES || echo NO')
    return r.stdout.strip()


def test_batch_all_hotfix_needs_every_item_to_carry_the_flag(ops, tmp_path):
    assert _all_hotfix(ops, _items(tmp_path, "name=a\nhotfix=1\n")) == "YES"
    assert _all_hotfix(ops, _items(tmp_path, "name=a\nhotfix=1\n", "name=b\nhotfix=1\n")) == "YES"
    assert _all_hotfix(ops, _items(tmp_path, "name=a\nhotfix=1\n", "name=b\n")) == "NO"
    assert _all_hotfix(ops, _items(tmp_path, "name=a\nhotfix=0\n")) == "NO"
    assert _all_hotfix(ops, tmp_path / "empty") == "NO"
    assert _all_hotfix(ops, "") == "NO"


# ----------------------------------------------------------------------------------- 1. hotfix stamp on the ship entry

def _gate_entry(ops, meta, tag, directory):
    (ops.lq / "done").mkdir(parents=True, exist_ok=True)
    (ops.lq / "done" / f"{LANE}.meta").write_text(meta)
    r = ops.source("harness-gate.sh", f'gate_ship_entry "{LANE}" "{ops.lq / "done" / (LANE + ".meta")}" {tag} /tmp/r.json "{directory}"')
    assert r.returncode == 0, r.stderr
    return dict(line.split("=", 1) for line in (directory / f"{LANE}.ship").read_text().splitlines() if "=" in line)


def test_a_hotfix_lane_that_passes_gets_prio_single_and_the_stamp(ops):
    entry = _gate_entry(ops, "base=origin/main\nhotfix=1\n", "PASS", ops.sq)
    assert entry["hotfix"] == "1" and entry["prio"] == "1" and entry["single"] == "1" and entry["harness"] == "PASS"
    assert "allow_paths" not in entry and "approved" not in entry


def test_a_lane_without_the_flag_gets_none_of_it(ops):
    entry = _gate_entry(ops, "base=origin/main\nallow_paths=1\n", "PASS", ops.sq)
    assert not {"hotfix", "prio", "single", "allow_paths"} & set(entry)


@pytest.mark.parametrize("tag", ["HELD", "FAIL", "ERROR", "CONFLICT"])
def test_a_hotfix_lane_the_harness_did_not_pass_carries_only_the_stamp(ops, tag):
    held = ops.sq / "held"
    entry = _gate_entry(ops, "base=origin/main\nhotfix=1\n", tag, held)
    assert entry["hotfix"] == "1" and "prio" not in entry and "single" not in entry and entry["harness"] == tag


# ------------------------------------------------------------------------------- 2. pretest reuse when main moved

REPORT_SCHEMA = "lane-harness-report/1"
CHECKS_YAML = "version: 1\nsteps: []\n"


class Setup:
    """A shared repo: base commit, main moving on top of it, and a lane commit rebased onto the new main."""

    def __init__(self, ops, tmp_path, lane_files, main_files, lane_extra_main=None):
        self.ops = ops
        self.wt = tmp_path / "wt"
        base_files = {"tools/delivery/checks.yaml": CHECKS_YAML, "a.txt": "a\n", "ui2/MODULE_MAP.yaml": (ROOT / "ui2/MODULE_MAP.yaml").read_text()}
        ops.git_repo(self.wt, base_files)
        self.base = ops.git(self.wt, "rev-parse", "HEAD")
        for rel, body in main_files.items():
            self._write(rel, body)
        ops.git(self.wt, "add", "-A")
        ops.git(self.wt, "commit", "-q", "-m", "main moves")
        self.main = ops.git(self.wt, "rev-parse", "HEAD")
        for rel, body in lane_files.items():
            self._write(rel, body)
        ops.git(self.wt, "add", "-A")
        ops.git(self.wt, "commit", "-q", "-m", "lane")
        self.lane_files = sorted(lane_files)
        self.items = tmp_path / "inflight" / "B1"
        self.items.mkdir(parents=True)

    def _write(self, rel, body):
        path = self.wt / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)

    def manifest_sha(self):
        import hashlib
        return hashlib.sha256((self.wt / "tools/delivery/checks.yaml").read_bytes()).hexdigest()

    def item(self, name, files=None, **overrides):
        files = self.lane_files if files is None else files
        report = self.items.parent / f"harness-{name}.json"
        data = {"schema": REPORT_SCHEMA, "exit_code": 0, "result": "PASS", "tree_id": "0" * 40, "base_sha": self.base,
                "tested_commit": "f" * 40, "manifest_sha256": self.manifest_sha(), "complete": True, "profile": "lane",
                "changed_files": files, "changed_paths": len(files), "checks": []}
        data.update(overrides)
        report.write_text(json.dumps(data))
        (self.items / f"{name}.ship").write_text(f"branch=lane/q-{name}\nname={name}\nharness=PASS\nharness_report={report}\n")
        return report

    def decide(self, main_ref="default"):
        ref = self.main if main_ref == "default" else main_ref
        r = self.ops.bash(f'python3 "{OPS / "pretest_reuse.py"}" --worktree "{self.wt}" --items "{self.items}"'
                          + (f' --main-ref "{ref}"' if ref else ""))
        return r.returncode, r.stdout.strip()


def test_main_moved_without_touching_the_lane_reuses_the_report(ops, tmp_path):
    s = Setup(ops, tmp_path, {"ui2/frontend/src/screens/PolicyScreen.tsx": "p\n"}, {"docs/design/X.md": "d\n", "tools/x.py": "x\n"})
    report = s.item("lane-a")
    rc, why = s.decide()
    assert rc == 0 and "lane-a" in why and str(report) in why and "pretest is a smoke" in why


def test_the_tested_commit_tree_equal_to_the_shipped_tree_reuses_the_report(ops, tmp_path):
    s = Setup(ops, tmp_path, {"a.txt": "lane\n"}, {"a.txt": "main\n"})   # overlapping files, but the tested tree is the shipped one
    s.item("lane-a", tested_commit=ops.git(s.wt, "rev-parse", "HEAD"))
    assert s.decide()[0] == 0
    assert s.decide(main_ref="")[0] == 0               # no main ref needed for the tested tree


def test_overlap_with_main_runs_the_pretest(ops, tmp_path):
    s = Setup(ops, tmp_path, {"tools/x.py": "lane\n"}, {"tools/x.py": "main\n"})
    s.item("lane-a")
    rc, why = s.decide()
    assert rc == 1 and "also changed" in why


@pytest.mark.parametrize("moved", [
    "ui2/service/src/main/resources/db/migration/V1__x.sql", "ui2/worker-core/build.gradle.kts", "build.gradle",
    "settings.gradle.kts", "ui2/frontend/package.json", "ui2/frontend/package-lock.json", "ui2/platform-core/src/A.java",
    "ui2/gradle.lockfile", "ui2/newmodule/src/A.java", "ui2/frontend/src/lib/shared.ts",
])
def test_a_shared_or_build_path_on_main_runs_the_pretest(ops, tmp_path, moved):
    s = Setup(ops, tmp_path, {"tools/lane.py": "lane\n"}, {moved: "m\n"})
    s.item("lane-a")
    rc, why = s.decide()
    assert rc == 1 and "shared or build path" in why


def test_main_paths_outside_ui2_that_are_not_build_files_do_not_block(ops, tmp_path):
    s = Setup(ops, tmp_path, {"tools/lane.py": "lane\n"}, {"deploy/x.yaml": "m\n", "scripts/y.py": "y\n", "ui2/service/src/main/java/A.java": "a\n"})
    s.item("lane-a")
    assert s.decide()[0] == 0


@pytest.mark.parametrize("change", [
    {"exit_code": 10}, {"complete": False}, {"profile": "smoke"}, {"schema": "other/1"}, {"manifest_sha256": "f" * 64},
    {"changed_paths": 9}, {"changed_files": []}, {"base_sha": "nope"}, {"base_sha": "1" * 40},
])
def test_anything_short_of_a_complete_untruncated_pass_runs_the_pretest(ops, tmp_path, change):
    s = Setup(ops, tmp_path, {"tools/lane.py": "lane\n"}, {"docs/x.md": "d\n"})
    s.item("lane-a", **change)
    assert s.decide()[0] == 1


def test_a_quick_report_covers_the_pretest(ops, tmp_path):
    """Every lane runs `--profile quick`; its test set is the pretest's own (pretest_scope.gate_list)."""
    s = Setup(ops, tmp_path, {"tools/lane.py": "lane\n"}, {"docs/x.md": "d\n"})
    s.item("lane-a", profile="quick")
    assert s.decide()[0] == 0
    s.item("lane-a", profile="quick", tree_id=ops.git(s.wt, "rev-parse", "HEAD^{tree}"))
    assert s.decide()[0] == 0


HELD_CHECKS = [{"id": "java_scoped", "status": "pass"}, {"id": "test_integrity", "status": "warn"},
               {"id": "guarded_paths", "status": "held"}]


def _held(s, name="lane-a", approved=True, **overrides):
    data = {"exit_code": 20, "result": "HELD_FOR_PO", "complete": False, "profile": "quick", "checks": HELD_CHECKS}
    data.update(overrides)
    report = s.item(name, **data)
    (s.items / f"{name}.ship").write_text(f"branch=lane/q-{name}\nname={name}\nharness=HELD\nharness_report={report}\n"
                                          + ("allow_paths=1\n" if approved else ""))


def test_a_report_held_only_for_approved_paths_is_reused_like_a_pass(ops, tmp_path):
    s = Setup(ops, tmp_path, {"tools/lane.py": "lane\n"}, {"docs/x.md": "d\n"})
    _held(s)
    assert s.decide()[0] == 0
    _held(s, tree_id=ops.git(s.wt, "rev-parse", "HEAD^{tree}"))
    assert s.decide(main_ref="")[0] == 0


@pytest.mark.parametrize("change", [
    {"approved": False}, {"checks": []}, {"checks": HELD_CHECKS[1:2]}, {"profile": "smoke"}, {"manifest_sha256": "f" * 64},
    {"checks": HELD_CHECKS + [{"id": "frontend_vitest", "status": "fail"}]},
    {"checks": HELD_CHECKS + [{"id": "integration", "status": "skipped", "extra": {"skipped_by_flag": True}}]},
])
def test_a_held_report_with_anything_else_open_runs_the_pretest(ops, tmp_path, change):
    s = Setup(ops, tmp_path, {"tools/lane.py": "lane\n"}, {"docs/x.md": "d\n"})
    _held(s, **change)
    assert s.decide()[0] == 1


def test_a_held_report_runs_the_pretest_when_main_moved_a_shared_path(ops, tmp_path):
    s = Setup(ops, tmp_path, {"tools/lane.py": "lane\n"}, {"build.gradle": "m\n"})
    _held(s)
    rc, why = s.decide()
    assert rc == 1 and "shared or build path" in why


def test_without_a_main_ref_only_the_exact_tree_is_reused(ops, tmp_path):
    s = Setup(ops, tmp_path, {"tools/lane.py": "lane\n"}, {"docs/x.md": "d\n"})
    s.item("lane-a")
    rc, why = s.decide(main_ref="")
    assert rc == 1 and "no main ref" in why


def test_a_batch_reuses_only_when_the_items_are_disjoint_and_not_shared(ops, tmp_path):
    s = Setup(ops, tmp_path, {"tools/a.py": "a\n", "tools/b.py": "b\n"}, {"docs/x.md": "d\n"})
    s.item("lane-a", files=["tools/a.py"])
    s.item("lane-b", files=["tools/b.py"])
    assert s.decide()[0] == 0
    s.item("lane-b", files=["tools/a.py", "tools/b.py"])          # lane-b also changes lane-a's file
    assert s.decide()[0] == 1
    s.item("lane-b", files=["ui2/service/src/main/resources/db/migration/V1__x.sql"])   # a shared change in the other item
    assert s.decide()[0] == 1


def test_shipq3_hands_main_to_the_decision_and_the_smoke_runs_instead_of_jt(ops, tmp_path):
    s = Setup(ops, tmp_path, {"tools/lane.py": "lane\n"}, {"docs/x.md": "d\n"})
    s.item("lane-a")
    jt = ops.fake("jt-fake", 'echo called >> "$NEXUS_JT_CALLED"; echo "java tests 1 failures 0"')
    called, out = ops.tmp / "jt-called", ops.tmp / "pretest.out"
    r = ops.source("shipq3.sh", f'pretest_decide "{s.wt}" "{s.items}" "{s.main}"\npretest_execute "{s.wt}" "" "" "{out}" && echo GREEN',
                   extra_env={"NEXUS_JT": str(jt), "NEXUS_JT_CALLED": str(called), "NEXUS_PRETEST_SMOKE": "echo smoke-ran"})
    assert r.stdout.startswith("PRETEST reused harness report: harness report(s)") and "GREEN" in r.stdout
    assert not called.exists() and "smoke-ok" in out.read_text()
    assert re.search(r"pretest_decide \$W \"\$ITEMS\" \$M", (OPS / "shipq3.sh").read_text())
