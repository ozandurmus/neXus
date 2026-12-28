"""ui2/MODULE_MAP.yaml (Fable module-independence review 2026-12-02, step 1): the reader, the map's consistency with the
Gradle build and the deploy scripts, and what a set of changed paths selects -- modules, pre-ship test tasks, GitHub
components and deploy targets -- including the PO 2026-12-02 safeguards (shared contracts, producer/consumer contracts,
main-green full suite, nightly regression). Local doubles only; no cluster, no GitHub, no host."""
from pathlib import Path
import re
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import pretest_scope as ps  # noqa: E402
import standalone_orchestrate as sa  # noqa: E402
import module_deploy  # noqa: E402
from tools.delivery import ci_regression_scope  # noqa: E402
from tools.tests.test_frontend_fast_path import ship_args, ship_doubles, text  # noqa: E402

MAP = ps.load_module_map(ROOT)
J = "com/securityexpert/nexus/ui2/"
WORKER_POLICY = "ui2/worker-policy/src/main/java/" + J + "worker/policy/CheckPointPolicyRuleParser.java"
WORKER_POLICY_TEST = "ui2/worker-policy/src/test/java/" + J + "worker/policy/CheckPointPolicyRuleParserTest.java"
SERVICE_POLICY = "ui2/service/src/main/java/" + J + "service/policy/PolicyQueryService.java"
PERSISTENCE_POLICY = "ui2/persistence-policy/src/main/java/" + J + "persistence/policy/JooqPolicyRepository.java"
POLICY_UI = "ui2/frontend/src/product-modules/policy/PolicyScreen.tsx"
# Module step 3: the parsed-configuration types moved into worker-core (same package); the map keeps them configuration-owned.
WORKER_CONFIGURATION = "ui2/worker-core/src/main/java/" + J + "worker/configuration/core/ConfigSection.java"
WORKER_BACKUP = "ui2/worker-core/src/main/java/" + J + "worker/backup/BackupResult.java"
WORKER_SCRIPT = "ui2/worker-operations/src/main/java/" + J + "worker/scriptrunner/Ui2ScriptRunnerMain.java"
MIGRATION = "ui2/service/src/main/resources/db/migration/V999__synthetic.sql"
DIGEST = "sha256:" + "d" * 64
DIGEST_PA = "sha256:" + "e" * 64
OLD = "1" * 40
NEW = "2" * 40


# --------------------------------------------------------------------------------------------------------- the reader

def test_the_subset_reader_reads_the_map_exactly_as_a_yaml_library_does():
    yaml = pytest.importorskip("yaml")
    text_ = (ROOT / ps.MODULE_MAP_PATH).read_text(encoding="utf-8")
    assert ps.parse_yaml_subset(text_) == yaml.safe_load(text_)


@pytest.mark.parametrize("document", [
    "a: 1\n\tb: 2\n",                 # tab
    "a: [x, y\n",                     # unterminated flow list
    "a: {k: v\n",                     # unterminated flow mapping
    "a: x # comment\n",               # inline comment
    "a: &anchor x\n",                 # anchor
    "a: 'single'\n",                  # single quotes
    "a: yes\n",                       # ambiguous scalar
    "a: 1\na: 2\n",                   # duplicate key
    "a:\n",                           # key without a value
    "  a: 1\n",                       # indented document
    "a:\n  - x\n    - y\n",           # nested block under a list item
    "a: |\n  text\n",                 # block scalar
])
def test_the_subset_reader_refuses_what_it_does_not_support(document):
    with pytest.raises(ps.ModuleMapError):
        ps.parse_yaml_subset(document)


def test_the_subset_reader_values():
    assert ps.parse_yaml_subset('a: [x, "y z", 3, true]\nb:\n  - {k: v, l: [m]}\nc:\n  d: e\n') == {
        "a": ["x", "y z", 3, True], "b": [{"k": "v", "l": ["m"]}], "c": {"d": "e"}}


def test_an_unreadable_map_fails_closed_everywhere(tmp_path, monkeypatch):
    with pytest.raises(ps.ModuleMapError):
        ps.load_module_map(tmp_path)
    (tmp_path / "ui2").mkdir()
    (tmp_path / "ui2" / "MODULE_MAP.yaml").write_text("version: 2\n")
    with pytest.raises(ps.ModuleMapError):
        ps.load_module_map(tmp_path)

    def broken(repo=ROOT):
        raise ps.ModuleMapError("synthetic")
    monkeypatch.setattr(ps, "load_module_map", broken)
    assert sa.deploy_plan([WORKER_POLICY])["all"]
    assert sa.select_deploy_targets({"all": False, "targets": ("policy",), "why": "x"}, NEW)["all"]
    assert ps.scope_for([WORKER_POLICY], ROOT)["scope"] == "full"


# ------------------------------------------------------------------------------------------- consistency of the map

def test_the_modules_are_the_reviews_list():
    assert list(MAP.modules) == ["policy", "backup", "devices", "configuration", "compliance", "operations", "tools",
                                 "sanitizer", "reporting",
                                 "change", "platform-shared"]
    assert [name for name, attrs in MAP.modules.items() if attrs["shared"]] == ["platform-shared"]
    assert all(attrs["ui_bundle"] for attrs in MAP.modules.values())


def test_the_deploy_targets_match_the_deploy_scripts():
    deploy = (ROOT / "tools/delivery/hosta_deploy.sh").read_text()
    default = re.search(r'^TARGETS="([a-z -]+)"$', deploy, re.M).group(1).split()
    assert list(MAP.all_targets) == default == list(sa.ALL_DEPLOY_TARGETS)
    assert set(MAP.all_targets) == set(module_deploy.TARGETS)
    assert MAP.ui_targets == sa.FRONTEND_DEPLOY_TARGETS == ("service",)
    assert set(MAP.fallback_targets) == {"policy", "backup"} <= set(module_deploy.DEDICATED)
    assert MAP.modules["platform-shared"]["deploy_targets"] == list(MAP.all_targets)


def test_every_prefix_names_something_in_the_working_tree():
    tracked = subprocess.run(["git", "ls-files", "ui2"], cwd=str(ROOT), capture_output=True, text=True,
                             check=True).stdout.splitlines()
    by_entry: dict[str, bool] = {}
    for rule in MAP.rules:
        # A gradle+package entry expands to src/main and src/test; at least one of the pair must exist.
        key = rule.prefix.replace("/src/test/java/", "/src/main/java/")
        by_entry[key] = by_entry.get(key, False) or any(path.startswith(rule.prefix) for path in tracked)
    assert [prefix for prefix, found in by_entry.items() if not found] == []
    for name, component in MAP.ci_components.items():
        for prefix in component["prefixes"]:
            assert any(path.startswith(prefix) for path in tracked), (name, prefix)


def test_gradle_tests_are_the_dependents_closure_of_the_subprojects_each_module_covers():
    modules = ps.modules_of(ROOT)
    graph = ps.dependencies(ROOT, modules)
    covered: dict[str, set] = {name: set() for name in MAP.modules}
    for rule in MAP.rules:
        head = rule.prefix.split("/")
        if not rule.shared and head[1] in modules and head[1] not in ps.NOT_IN_PRESHIP:
            covered[rule.module].add(head[1])
    for name, attrs in MAP.modules.items():
        if attrs["shared"] and not covered[name]:
            continue
        closure = ps.dependents_closure(covered[name], graph) - set(ps.NOT_IN_PRESHIP) | set(ps.ALWAYS)
        assert set(attrs["gradle_tests"]) == {":%s:test" % m for m in closure}, name


def test_the_map_lives_under_ui2_and_avoids_the_dir10_words():
    text_ = (ROOT / ps.MODULE_MAP_PATH).read_text(encoding="utf-8").lower()
    for word in ("pyth" + "on", "main." + "py", "conso" + "le/", "_runner" + ".py", "_collector" + ".py"):
        assert word not in text_


# ----------------------------------------------------------------------------------- safeguard a: shared contracts

@pytest.mark.parametrize("path", [
    "ui2/platform-core/src/main/java/" + J + "platform/Job.java",
    "ui2/job-engine/src/main/java/" + J + "jobs/policy/PolicyJobType.java",
    "ui2/capability-registry/src/main/resources/capabilities/gate_registry_fixture.yaml",
    "ui2/persistence/src/main/java/" + J + "persistence/JooqSupport.java",
    "ui2/persistence/src/main/java/" + J + "persistence/artefact/ArtefactStore.java",
    "ui2/persistence/src/main/java/" + J + "persistence/device/JooqDeviceRepository.java",
    "ui2/app/src/main/java/" + J + "worker/Ui2WorkerMain.java",
    "ui2/worker-core/src/main/java/" + J + "worker/transport/ssh/SshSession.java",
    "ui2/worker-core/src/main/java/" + J + "worker/inventory/LifecycleReadShape.java",
    "ui2/scheduler/src/main/java/" + J + "scheduler/Scheduler.java",
    MIGRATION,
    "ui2/service/build.gradle.kts",
    "ui2/worker/gradle.lockfile",
    "ui2/worker-core/gradle.lockfile",
])
def test_a_shared_contract_path_runs_the_full_suite_and_deploys_every_target(path):
    assert ps.scope_for([WORKER_POLICY, path], ROOT)["scope"] == "full"
    plan = sa.deploy_plan([WORKER_POLICY, path])
    assert plan["all"] and "shared path" in plan["why"]


# ui2/integration-tests/ and ui2/architecture-tests/ are no longer unmapped: the map's test_scopes section covers them
# (tools/tests/test_pretest_test_scopes.py).
@pytest.mark.parametrize("path", ["ui2/Containerfile", "ui2/integration-testsx/build.gradle.kts",
                                  "deploy/ui2/52-worker-deployment.yaml",
                                  "ui2/frontend/package.json", "ui2/newmodule/src/A.java"])
def test_an_unmapped_path_runs_the_full_suite_and_deploys_every_target(path):
    assert ps.scope_for([WORKER_POLICY, path], ROOT)["scope"] == "full"
    assert sa.deploy_plan([WORKER_POLICY, path])["all"]


def test_a_module_map_change_runs_the_full_suite_and_adds_no_target():
    # The map is in no image; only the delivery tools, the tests and the frontend check read it.
    assert ps.scope_for([WORKER_POLICY, "ui2/MODULE_MAP.yaml"], ROOT)["scope"] == "full"
    plan = sa.deploy_plan([WORKER_POLICY, "ui2/MODULE_MAP.yaml"])
    assert not plan["all"] and plan["targets"] == ("policy",)
    assert sa.deploy_plan(["ui2/MODULE_MAP.yaml"])["no_runtime"] is True


# ui2/test-support/ is compiled by test source sets only (TestSupportIsTestOnlyFenceTest): it reaches no workload.
TEST_SUPPORT = "ui2/test-support/java/" + J + "testsupport/TestTimeouts.java"


def test_a_test_support_only_change_deploys_no_target():
    plan = sa.deploy_plan([TEST_SUPPORT, "ui2/test-support/README.md"])
    assert not plan["all"] and plan["targets"] == () and plan["no_runtime"] is True


def test_test_support_with_one_service_path_deploys_that_paths_targets_only():
    plan = sa.deploy_plan([TEST_SUPPORT, SERVICE_POLICY])
    assert not plan["all"] and plan["targets"] == ("service",) and plan["no_runtime"] is False


@pytest.mark.parametrize("unknown", ["ui2/newmodule/src/A.java", "ui2/test-supportx/java/A.java"])
def test_test_support_does_not_narrow_an_unknown_path(unknown):
    plan = sa.deploy_plan([TEST_SUPPORT, unknown])
    assert plan["all"] and plan["targets"] == MAP.all_targets


def test_a_test_support_change_still_runs_the_full_suite():
    assert ps.scope_for([TEST_SUPPORT], ROOT)["scope"] == "full"


# ------------------------------------------------------------------------- path sets -> modules, tests, targets

def test_a_policy_only_change_selects_policy_tests_and_rolls_policy_only():
    scope = ps.scope_for([WORKER_POLICY, WORKER_POLICY_TEST], ROOT)
    assert scope["scope"] == "scoped" and scope["map_modules"] == ["policy"]
    # Module step 2: the service no longer depends on the worker, so a policy worker change selects no service suite.
    # Step 3: the worker modules are a star, so it no longer selects the operations module either.
    assert scope["gradle_tasks"] == [":worker-policy:test", ":app:test", ":architecture-tests:test"]
    assert scope["frontend"] is False
    plan = sa.deploy_plan([WORKER_POLICY, WORKER_POLICY_TEST, "docs/design/X.md"])
    assert plan == {"all": False, "targets": ("policy",), "modules": ["policy"], "no_runtime": False,
                    "why": "modules policy reach policy"}


def test_a_ui_or_service_package_change_adds_the_service():
    assert sa.deploy_plan([POLICY_UI])["targets"] == ("service",)
    assert sa.deploy_plan([SERVICE_POLICY])["targets"] == ("service",)
    assert sa.deploy_plan([WORKER_POLICY, POLICY_UI])["targets"] == ("service", "policy")
    scope = ps.scope_for([WORKER_POLICY, POLICY_UI], ROOT)
    assert scope["frontend"] is True and scope["map_modules"] == ["policy"]
    assert ps.scope_for([SERVICE_POLICY], ROOT)["gradle_tasks"] == [":service:test", ":app:test", ":architecture-tests:test"]


def test_persistence_code_rolls_its_module_and_the_service():
    # persistence/policy is also read by the general worker's diagnostic readers (contract: policy, operations).
    assert sa.deploy_plan([PERSISTENCE_POLICY])["targets"] == ("service", "worker", "policy")
    lifecycle = "ui2/persistence-devices/src/main/java/" + J + "persistence/lifecycle/LifecycleRepository.java"
    assert sa.deploy_plan([lifecycle])["targets"] == ("service", "worker")


def test_safeguard_b_a_contract_path_rolls_its_producer_and_consumer_modules():
    # worker/configuration parsers run in the configuration pod, the general worker (inventory) and the compliance pod.
    assert sa.deploy_plan([WORKER_CONFIGURATION])["targets"] == ("worker", "configuration", "compliance")
    assert sa.deploy_plan([WORKER_BACKUP])["targets"] == ("worker", "configuration", "backup")
    discovery = "ui2/persistence-devices/src/main/java/" + J + "persistence/discovery/DiscoveryRepository.java"
    assert sa.deploy_plan([discovery])["targets"] == ("service", "worker", "policy")
    for rule in MAP.rules:
        assert not rule.contract or rule.module in rule.contract


def test_per_rule_targets_script_runner_cli_sanitizer_and_packet_analysis():
    assert sa.deploy_plan([WORKER_SCRIPT])["targets"] == ("script-runner",)
    assert sa.deploy_plan(["ui2/cli/src/main/java/" + J + "cli/PolicyCli.java"])["targets"] == ("service",)
    assert sa.deploy_plan(["ui2/sanitizer/src/main/java/" + J + "sanitizer/Engine.java"])["targets"] == ("service",)
    assert sa.deploy_plan(["ui2/packet-analysis/src/main/java/" + J + "packetanalysis/Pcap.java"])["targets"] == (
        "service", "worker", "packet-analysis")


def test_test_sources_docs_and_baked_project_files():
    # Test-only paths, docs and tooling are no-runtime (PO 2026-12-05); an e2e spec is mapped with no target but is in
    # the e2e runner image, so the plan is marked e2e_only (that image is built, no workload is rolled).
    assert sa.deploy_plan([WORKER_POLICY_TEST, "ui2/frontend/tests/PolicyScreen.test.tsx",
                           "ui2/frontend/e2e/policy.spec.ts", "CURRENT_STATE.md", "project/QUEUE.md"]) == {
        "all": False, "targets": (), "modules": ["platform-shared"], "no_runtime": False,
        "why": "modules platform-shared reach no workload", "e2e_only": True}
    assert sa.deploy_plan(["project/backlog.json", "docs/design/X.md"])["targets"] == ("service",)
    assert sa.deploy_plan(["project/archive/build_history_2026.json"])["targets"] == ("service",)


def test_unusual_or_empty_paths_fail_closed():
    for paths in ([], ["../etc/passwd"], ["/abs"], ["ui2//x"]):
        assert sa.deploy_plan(paths)["all"]
        assert ps.scope_for(paths, ROOT)["scope"] == "full"


def test_a_stale_gradle_tests_declaration_widens_to_the_full_suite(monkeypatch):
    real = ps.load_module_map

    def narrowed(repo=ROOT):
        module_map = real(repo)
        module_map.modules["policy"] = dict(module_map.modules["policy"], gradle_tests=[":worker-policy:test"])
        return module_map
    monkeypatch.setattr(ps, "load_module_map", narrowed)
    scope = ps.scope_for([WORKER_POLICY], ROOT)
    assert scope["scope"] == "full" and ":app:test" in scope["why"]


def test_ci_components_come_from_the_map():
    assert ci_regression_scope.SHELL_PREFIXES == tuple(MAP.ci_components["shell"]["prefixes"])
    assert ci_regression_scope.DISCOVERY_PREFIXES == tuple(MAP.ci_components["discovery"]["prefixes"])
    assert ci_regression_scope.LDAP_ANCHORS == ("ui2/cli/", "ui2/ldap-adapter/", "ui2/platform-core/")
    source = (ROOT / "tools/delivery/ci_regression_scope.py").read_text()
    assert "ui2/worker/src/main/java" not in source and "load_module_map" in source


# --------------------------------------------------------------------------- the fleet: catch-up and fallback

def listing(**overrides):
    rows = {t: (DIGEST, OLD) for t in MAP.all_targets}
    rows["packet-analysis"] = (DIGEST_PA, OLD)
    rows.update({k.replace("_", "-"): v for k, v in overrides.items()})
    lines = ["%s %s %s" % (t, d, c) for t, (d, c) in rows.items()]
    return "\n".join(lines + ["fallback policy f", "fallback backup f", "fallback general f"]) + "\n"


def nothing_since(commit):
    return {"all": False, "targets": (), "modules": [], "why": "no change"}


def test_a_current_fleet_keeps_the_plan():
    assert sa.settle_targets(("policy",), listing(), nothing_since, MAP) == (("policy",), [])


def test_a_workload_behind_on_its_own_paths_is_caught_up():
    behind = lambda commit: sa.deploy_plan([WORKER_CONFIGURATION])  # noqa: E731
    targets, notes = sa.settle_targets(("policy",), listing(), behind, MAP)
    assert targets == ("worker", "configuration", "compliance", "policy")
    assert any(n.startswith("worker: behind since 111111111111") for n in notes)


def test_a_shared_change_never_deployed_rolls_everything():
    targets, _ = sa.settle_targets(("policy",), listing(), lambda c: sa.deploy_plan([MIGRATION]), MAP)
    assert targets == MAP.all_targets


def test_unreadable_images_or_commits_are_rolled():
    targets, notes = sa.settle_targets(("policy",), listing(backup=("-", "-")), nothing_since, MAP)
    assert targets == ("policy", "backup") and "backup: image unreadable" in notes
    # Policy scaled to zero borrows the commit of the same digest; a digest of its own with no pod is unknown.
    other = "sha256:" + "f" * 64
    targets, notes = sa.settle_targets(("service",), listing(compliance=(other, "-")), nothing_since, MAP)
    assert targets == ("service", "compliance") and "compliance: deployed commit unknown" in notes
    targets, _ = sa.settle_targets(("service",), listing(compliance=(DIGEST, "-")), nothing_since, MAP)
    assert targets == ("service",)
    targets, notes = sa.settle_targets(("service",), listing(), lambda c: None, MAP)
    assert targets == MAP.all_targets


def test_one_digest_with_two_commits_deploys_everything():
    assert sa.settle_targets(("policy",), listing(worker=(DIGEST, NEW)), nothing_since, MAP) == (
        None, ["one image digest reports two commits"])


def test_a_policy_or_backup_target_on_the_general_fallback_adds_the_worker():
    on = listing().replace("fallback policy f", "fallback policy t")
    targets, notes = sa.settle_targets(("policy",), on, nothing_since, MAP)
    assert targets == ("worker", "policy") and "general fallback" in notes[-1]
    unknown = listing().replace("fallback backup f\n", "")
    targets, notes = sa.settle_targets(("backup",), unknown, nothing_since, MAP)
    assert targets == ("worker", "backup") and "fallback state unreadable" in notes[-1]


def test_a_workload_with_no_deployment_is_skipped_not_added_as_unreadable(monkeypatch, capsys):
    # 2026-12-05: production has no ui2-script-runner (its broker secrets do not exist); it used to be added every ship
    # as "image unreadable" and its rollback then stopped the whole rollback.
    absent = listing(script_runner=("-", "-")) + "absent script-runner\n"
    assert sa.absent_workloads(absent) == {"script-runner"}
    targets, notes = sa.settle_targets(("policy",), absent, nothing_since, MAP)
    assert targets == ("policy",) and not any("script-runner" in n for n in notes)
    # An unreadable workload (the probe could not tell) is still added, as before.
    targets, notes = sa.settle_targets(("policy",), listing(script_runner=("-", "-")), nothing_since, MAP)
    assert "script-runner" in targets and "script-runner: image unreadable" in notes
    # A change that reaches the workload keeps it in the plan, absent or not.
    assert "script-runner" in sa.settle_targets(("script-runner",), absent, nothing_since, MAP)[0]
    monkeypatch.setattr(sa, "_module_state", lambda: (absent, ""))
    monkeypatch.setattr(sa, "_plan_since", lambda commit, target: nothing_since(commit))
    chosen = sa.select_deploy_targets(sa.deploy_plan([WORKER_POLICY]), NEW)
    assert chosen["targets"] == ("policy",)
    assert "DEPLOY: skip script-runner (no live deployment)" in capsys.readouterr().out.splitlines()


def test_the_probe_names_a_missing_deployment_only_when_kubectl_answered():
    probe = sa.MODULE_STATE_PROBE
    assert 'have=$(kubectl -n ui2 get deploy ui2-$d --ignore-not-found -o name 2>/dev/null) && [ -z "$have" ] && echo "absent $d"' in probe
    assert sa.parse_module_state("absent script-runner\n") == ({}, {})


def test_failed_e2e_specs_keep_only_spec_and_line():
    out = "\n".join(["  ✘  1 [chromium] › e2e/key-views.spec.ts:57:3 › Compliance shows 192.0.2.7 (3.1s)",
                     "  ✘  2 [chromium] › e2e/key-views.spec.ts:57:3 › Compliance shows 192.0.2.7 (retry #1)",
                     "  ✘  3 [chromium] › e2e/screens.spec.ts:113:3 › Estate", "  ✓  4 [chromium] › e2e/a.spec.ts:1:1 › ok",
                     "    Error: expected 198.51.100.4", "2 failed"])
    assert sa.failed_e2e_specs(out) == ["key-views.spec.ts:57", "screens.spec.ts:113"]


def test_the_probe_is_read_only():
    probe = sa.MODULE_STATE_PROBE
    for verb in ("apply", "set", "scale", "delete", "patch", "edit", "rollout", "annotate", "label"):
        assert "kubectl -n ui2 " + verb not in probe
    assert "cat /app/project/deploy_info.json" in probe and "select module, fallback_enabled" in probe
    assert all(t in probe for t in MAP.all_targets)


def test_select_deploy_targets_fails_closed(monkeypatch):
    monkeypatch.setattr(sa, "_module_state", lambda: pytest.fail("no probe for an 'all' plan"))
    assert sa.select_deploy_targets({"all": True, "targets": (), "why": "shared path"}, NEW)["all"]
    monkeypatch.setattr(sa, "_module_state", lambda: (None, "host probe failed"))
    chosen = sa.select_deploy_targets(sa.deploy_plan([WORKER_POLICY]), NEW)
    assert chosen["all"] and chosen["targets"] == MAP.all_targets and "unreadable" in chosen["why"]
    monkeypatch.setattr(sa, "_module_state", lambda: (listing(), ""))
    monkeypatch.setattr(sa, "_plan_since", lambda commit, target: nothing_since(commit))
    assert sa.select_deploy_targets(sa.deploy_plan([WORKER_POLICY]), NEW) == {
        "all": False, "targets": ("policy",), "why": "modules policy reach policy"}
    # A test helper outside e2e is in no image either, but is not the runner's: the service is rolled alone, as before.
    helper_only = sa.select_deploy_targets(sa.deploy_plan(["ui2/frontend/tests/setup.ts"]), NEW)
    assert helper_only["targets"] == ("service",) and "no workload reached" in helper_only["why"]
    # PO 2026-12-05: a change with no runtime path rolls nothing and does not even probe the host.
    monkeypatch.setattr(sa, "_module_state", lambda: pytest.fail("no probe for a no-runtime plan"))
    tests_only = sa.select_deploy_targets(sa.deploy_plan([WORKER_POLICY_TEST]), NEW)
    assert tests_only == {"all": False, "targets": (), "none": True, "why": "no runtime path"}


# --------------------------------------------------------------------------------------------------- the ship

def test_a_policy_only_ship_rolls_policy_only_and_logs_the_targets(monkeypatch, capsys):
    events, deploys = [], []
    ship_doubles(monkeypatch, text(WORKER_POLICY, WORKER_POLICY_TEST), events, deploys=deploys)
    monkeypatch.setattr(sa, "_module_state", lambda: (listing(), ""))
    monkeypatch.setattr(sa, "_plan_since", lambda commit, target: nothing_since(commit))
    assert sa._ship(ship_args()) == 0
    assert deploys == [((None,), {"targets": ("policy",), "packet_analysis_image": False, "script_exec_image": False})]
    out = capsys.readouterr().out
    assert "DEPLOY_TARGETS 1/9 policy | modules policy reach policy" in out.splitlines()
    assert '"deploy_plan": ["policy"]' in out


def test_a_failed_production_e2e_names_the_failed_specs_in_the_ship_log(monkeypatch, capsys):
    events, deploys = [], []
    ship_doubles(monkeypatch, text(WORKER_POLICY, WORKER_POLICY_TEST), events, deploys=deploys)
    monkeypatch.setattr(sa, "_module_state", lambda: (listing(), ""))
    monkeypatch.setattr(sa, "_plan_since", lambda commit, target: nothing_since(commit))
    real = sa.subprocess.run

    def run(args, **kwargs):
        if "tools/e2e/hosta_e2e.sh" in args:
            out = "  ✘  1 [chromium] › e2e/key-views.spec.ts:57:3 › Compliance shows 192.0.2.7\n1 failed\nE2E: FAIL"
            return sa.subprocess.CompletedProcess(args, 1, out, "")
        return real(args, **kwargs)
    monkeypatch.setattr(sa.subprocess, "run", run)
    assert sa._ship(ship_args()) == 1
    out = capsys.readouterr().out.splitlines()
    assert "E2E FAILED TEST: key-views.spec.ts:57" in out and not any("192.0.2.7" in l for l in out if l.startswith("E2E"))


def test_a_shared_ship_rolls_every_target_with_the_unchanged_deploy_call(monkeypatch, capsys):
    events, deploys = [], []
    ship_doubles(monkeypatch, text(MIGRATION), events, deploys=deploys)
    monkeypatch.setattr(sa, "_module_state", lambda: pytest.fail("no probe for a shared change"))
    assert sa._ship(ship_args()) == 0
    assert deploys == [((None,), {})]
    assert any(l.startswith("DEPLOY_TARGETS 9/9 service,worker,") for l in capsys.readouterr().out.splitlines())


def test_a_full_ship_rolls_every_target(monkeypatch, capsys):
    events, deploys = [], []
    ship_doubles(monkeypatch, text(WORKER_POLICY), events, deploys=deploys)
    monkeypatch.setattr(sa, "_module_state", lambda: pytest.fail("no probe for --full"))
    assert sa._ship(ship_args(full=True)) == 0
    assert deploys == [((None,), {})]
    assert "DEPLOY_TARGETS 9/9" in capsys.readouterr().out


def test_the_frontend_fast_path_is_the_ui_case_of_the_rule(monkeypatch, capsys):
    events, deploys = [], []
    ship_doubles(monkeypatch, text(POLICY_UI), events, deploys=deploys)
    assert sa._ship(ship_args()) == 0
    assert deploys == [((None,), {"targets": ("service",), "packet_analysis_image": False})]
    assert "DEPLOY_TARGETS 1/9 service | frontend fast path: modules policy reach service" in capsys.readouterr().out


def test_a_frontend_change_with_a_stale_fleet_takes_the_general_rule(monkeypatch):
    events, deploys = [], []
    ship_doubles(monkeypatch, text(POLICY_UI), events, current=(False, "worker: deployed commit unknown"),
                 deploys=deploys)
    monkeypatch.setattr(sa, "_module_state", lambda: (listing(worker=("-", "-")), ""))
    monkeypatch.setattr(sa, "_plan_since", lambda commit, target: nothing_since(commit))
    assert sa._ship(ship_args()) == 0
    assert deploys == [((None,), {"targets": ("service", "worker"), "packet_analysis_image": False,
                                  "script_exec_image": False})]


def test_the_deploy_builds_each_side_image_only_for_its_target(monkeypatch, tmp_path):
    from tools.tests.test_frontend_fast_path import deploy_doubles
    calls, ssh_calls = [], []
    deploy_doubles(monkeypatch, tmp_path, calls, ssh_calls)
    sa._deploy(None, targets=("script-runner",), packet_analysis_image=False, script_exec_image=True)
    env = calls[0][1]["env"]
    assert env["NEXUS_BUILD_PACKET_ANALYSIS_IMAGE"] == "0" and env.get("NEXUS_BUILD_SCRIPT_EXEC_IMAGE") != "0"
    assert calls[0][0][-2:] == ["--targets", "script-runner"]


def test_configuration_without_the_service_is_never_synced_back_to_the_service_image(monkeypatch, tmp_path, capsys):
    from tools.tests.test_frontend_fast_path import deploy_doubles
    calls, ssh_calls = [], []
    deploy_doubles(monkeypatch, tmp_path, calls, ssh_calls)
    sa._deploy(None, targets=("worker", "configuration", "compliance"), packet_analysis_image=False)
    assert ssh_calls == [] and "no service image sync" in capsys.readouterr().out
    sa._deploy(None, targets=("service", "configuration"), packet_analysis_image=False)
    assert len(ssh_calls) == 1 and "ui2-configuration" in ssh_calls[0][-1]


def test_classify_prints_the_maps_deploy_targets(monkeypatch, capsys):
    import json
    monkeypatch.setattr(sa, "_change_verdict", lambda branch, base="origin/main", merge_base=False:
                        sa.classify_change(text(WORKER_POLICY)))
    assert sa.main(["classify", "--branch", "HEAD"]) == 0
    assert json.loads(capsys.readouterr().out)["deploy_targets"] == ["policy"]


# ----------------------------------------------------------------- measurement and the hosta_deploy.sh header

def test_ship_runner_copies_the_deploy_line_and_daily_metrics_counts_it(tmp_path, monkeypatch):
    runner = (ROOT / "tools/delivery/ops/ship-runner.sh").read_text()
    assert "grep -E '^DEPLOY_TARGETS [0-9]+/[0-9]+ ' \"$L/ship-$ID.log\"" in runner
    assert 'log "DEPLOY batch/$ID: $dl"' in runner
    assert runner.index('log "DEPLOY batch/$ID: $dl"') < runner.index('log "SHIPPED batch/$ID')
    line = "DEPLOY_TARGETS 2/8 service,policy | modules policy reach policy,service"
    assert line[15:] == "2/8 service,policy | modules policy reach policy,service"     # cut -c16-
    import importlib.util
    spec = importlib.util.spec_from_file_location("daily_metrics", ROOT / "tools/delivery/ops/daily-metrics.py")
    metrics = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(metrics)
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "ship-runner.log").write_text(
        "2026-12-02 10:00:00 DEPLOY batch/B1: 1/8 policy | modules policy reach policy\n"
        "2026-12-02 11:00:00 DEPLOY batch/B2: 2/8 service,policy | x\n"
        "2026-12-02 12:00:00 DEPLOY batch/B3: 8/8 service,worker | every target: shared path\n"
        "2026-12-01 12:00:00 DEPLOY batch/B0: 8/8 all | other day\n")
    monkeypatch.setattr(metrics, "L", logs)
    day = metrics.day_metrics("2026-12-02")
    assert day["deploys"] == 3 and day["workloads_median"] == 2


def test_hosta_deploy_header_no_longer_claims_a_global_job_hold():
    text_ = (ROOT / "tools/delivery/hosta_deploy.sh").read_text()
    header = text_.split("set -uo pipefail")[0]
    assert "CLAIMED/EXECUTING" not in header.replace('no global "a job is CLAIMED/EXECUTING" refusal', "")
    assert "Module waiting" in header and "--targets" in header
    assert subprocess.run(["bash", "-n", str(ROOT / "tools/delivery/hosta_deploy.sh")]).returncode == 0


def test_service_resources_reach_every_workload_but_service_code_does_not():
    """Review 2026-12-02: the service boot jar is the jar every role runs, so its resources (application.yml, logback,
    logdetect/systemlog catalogs) roll every target; service Java code stays service-only."""
    for path in ("ui2/service/src/main/resources/application.yml",
                 "ui2/service/src/main/resources/logback-spring.xml",
                 "ui2/service/src/main/resources/db/migration/V999__x.sql"):
        assert sa.deploy_plan([path])["all"], path
    code = sa.deploy_plan(["ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/X.java"])
    assert not code["all"] and code["targets"] == ("service",)


def test_plan_since_deploys_everything_when_the_diff_times_out(monkeypatch):
    def slow(*args, **kwargs):
        raise sa.subprocess.TimeoutExpired(cmd="git diff", timeout=120)
    monkeypatch.setattr(sa.subprocess, "run", slow)
    assert sa._plan_since("a" * 40, "b" * 40) is None


def test_a_change_under_the_worker_aggregate_never_selects_its_own_test_task():
    scope = ps.scope_for(["ui2/worker/build.gradle.kts"], ROOT)
    if scope["scope"] == "scoped":
        assert ":worker:test" not in scope["gradle_tasks"]
    assert ":worker:test" not in ps.scope_for([WORKER_POLICY], ROOT)["gradle_tasks"]


# ------------------------------------------------------------------------- module step 3: the worker star

WORKER_UNITS = ("worker-backup", "worker-compliance", "worker-configuration", "worker-devices", "worker-policy",
                "worker-operations", "worker-change")
WORKER_COMPLIANCE = "ui2/worker-compliance/src/main/java/" + J + "worker/compliance/engine/ComplianceAssertionEngine.java"
WORKER_COMPLIANCE_TEST = "ui2/worker-compliance/src/test/java/" + J + "worker/compliance/ComplianceGuidanceTest.java"


def test_every_worker_unit_depends_on_worker_core_and_on_no_other_worker_unit():
    graph = ps.dependencies(ROOT, ps.modules_of(ROOT))
    for unit in WORKER_UNITS:
        workers = {dep for dep in graph[unit] if dep.startswith("worker")}
        assert workers == {"worker-core"}, (unit, workers)
    assert {dep for dep in graph["worker-core"] if dep.startswith("worker")} == set()


def test_a_compliance_only_evaluator_change_selects_three_gradle_tasks_not_six():
    scope = ps.scope_for([WORKER_COMPLIANCE, WORKER_COMPLIANCE_TEST], ROOT)
    assert scope["scope"] == "scoped" and scope["map_modules"] == ["compliance"]
    assert scope["gradle_tasks"] == [":worker-compliance:test", ":app:test", ":architecture-tests:test"]
    assert scope["frontend"] is False
    assert sa.deploy_plan([WORKER_COMPLIANCE])["targets"] == ("compliance",)


def test_a_moved_parser_in_worker_core_keeps_its_owner_and_rolls_its_consumers():
    # worker/configuration/core moved into worker-core: still the configuration module's, still read by compliance and devices.
    scope = ps.scope_for([WORKER_CONFIGURATION], ROOT)
    assert scope["scope"] == "scoped" and scope["map_modules"] == ["configuration"]
    assert ":worker-compliance:test" in scope["gradle_tasks"] and ":worker-core:test" in scope["gradle_tasks"]
    # The classes of worker-core nobody moved there for one unit stay shared: the full suite.
    shared = "ui2/worker-core/src/main/java/" + J + "worker/inventory/pan/PaloAltoTypeVersionParser.java"
    assert ps.scope_for([shared], ROOT)["scope"] == "full"


# --------------------------------------------- module step 3: advisory narrow scopes (service packages, vitest related)

SERVICE_COMPLIANCE = "ui2/service/src/main/java/" + J + "service/compliance/ComplianceService.java"
SERVICE_PACKAGE_PATH = "ui2/service/src/main/java/" + J + "service/api/AuditLogController.java"
COMPLIANCE_FRONTEND_PATH = "ui2/frontend/src/modules/compliance/api.ts"


def test_a_service_change_in_one_module_package_lists_that_packages_tests_and_the_route_tests():
    scope = ps.scope_for([SERVICE_COMPLIANCE], ROOT)
    assert scope["scope"] == "scoped" and ":service:test" in scope["gradle_tasks"]
    assert scope["service_test_filters"] == ["com.securityexpert.nexus.ui2.service.compliance.*",
                                             "*RouteAuthorizationDecisionTableTest*", "*ModuleRoutesTest*"]


def test_a_service_change_adds_the_packages_of_modules_that_depend_on_it_along_a_known_edge():
    scope = ps.scope_for(["ui2/service/src/main/java/" + J + "service/device/configuration/Synthetic.java"], ROOT)
    filters = scope["service_test_filters"]
    # compliance, devices and tools depend on configuration along KNOWN_EDGES of ServiceModuleVerticalFenceTest.
    for module_package in ("device.configuration", "compliance", "device", "report"):
        assert "com.securityexpert.nexus.ui2.service." + module_package + ".*" in filters, (module_package, filters)


@pytest.mark.parametrize("paths", [
    [SERVICE_PACKAGE_PATH],                                    # a platform package: no narrowing
    [SERVICE_COMPLIANCE, WORKER_POLICY],              # still scoped, but a worker change does not widen the service list
])
def test_the_service_filter_is_absent_for_a_platform_package(paths):
    scope = ps.scope_for(paths, ROOT)
    assert scope["scope"] == "scoped"
    if paths == [SERVICE_PACKAGE_PATH]:
        assert scope["service_test_filters"] is None
    else:
        assert scope["service_test_filters"] is not None


def test_a_persistence_change_keeps_the_whole_service_suite():
    scope = ps.scope_for([PERSISTENCE_POLICY, SERVICE_COMPLIANCE], ROOT)
    assert scope["scope"] == "scoped" and ":service:test" in scope["gradle_tasks"]
    assert scope["service_test_filters"] is None


def test_a_module_api_client_change_scopes_vitest_to_the_files_that_import_it():
    scope = ps.scope_for([COMPLIANCE_FRONTEND_PATH], ROOT)
    assert scope["frontend"] is True and scope["frontend_related"] == [COMPLIANCE_FRONTEND_PATH]
    assert scope["gradle_tasks"] == [":architecture-tests:test"]
    wider = ps.scope_for([COMPLIANCE_FRONTEND_PATH, "ui2/frontend/src/product-modules/inventory/ComplianceScreen.tsx"], ROOT)
    assert wider["frontend"] is True and wider["frontend_related"] is None


def test_a_batch_keeps_the_wide_run_when_one_lane_has_no_narrow_scope():
    lanes = {"a": [SERVICE_COMPLIANCE, COMPLIANCE_FRONTEND_PATH], "b": ["ui2/frontend/src/product-modules/inventory/ComplianceScreen.tsx"]}
    union = ps.scope_for_lanes(lanes, ROOT)
    assert set(union["service_test_filters"]) == set(ps.scope_for([SERVICE_COMPLIANCE], ROOT)["service_test_filters"])
    assert union["frontend_related"] is None
    both = ps.scope_for_lanes({"a": [COMPLIANCE_FRONTEND_PATH], "b": ["ui2/frontend/src/modules/policy/api.ts"]}, ROOT)
    assert both["frontend_related"] == [COMPLIANCE_FRONTEND_PATH, "ui2/frontend/src/modules/policy/api.ts"]
    other = ps.scope_for_lanes({"a": [SERVICE_COMPLIANCE], "b": [SERVICE_PACKAGE_PATH]}, ROOT)
    assert other["service_test_filters"] is None
