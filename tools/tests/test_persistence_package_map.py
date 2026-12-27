"""Module independence phase 2, steps 4a and 4b: every package under the persistence modules has its own rule in
ui2/MODULE_MAP.yaml (no package falls to a shared catch-all by accident), the catch-alls stay fail-closed for a new package, the
failover classes live in the failover package, and the persistence Gradle graph is a core with one slice per unit (each slice
depends on the core only), so a single-unit persistence change selects that slice's tests and its users, not every module.
Local, no cluster."""
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import pretest_scope as ps  # noqa: E402

MAP = ps.load_module_map(ROOT)
J = "src/main/java/com/securityexpert/nexus/ui2/persistence/"
CORE = "persistence"
# The package -> slice table of step 4b (docs/design/MODULE_INDEPENDENCE_PHASE2_2026_12_07.md section 4, row 4b).
SLICES = {
    "persistence-policy": {"policy", "zonematrix", "changes"},
    "persistence-devices": {"device/switchread", "discovery", "lifecycle", "topology"},
    "persistence-configuration": {"device/configuration"},
    "persistence-failover": {"failover"},
    "persistence-diagnostics": {"diagnostic", "supportbundle", "snmp", "logdetect", "staticroute", "pathvalidation", "rouledger",
                                "accesspath"},
    "persistence-script": {"script"},
    "persistence-platform": {"eventtrigger", "schedule", "advisory", "label", "ipam"},
}
# What the core keeps: the shared packages (shared rules) and the tiny tools packages (mapped to module tools).
CORE_SHARED = {"artefact", "device", "identity", "credential", "evidence", "gates", "https", "rulechange", "jobrecords", "runtime",
               "splunk"}
CORE_TOOLS = {"packetanalysis", "sanitizer", "report"}
# Contract classes kept in the core inside a package whose rest sits in a slice (same package name, two modules).
CORE_KEEPS_FROM_SLICE_PACKAGES = {
    "discovery": {"DiscoveryCandidateRecord.java", "DiscoveryRun.java", "DiscoveryRunRepository.java", "DiscoveryRunState.java",
                  "ManagementEndpointSshTrustRepository.java", "SshHostKeyPolicyStore.java"},
    "device/configuration": {"ConfigurationIndexEntry.java"},
}


def _packages(module: str):
    main = ROOT / "ui2" / module / J.rstrip("/")
    return sorted({p.parent.relative_to(main).as_posix() for p in main.rglob("*.java") if p.parent != main})


def _path(module: str, package: str, name: str = "Probe.java", kind: str = "main") -> str:
    return "ui2/%s/%s%s/%s" % (module, J.replace("/main/", "/%s/" % kind), package, name)


def test_every_persistence_package_has_its_own_rule():
    for module in [CORE, *SLICES]:
        catch_all = "ui2/%s/" % module
        unmapped = [pkg for pkg in _packages(module) if MAP.rule_for(_path(module, pkg)).prefix == catch_all]
        assert unmapped == [], "map these %s packages in ui2/MODULE_MAP.yaml: %s" % (module, unmapped)


def test_a_new_persistence_package_stays_shared_in_the_core_and_in_every_slice():
    for module in [CORE, *SLICES]:
        rule = MAP.rule_for(_path(module, "zz_new_package", "Anything.java"))
        assert rule.prefix == "ui2/%s/" % module and rule.module == "platform-shared" and rule.shared, module


def test_a_build_file_of_the_core_or_a_slice_is_shared():
    for module in [CORE, *SLICES]:
        rule = MAP.rule_for("ui2/%s/build.gradle.kts" % module)
        assert rule.shared and rule.module == "platform-shared", module
        assert ps.scope_for(["ui2/%s/gradle.lockfile" % module], ROOT)["scope"] == "full", module


def test_the_root_package_is_the_shared_core():
    main = ROOT / "ui2" / CORE / J.rstrip("/")
    for cls in sorted(p.name for p in main.glob("*.java")):
        rule = MAP.rule_for("ui2/%s/%s%s" % (CORE, J, cls))
        assert rule.prefix == "ui2/%s/" % CORE and rule.shared, cls


def test_the_packages_sit_in_the_slice_the_table_names_and_the_core_keeps_the_rest():
    for module, expected in SLICES.items():
        assert _packages(module) == sorted(expected), module
    # Nothing but the named packages is in the core: the shared ones, the tools ones and the kept contract packages.
    assert {pkg.split("/")[0] for pkg in _packages(CORE)} == CORE_SHARED | CORE_TOOLS | {"discovery"}
    for pkg, classes in CORE_KEEPS_FROM_SLICE_PACKAGES.items():
        main = ROOT / "ui2" / CORE / J.rstrip("/") / pkg
        assert {p.name for p in main.glob("*.java")} == classes, pkg
        # The core copy of such a package is shared (full suite).
        assert MAP.rule_for(_path(CORE, pkg, sorted(classes)[0])).shared, pkg


def test_each_package_rule_names_the_gradle_module_that_holds_it():
    for module, packages in SLICES.items():
        for pkg in packages:
            rule = MAP.rule_for(_path(module, pkg))
            assert rule.prefix.startswith("ui2/%s/" % module) and rule.prefix != "ui2/%s/" % module, (module, pkg)
            assert rule.prefix == "ui2/%s/%s%s/" % (module, J, pkg), (module, pkg)
    # Module structure step 2 (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 9 row 2): the sanitizer and the reports left
    # tools for their own modules; packet analysis stays in tools.
    owners = {"packetanalysis": "tools", "sanitizer": "sanitizer", "report": "reporting"}
    assert set(owners) == CORE_TOOLS
    for pkg in CORE_TOOLS:
        assert MAP.rule_for(_path(CORE, pkg)).module == owners[pkg], pkg


def test_the_failover_classes_sit_in_the_failover_slice_and_no_other_module_has_any():
    main = ROOT / "ui2" / CORE / J.rstrip("/")
    assert [p.name for p in main.glob("*Failover*.java")] == []
    assert not (main / "failover").exists()
    failover = ROOT / "ui2/persistence-failover" / J.rstrip("/") / "failover"
    assert sorted(p.name for p in failover.glob("*.java")) == [
        "FailoverActorAuthority.java", "JooqCpFailoverRepository.java", "JooqFgtFailoverExecutionSwitch.java",
        "JooqPanConfigSyncRepository.java"]
    assert MAP.rule_for(_path("persistence-failover", "failover", "JooqCpFailoverRepository.java")).module == "operations"
    assert MAP.rule_for(_path("persistence-diagnostics", "diagnostic", "DiagnosticRepository.java")).module == "operations"
    # Failover and diagnostics are separate slices and separate rules (D2), not one operations prefix.
    assert MAP.rule_for(_path("persistence-failover", "failover", "X.java")).prefix != MAP.rule_for(
        _path("persistence-diagnostics", "diagnostic", "X.java")).prefix


# ---- the Gradle graph ----------------------------------------------------------------------------------------------

def test_every_slice_is_a_gradle_module_that_depends_on_the_core_only():
    modules = ps.modules_of(ROOT)
    graph = ps.dependencies(ROOT, modules)
    assert [m for m in modules if m.startswith("persistence-")] == list(SLICES)
    for module in SLICES:
        assert graph[module] == {CORE}, module
    assert not (graph[CORE] & set(SLICES))
    # The shared contract modules and the other worker units do not reach a slice they do not use.
    for module in ("platform-core", "capability-registry", "job-engine", "scheduler", "worker-core", "worker-backup", "worker-compliance"):
        assert not (graph[module] & set(SLICES)), module


# ---- what a single-unit persistence change selects --------------------------------------------------------------------

TASKS_OF_A_SLICE_CHANGE = {
    "persistence-policy": ("policy", ["persistence-policy", "service", "worker-policy", "worker-operations", "app",
                                      "architecture-tests"]),
    "persistence-devices": ("lifecycle", ["persistence-devices", "service", "worker-devices", "worker-operations", "app",
                                          "architecture-tests"]),
    "persistence-configuration": ("device/configuration", ["persistence-configuration", "service", "worker-configuration",
                                                           "worker-devices", "app", "architecture-tests"]),
    "persistence-failover": ("failover", ["persistence-failover", "service", "worker-operations", "app", "architecture-tests"]),
    "persistence-diagnostics": ("supportbundle", ["persistence-diagnostics", "service", "worker-operations", "app",
                                                  "architecture-tests"]),
    "persistence-script": ("script", ["persistence-script", "service", "app", "architecture-tests"]),
    "persistence-platform": ("eventtrigger", ["persistence-platform", "service", "app", "architecture-tests"]),
}


@pytest.mark.parametrize("module", list(TASKS_OF_A_SLICE_CHANGE))
def test_a_single_unit_persistence_change_selects_its_slice_and_its_users_only(module):
    package, expected = TASKS_OF_A_SLICE_CHANGE[module]
    scope = ps.scope_for([_path(module, package, "Synthetic.java")], ROOT)
    assert scope["scope"] == "scoped", scope["why"]
    assert scope["gradle_tasks"] == [":%s:test" % name for name in expected]
    assert ":persistence:test" not in scope["gradle_tasks"] and ":worker-core:test" not in scope["gradle_tasks"]
    assert ":job-engine:test" not in scope["gradle_tasks"]


def test_a_slice_test_change_selects_the_same_tasks_as_a_main_change():
    path = _path("persistence-policy", "zonematrix", "SyntheticTest.java", kind="test")
    assert ps.scope_for([path], ROOT)["gradle_tasks"] == ps.scope_for([_path("persistence-policy", "zonematrix")], ROOT)["gradle_tasks"]


def test_a_change_in_the_core_still_runs_the_full_suite():
    assert ps.scope_for([_path(CORE, "device", "JooqDeviceRepository.java")], ROOT)["scope"] == "full"
    assert ps.scope_for([_path(CORE, "discovery", "DiscoveryRunRepository.java")], ROOT)["scope"] == "full"
    assert ps.scope_for(["ui2/%s/src/main/java/com/securityexpert/nexus/ui2/persistence/TransactionBoundary.java" % CORE],
                        ROOT)["scope"] == "full"


def test_a_slice_change_rolls_the_units_deploy_targets_and_the_service():
    # The deploy targets follow the map's rules, wherever the package sits: the service reads every table.
    for module, (package, _expected) in TASKS_OF_A_SLICE_CHANGE.items():
        path = _path(module, package, "Synthetic.java")
        rule = MAP.rule_for(path)
        assert "service" in MAP.deploy_targets_of(path, rule), module
