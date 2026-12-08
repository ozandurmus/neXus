from pathlib import Path

from tools.delivery.ci_regression_scope import DISCOVERY_PREFIXES, INVENTORY_PREFIXES, LDAP_PREFIXES, PRIVACY_PREFIXES, SHELL_PREFIXES, TOOLING_FILES, classify


def test_approved_ldap_delivery_is_targeted():
    assert classify([
        "ui2/ldap-adapter/src/main/java/Example.java",
        "ui2/platform-core/src/main/java/Example.java",
        "ui2/persistence/src/test/java/ExampleTest.java",
        "ui2/service/src/main/resources/db/migration/V25__directory_principal_bindings.sql",
        "ui2/frontend/tests/ProjectPlanPanel.test.tsx",
        "ui2/frontend/src/auth/LoginScreen.tsx",
        "ui2/frontend/tests/LoginScreen.test.tsx",
        "ui2/frontend/tests/fixtures/project-plan-provenance.json",
        ".github/workflows/validation.yml",
    ]) == "ldap"


def test_delivery_files_select_full_tooling_regression():
    assert classify(["tools/delivery/ci_regression_scope.py", "tools/tests/test_ci_regression_scope.py"]) == "full"


def test_every_component_prefix_matches_the_working_tree():
    root = Path(__file__).resolve().parents[2]
    paths = {path.relative_to(root).as_posix() for path in root.glob("ui2/**/*")}
    for prefix in (*LDAP_PREFIXES, *DISCOVERY_PREFIXES, *INVENTORY_PREFIXES, *PRIVACY_PREFIXES, *SHELL_PREFIXES):
        assert any(path.startswith(prefix) for path in paths), prefix


def test_discovery_inventory_and_privacy_are_separate_components():
    assert classify(["ui2/worker-devices/src/main/java/com/securityexpert/nexus/ui2/worker/discovery/cp/MgmtCliEnumerationAdapter.java"]) == "discovery"
    assert classify(["ui2/persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/device/JooqDeviceRepository.java"]) == "inventory"
    assert classify(["ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/privacy/TopologyNamePseudonymizer.java"]) == "privacy"
    assert classify([
        "ui2/worker-devices/src/main/java/com/securityexpert/nexus/ui2/worker/discovery/cp/MgmtCliEnumerationAdapter.java",
        "ui2/frontend/src/product-modules/inventory/InventoryScreen.tsx",
    ]) == "discovery+inventory"


def test_pr_434_paths_do_not_block():
    assert classify([
        "ui2/frontend/src/app-shell/admin/DeviceRegistryPanel.tsx",
        "ui2/frontend/src/product-modules/inventory/InventoryPanels.tsx",
        "ui2/frontend/src/product-modules/inventory/InventoryScreen.tsx",
        "ui2/frontend/src/shared-domain/deviceCopy.ts",
        "ui2/frontend/tests/AdministrationScreen.test.tsx",
        "ui2/persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/device/JooqDeviceRepository.java",
        "ui2/persistence/src/test/java/com/securityexpert/nexus/ui2/persistence/device/JooqDeviceRepositoryTest.java",
        "ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/privacy/TopologyNamePseudonymizer.java",
        "ui2/service/src/test/java/com/securityexpert/nexus/ui2/service/privacy/PrivacyMaskingResponseBodyAdviceTest.java",
        "ui2/service/src/test/java/com/securityexpert/nexus/ui2/service/privacy/TopologyNamePseudonymizerTest.java",
    ]) == "inventory+privacy"


def test_frontend_shell_paths_do_not_block():
    assert classify([
        "ui2/frontend/src/app-shell/NavigationRail.tsx",
        "ui2/frontend/tests/App.test.tsx",
    ]) == "shell"
    assert classify([
        "ui2/frontend/src/product-modules/inventory/InventoryScreen.tsx",
        "ui2/frontend/src/app-shell/NavigationRail.tsx",
    ]) == "inventory+shell"


def test_every_frontend_source_and_test_path_is_mapped_once():
    root = Path(__file__).resolve().parents[2]
    paths = [path.relative_to(root).as_posix() for path in root.glob("ui2/frontend/src/**/*") if path.is_file()]
    paths += [path.relative_to(root).as_posix() for path in root.glob("ui2/frontend/tests/**/*") if path.is_file()]
    for path in paths:
        classification = classify([path])
        assert classification != "blocked", path
        assert "+" not in classification, path
    assert classify(["ui2/frontend/src/new/OrdinaryPanel.tsx"]) == "shell"


def test_unmapped_persistence_path_is_blocked():
    assert classify(["ui2/persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/OtherRepository.java"]) == "full"


def test_docs_only_skips_full_regression():
    assert classify(["docs/design/record.md", "README.md"]) == "skip"


def test_major_changes_require_full_regression():
    assert classify(["ui2/build.gradle.kts"]) == "full"


def test_unknown_or_empty_scope_is_blocked():
    assert classify(["unmapped/file.txt"]) == "full"
    assert classify([]) == "blocked"


def test_migration_roots_never_skip_live_gates():
    for path in ("history/README.md", "history/application/main.py", "tools/privacy/check.py", "tools/README.md", "pytest.ini", "AGENTS.md", "tools/tests/test_dev0_4_repository_privacy_gate.py"):
        assert classify([path]) == "full"
        assert classify([path, "unmapped/file.txt"]) == "full"
    assert classify(["history/main.py", "tools/delivery/run.py", "README.md"]) == "full"
    for path in TOOLING_FILES:
        assert classify([path]) == "full"
        assert classify([path, "unmapped/file.txt"]) == "full"


def test_design_session_with_backlog_and_consult_script_does_not_block():
    # 2026-11-03: PR 700 (docs, project queue files, a consultation wrapper) was blocked as unmapped.
    paths = ["docs/design/PATH_ANALYSIS_DESIGN.md", "project/QUEUE.md", "project/backlog.json", "scripts/consult_fable_design.py"]
    assert classify(paths) == "full"
    assert classify(["project/backlog.json", "project/QUEUE.md"]) != "blocked"
    assert classify(["scripts/unknown_new_script.py"]) == "full"
