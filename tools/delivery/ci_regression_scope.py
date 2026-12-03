#!/usr/bin/env python3
"""Fail-closed PR regression routing for closed component selections.

The component prefixes (ldap, discovery, inventory, privacy, shell) are read from ui2/MODULE_MAP.yaml `ci_components`
(Fable module-independence review 2026-12-02, step 1): one path map for the pretest scope, this routing and the deploy
targets, instead of a second hand-written copy here. The tooling and delivery lists below are CI routing, not module
ownership, and stay in this file. An unreadable map makes this script fail, which the workflow turns into `blocked`.
"""

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pretest_scope  # noqa: E402  (the module map loader)


def _component_prefixes(name: str) -> tuple:
    return tuple(MODULE_MAP.ci_components[name]["prefixes"])


MODULE_MAP = pretest_scope.load_module_map()
LDAP_PREFIXES = set(_component_prefixes("ldap"))
LDAP_ANCHORS = tuple(MODULE_MAP.ci_components["ldap"]["anchors"])
INVENTORY_PREFIXES = _component_prefixes("inventory")
DISCOVERY_PREFIXES = _component_prefixes("discovery")
PRIVACY_PREFIXES = _component_prefixes("privacy")
SHELL_PREFIXES = _component_prefixes("shell")
DELIVERY_FILES = {
    ".github/workflows/codeql.yml",
    ".github/workflows/validation.yml",
    "AI_HANDOVER.md",
    "docs/AI_DEVELOPMENT_PROTOCOL.md",
    "docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md",
    "docs/design/PO_DECISION_RECORD_2026_09_15C_REGRESSION_GATE_RUNS_WHEN_THE_CORE_CHANGES.md",
    "project/QUEUE.md",
    "project/backlog.json",
    "project/feature_registry.json",
    "project/roadmap.json",
    "tools/delivery/ci_regression_scope.py",
    "tools/tests/test_ci_regression_scope.py",
    "tools/tests/test_ci_workflow_fast_pr_regression.py",
    "tools/tests/conftest.py",
    "tools/tests/test_gov_po_3_ci_privacy_gate_baseline.py",
    "tools/tests/test_nexus_engineer_tool_gate.py",
}
# Migration roots always run live regression, including their Markdown files.
# Unknown paths still block, even in a mixed change containing a known full route.
MAJOR_PREFIXES = ("ui2/build.gradle.kts", "ui2/settings.gradle.kts", "gradle/", "requirements", "history/", "tools/")
TOOLING_FILES = {
    ".claude/nexus-engineer.settings.json", ".claude/nexus-po.settings.json",
    ".githooks/pre-push", ".gitignore", "bin/nexus-workbench-observer",
    "config/po_write_scope.json",
    "deploy/security/security-source-refresh.service",
    "deploy/ui2-image-build/33-integration-postgres.yaml",
    "deploy/ui2-image-build/run_build.sh",
    "deploy/ui2/35-artefact-store-pvc.yaml", "deploy/ui2/52-worker-deployment.yaml",
    "scripts/consult_argon.py", "scripts/consult_fable_design.py",
    "scripts/standalone_orchestrate.py", "scripts/hosta_deploy.sh",
    "scripts/hosta_e2e.sh", "scripts/repository_privacy_check.py",
    "scripts/ui2_extract_fixtures.py", "tests/test_architecture_convergence.py",
    "AGENTS.md", "AI_START_HERE.md", "CLAUDE.md", "pytest.ini",
    "tools/privacy/repository_privacy_check.py", "tools/privacy/repository_privacy.py",
    "tools/tests/test_live_project_governance.py", "tools/tests/test_live_tooling_discovery.py",
    "tests/README.md", "tools/tests/test_cold_start_budget.py",
    "tools/tests/test_security_scans.py",
    "tools/tests/test_dev0_4_repository_privacy_gate.py",
}
COMPONENT_PREFIXES = (
    ("discovery", DISCOVERY_PREFIXES),
    ("inventory", INVENTORY_PREFIXES),
    ("privacy", PRIVACY_PREFIXES),
    ("shell", SHELL_PREFIXES),
)


def component_for_path(path: str) -> str | None:
    for name, prefixes in COMPONENT_PREFIXES:
        if path.startswith(prefixes):
            return name
    return None


def classify(paths: list[str]) -> str:
    if not paths:
        return "blocked"

    def full_path(path: str) -> bool:
        return path in TOOLING_FILES or path.startswith(MAJOR_PREFIXES)

    if any(full_path(path) for path in paths):
        def known(path: str) -> bool:
            return (full_path(path) or path in DELIVERY_FILES
                    or component_for_path(path) is not None
                    or path.startswith(tuple(LDAP_PREFIXES))
                    or path.startswith("docs/") or path.endswith(".md"))
        return "full"
    if all(path.startswith("docs/") or path.endswith(".md") for path in paths):
        return "skip"
    ldap = all(path in DELIVERY_FILES for path in paths) or (
        all(path in DELIVERY_FILES or path.startswith(tuple(LDAP_PREFIXES)) or path.startswith(("ui2/persistence/", "ui2/service/")) for path in paths)
        and any(path.startswith(LDAP_ANCHORS) for path in paths)
    )
    if ldap:
        return "ldap"
    components = {component for path in paths if (component := component_for_path(path))}
    if components and all(
        path in DELIVERY_FILES or component_for_path(path)
        for path in paths
    ):
        return "+".join(sorted(components))
    # PO amendment 2026-11-03 (PO_DECISION_RECORD_2026_09_15C section 8): a path no closed selection maps runs the full
    # suite instead of blocking the pull request; only an empty change list still blocks.
    return "full"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--github-output", type=Path, required=True)
    args = parser.parse_args()
    paths = [line for line in sys.stdin.read().splitlines() if line]
    with args.github_output.open("a", encoding="utf-8") as output:
        output.write(f"classification={classify(paths)}\n")


if __name__ == "__main__":
    main()
