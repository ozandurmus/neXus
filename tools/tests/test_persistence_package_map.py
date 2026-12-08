"""Module independence phase 2, step 4a: every package under ui2/persistence/src/main has its own rule in
ui2/MODULE_MAP.yaml (no package falls to the shared catch-all by accident), the catch-all stays fail-closed for a new
package, and the failover classes live in the failover package, not the root package. Local, no cluster."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import pretest_scope as ps  # noqa: E402

MAP = ps.load_module_map(ROOT)
MAIN = ROOT / "ui2/persistence/src/main/java/com/securityexpert/nexus/ui2/persistence"
BASE = "ui2/persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/"
CATCH_ALL = "ui2/persistence/"


def _package_dirs():
    return sorted({p.parent.relative_to(MAIN).as_posix() for p in MAIN.rglob("*.java") if p.parent != MAIN})


def test_every_persistence_package_has_its_own_rule():
    unmapped = [pkg for pkg in _package_dirs() if MAP.rule_for(BASE + pkg + "/Probe.java").prefix == CATCH_ALL]
    assert unmapped == [], "map these persistence packages in ui2/MODULE_MAP.yaml: %s" % unmapped


def test_a_new_persistence_package_stays_shared():
    rule = MAP.rule_for(BASE + "zz_new_package/Anything.java")
    assert rule.prefix == CATCH_ALL and rule.module == "platform-shared" and rule.shared


def test_the_root_package_is_the_shared_core():
    for cls in sorted(p.name for p in MAIN.glob("*.java")):
        rule = MAP.rule_for(BASE + cls)
        assert rule.prefix == CATCH_ALL and rule.shared, cls


def test_the_failover_classes_sit_in_the_failover_package_and_the_root_has_none():
    assert [p.name for p in MAIN.glob("*Failover*.java")] == []
    assert sorted(p.name for p in (MAIN / "failover").glob("*.java")) == [
        "FailoverActorAuthority.java", "JooqCpFailoverRepository.java", "JooqFgtFailoverExecutionSwitch.java",
        "JooqPanConfigSyncRepository.java"]
    assert MAP.rule_for(BASE + "failover/JooqCpFailoverRepository.java").module == "operations"
    assert MAP.rule_for(BASE + "diagnostic/DiagnosticRepository.java").module == "operations"
    # Failover and diagnostics are separate rules (D2), not one operations prefix.
    assert MAP.rule_for(BASE + "failover/X.java").prefix != MAP.rule_for(BASE + "diagnostic/X.java").prefix
