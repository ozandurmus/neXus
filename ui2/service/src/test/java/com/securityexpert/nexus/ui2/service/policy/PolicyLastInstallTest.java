package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.VirtualSystemPolicyInstall;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.VirtualSystemLookup;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** The last install of a package, from the monitoring rows of its firewalls. Synthetic values only. */
class PolicyLastInstallTest {

    private static final Instant CHANGED = Instant.parse("2026-12-01T08:00:00Z");
    private static final Instant INSTALLED = Instant.parse("2026-12-02T08:00:00Z");

    private static Map<String, Object> row(String vendor, String state, Instant at, String reported, String reason) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("package_id", "pkg-a");
        row.put("vendor", vendor);
        row.put("hostname", "FW-TANGO-04");
        row.put("package_name", "Policy-A");
        row.put("policy_name", reported);
        row.put("state", state);
        row.put("installed_at", at == null ? null : at.toString());
        row.put("reason", reason);
        return row;
    }

    private static Map<String, Object> cp(String state, Instant at, String reported) {
        return row("check_point", state, at, reported, "synthetic");
    }

    private static Map<String, Object> pan(String state, Instant at, String reported) {
        return row("palo_alto", state, at, reported, "synthetic");
    }

    @Test
    void everyFirewallConfirmsWithinAnHour() {
        var install = PolicyLastInstall.derive(List.of(cp("INSTALLED", INSTALLED, "Policy-A"),
                cp("OUT_OF_DATE", INSTALLED.plusSeconds(3600), "Policy-A")));
        assertEquals(INSTALLED.plusSeconds(3600), install.lastInstall());
        assertEquals("POLICY_INSTALL", install.basis());
        assertTrue(install.crossChecked());
        assertNull(install.warning());
        assertEquals(2, install.gateways().size());
    }

    @Test
    void differingTimesAreNotCrossChecked() {
        var install = PolicyLastInstall.derive(List.of(cp("INSTALLED", INSTALLED, "Policy-A"),
                cp("INSTALLED", INSTALLED.plusSeconds(3601), "Policy-A")));
        assertEquals(INSTALLED.plusSeconds(3601), install.lastInstall());
        assertFalse(install.crossChecked());
        assertEquals("The install times of the firewalls differ by more than 60 minutes.", install.warning());
    }

    @Test
    void aFirewallThatRunsAnotherPackageNeverLendsItsTime() {
        var one = PolicyLastInstall.derive(List.of(cp("INSTALLED", INSTALLED, "Policy-A"),
                cp("NOT_INSTALLED", INSTALLED.plusSeconds(86400), "Policy-B")));
        assertEquals(INSTALLED, one.lastInstall());
        assertFalse(one.crossChecked());
        assertEquals("1 of 2 firewalls run another package and do not confirm this time.", one.warning());

        var all = PolicyLastInstall.derive(List.of(cp("NOT_INSTALLED", INSTALLED, "Policy-B")));
        assertNull(all.lastInstall());
        assertNull(all.basis());
        assertFalse(all.crossChecked());
        assertEquals("The firewalls run another package, so no install time is known.", all.warning());
    }

    @Test
    void noRowNoReadAndAFirewallWithoutAReadGiveAWarning() {
        var none = PolicyLastInstall.derive(List.of());
        assertNull(none.lastInstall());
        assertFalse(none.crossChecked());
        assertEquals("No install time is known for this package.", none.warning());

        var partly = PolicyLastInstall.derive(List.of(cp("INSTALLED", INSTALLED, "Policy-A"), cp("UNKNOWN", null, null)));
        assertEquals(INSTALLED, partly.lastInstall());
        assertEquals("1 of 2 firewalls do not confirm this time.", partly.warning());

        // Without the gateway's own word for the package its time is not this package's.
        for (String reported : new String[] {null, "", "  "}) {
            assertNull(PolicyLastInstall.derive(List.of(cp("UNKNOWN", INSTALLED, reported))).lastInstall());
        }
    }

    @Test
    void aGatewayThatNamesThePackageConfirmsWhenThePackageChangeTimeIsUnknown() {
        var install = PolicyLastInstall.derive(List.of(cp("UNKNOWN", INSTALLED, " Policy-A ")));
        assertEquals(INSTALLED, install.lastInstall());
        assertTrue(install.crossChecked());
        assertNull(install.warning());
    }

    @Test
    void paloAltoTakesTheLastCommitAndAnUnjudgedTimeOnlyWithoutACrossCheck() {
        var confirmed = PolicyLastInstall.derive(List.of(pan("INSTALLED", INSTALLED, "Policy-A")));
        assertEquals("LAST_COMMIT", confirmed.basis());
        assertTrue(confirmed.crossChecked());

        var unjudged = PolicyLastInstall.derive(List.of(pan("UNKNOWN", INSTALLED, "Policy-A")));
        assertEquals(INSTALLED, unjudged.lastInstall());
        assertEquals("LAST_COMMIT", unjudged.basis());
        assertFalse(unjudged.crossChecked());
        assertEquals("1 of 1 firewalls do not confirm this time.", unjudged.warning());
    }

    @Test
    void aVirtualSystemWithoutAValueNeitherShowsNorUsesATime() {
        for (String reason : new String[] {
                PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_NOT_TIED,
                PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_NOT_READ,
                PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_NOT_READ + " on 1 of 2 members",
                PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_MEMBERS_DIFFER,
                PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_READ_FAILED + "the read timed out"}) {
            var install = PolicyLastInstall.derive(List.of(row("check_point", "UNKNOWN", INSTALLED, "Policy-B", reason)));
            assertNull(install.lastInstall(), reason);
            assertNull(install.gateways().get(0).installedAt(), reason);
            assertEquals("A virtual system's own install time is not known.", install.warning(), reason);
        }
    }

    @Test
    void aVirtualSystemGivesTheInstallTimeOfItsOwnRead() {
        var member = new DeviceSummaryRecord("m1", "gateway", "check_point", DeviceEnrollmentState.ENROLLED,
                Optional.of("FW-TANGO-04"), Optional.empty(), Optional.empty(), Optional.empty(), Optional.of("CLS-ROMEO-01"),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        var lookup = new VirtualSystemLookup(List.of(member), id -> Optional.of(new InventoryRun("run-m1", id, "job-m1",
                INSTALLED, 0, List.of(), List.of(), Optional.of("VS-ECHO (VSID 2)"))));
        var read = new VirtualSystemPolicyInstall("2", Optional.of("Policy-A"), Optional.of("synthetic"),
                Optional.of(INSTALLED), Optional.empty(), Optional.of(INSTALLED));
        var snapshot = new PolicySnapshot.Metadata("pkg-a", "mgr", "Manager-A", "CP", "dom", "Domain-A", "Policy-A",
                INSTALLED.toString(), "artefact-a",
                List.of(new PolicySnapshot.Target("target-a", "VS-ECHO", "", "INSTALLED")));
        var monitoring = new PolicyInstallMonitoringService(
                () -> new PolicyInstallMonitoringService.StoredEvidence(List.of(snapshot), Map.of(),
                        Map.of("pkg-a", CHANGED), Map.of(), List.of(), List.of(),
                        new PolicyInstallMonitoringService.VirtualSystems(lookup, Set.of("m1"), Map.of("m1", List.of(read)))),
                new TopologyNamePseudonymizer(new byte[32]));
        monitoring.setPolicyInstallRepository(DevicePolicyInstallRepository.NONE);

        var install = new PolicyLastInstall(monitoring).of(Set.of("pkg-a")).get("pkg-a");
        assertEquals(INSTALLED, install.lastInstall());
        assertTrue(install.crossChecked());
        assertNull(install.warning());
    }

    @Test
    void lastInstallReadsTheRowsOfThatPackage() {
        var snapshot = new PolicySnapshot.Metadata("pkg-a", "mgr", "Manager-A", "CP", "dom", "Domain-A", "Policy-A",
                INSTALLED.toString(), "artefact-a",
                List.of(new PolicySnapshot.Target("device-a", "FW-TANGO-04", "", "INSTALLED")));
        var direct = new DevicePolicyInstall("device-a", Optional.of("Policy-A"), Optional.of("synthetic"),
                Optional.of(INSTALLED), "cp_policy_install_cpstat", Optional.of(INSTALLED));
        var monitoring = new PolicyInstallMonitoringService(
                () -> new PolicyInstallMonitoringService.StoredEvidence(List.of(snapshot), Map.of(),
                        Map.of("pkg-a", CHANGED), Map.of("device-a", direct), List.of(), List.of()),
                new TopologyNamePseudonymizer(new byte[32]));
        monitoring.setPolicyInstallRepository(DevicePolicyInstallRepository.NONE);
        var installs = new PolicyLastInstall(monitoring);

        assertEquals(Optional.of(INSTALLED), installs.lastInstall("pkg-a"));
        assertEquals(Optional.empty(), installs.lastInstall("pkg-b"));
        assertTrue(installs.of(Set.of("pkg-a")).get("pkg-a").crossChecked());
    }
}
