package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.VirtualSystemPolicyInstall;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.VirtualSystemLookup;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyInstallMonitoringService.*;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class PolicyInstallMonitoringServiceTest {

    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);

    @Test
    void checkPointOutOfDateIsComputedPerPackageAndOtherPackagePublishDoesNotFlagUnchangedPackage() {
        Instant t10 = Instant.parse("2026-11-17T10:00:00Z");
        Instant t12 = Instant.parse("2026-11-17T12:00:00Z");
        Instant t18 = Instant.parse("2026-11-17T18:00:00Z");
        Instant t22 = Instant.parse("2026-11-17T22:00:00Z");

        // Package A and Package B live in the SAME Check Point MDS domain ("dom-1").
        // Package A was last changed at 10:00 and installed on dev-cp-a at 12:00.
        // Package B was changed/published at 22:00 (advancing the domain's last-published session to 22:00),
        // while dev-cp-b still has the 18:00 install of Package B.
        PolicySnapshot.Metadata pkgA = new PolicySnapshot.Metadata(
                "pkg-a", "mds-1", "MDS-1", "CP", "dom-1", "Domain-One", "Package-Alpha",
                t22.toString(), "art-a", List.of(new PolicySnapshot.Target("dev-cp-a", "gw-alpha", "0", "INSTALLED"))
        );
        PolicySnapshot.Metadata pkgB = new PolicySnapshot.Metadata(
                "pkg-b", "mds-1", "MDS-1", "CP", "dom-1", "Domain-One", "Package-Bravo",
                t22.toString(), "art-b", List.of(new PolicySnapshot.Target("dev-cp-b", "gw-bravo", "0", "INSTALLED"))
        );

        Map<String, Instant> packageLastChanges = Map.of(
                "pkg-a", t10,
                "pkg-b", t22
        );
        Map<String, DevicePolicyInstall> installs = Map.of(
                "dev-cp-a", new DevicePolicyInstall("dev-cp-a", Optional.of("Package-Alpha"), Optional.of("17Nov2026 12:00:00"), Optional.of(t12), "cp_policy_install_cpstat", Optional.of(t22)),
                "dev-cp-b", new DevicePolicyInstall("dev-cp-b", Optional.of("Package-Bravo"), Optional.of("17Nov2026 18:00:00"), Optional.of(t18), "cp_policy_install_cpstat", Optional.of(t22))
        );

        StoredEvidence evidence = new StoredEvidence(
                List.of(pkgA, pkgB),
                Map.of(),
                packageLastChanges,
                installs,
                List.of(),
                List.of()
        );

        PolicyInstallMonitoringService service = new PolicyInstallMonitoringService(() -> evidence, names);
        Map<String, Object> result = service.status(new Request("", "", "", 0), false);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) result.get("rows");
        assertEquals(2, rows.size());

        Map<String, Object> rowA = rows.stream().filter(r -> "pkg-a".equals(r.get("package_id"))).findFirst().orElseThrow();
        Map<String, Object> rowB = rows.stream().filter(r -> "pkg-b".equals(r.get("package_id"))).findFirst().orElseThrow();

        // Package A MUST remain INSTALLED despite Package B publishing later in the same domain.
        assertEquals(PolicyInstallMonitoringService.STATE_INSTALLED, rowA.get("state"));
        // Package B MUST be OUT_OF_DATE because its own last_change_at (22:00) > installed_at (18:00).
        assertEquals(PolicyInstallMonitoringService.STATE_OUT_OF_DATE, rowB.get("state"));
    }

    @Test
    void managementOnlyNeverProducesInstalledForCheckPointOrPanorama() {
        // Check Point: management claims installed=true, but direct gateway cpstat read is missing.
        DerivedStatus cpMgmtOnly = PolicyInstallMonitoringService.deriveCheckPointState(
                "Standard",
                "0",
                Boolean.TRUE,
                null,
                Instant.parse("2026-11-17T10:00:00Z")
        );
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, cpMgmtOnly.state());
        assertEquals(PolicyInstallMonitoringService.REASON_MANAGEMENT_ONLY, cpMgmtOnly.reason());

        // Panorama: device group reports IN_SYNC, but direct firewall commit job timestamp is missing.
        DerivedStatus panMgmtOnly = PolicyInstallMonitoringService.derivePaloAltoState(
                "DG-Core",
                "IN_SYNC",
                true,
                null,
                Instant.parse("2026-11-17T10:00:00Z")
        );
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, panMgmtOnly.state());
        assertEquals(PolicyInstallMonitoringService.REASON_MANAGEMENT_ONLY, panMgmtOnly.reason());

        // Panorama: device group reports IN_SYNC and direct firewall commit timestamp is after DG change -> INSTALLED.
        DevicePolicyInstall panDirect = new DevicePolicyInstall(
                "dev-pan-1",
                Optional.empty(),
                Optional.of("2026/11/17 15:00:00"),
                Optional.of(Instant.parse("2026-11-17T15:00:00Z")),
                "pan_show_jobs_all",
                Optional.of(Instant.parse("2026-11-17T15:05:00Z"))
        );
        DerivedStatus panInstalled = PolicyInstallMonitoringService.derivePaloAltoState(
                "DG-Core",
                "IN_SYNC",
                true,
                panDirect,
                Instant.parse("2026-11-17T12:00:00Z")
        );
        assertEquals(PolicyInstallMonitoringService.STATE_INSTALLED, panInstalled.state());
    }

    @Test
    void checkPointNotInstalledWhenGatewayReportsDifferentOrEmptyPolicyName() {
        Instant t12 = Instant.parse("2026-11-17T12:00:00Z");
        DevicePolicyInstall differentPolicy = new DevicePolicyInstall(
                "dev-cp-1",
                Optional.of("Legacy-Policy"),
                Optional.of("17Nov2026 12:00:00"),
                Optional.of(t12),
                "cp_policy_install_cpstat",
                Optional.of(t12)
        );
        DerivedStatus mismatch = PolicyInstallMonitoringService.deriveCheckPointState(
                "Standard-Policy", "0", Boolean.TRUE, differentPolicy, t12
        );
        assertEquals(PolicyInstallMonitoringService.STATE_NOT_INSTALLED, mismatch.state());

        DevicePolicyInstall emptyPolicy = new DevicePolicyInstall(
                "dev-cp-1",
                Optional.of("-"),
                Optional.empty(),
                Optional.empty(),
                "cp_policy_install_cpstat",
                Optional.of(t12)
        );
        DerivedStatus noneInstalled = PolicyInstallMonitoringService.deriveCheckPointState(
                "Standard-Policy", "0", Boolean.FALSE, emptyPolicy, t12
        );
        assertEquals(PolicyInstallMonitoringService.STATE_NOT_INSTALLED, noneInstalled.state());
    }

    @Test
    void ciscoAsaShowsSavedOrUnsavedFromTheNormalisedRelationNeverInstalled() {
        DerivedStatus saved = PolicyInstallMonitoringService.deriveCiscoAsaState("MATCH", false);
        assertEquals(PolicyInstallMonitoringService.STATE_SAVED, saved.state());
        assertNotEquals(PolicyInstallMonitoringService.STATE_INSTALLED, saved.state());

        DerivedStatus unsaved = PolicyInstallMonitoringService.deriveCiscoAsaState("MISMATCH", false);
        assertEquals(PolicyInstallMonitoringService.STATE_UNSAVED, unsaved.state());

        DerivedStatus matchButChangedSince = PolicyInstallMonitoringService.deriveCiscoAsaState("MATCH", true);
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, matchButChangedSince.state());
        assertTrue(matchButChangedSince.reason().contains("changed after the last backup"));

        DerivedStatus mismatchButChangedSince = PolicyInstallMonitoringService.deriveCiscoAsaState("MISMATCH", true);
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, mismatchButChangedSince.state());

        DerivedStatus notEvaluable = PolicyInstallMonitoringService.deriveCiscoAsaState("NOT_EVALUABLE", false);
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, notEvaluable.state());
        assertTrue(notEvaluable.reason().contains("not possible"));

        for (String none : new String[] {null, "", "  "}) {
            DerivedStatus unmeasured = PolicyInstallMonitoringService.deriveCiscoAsaState(none, false);
            assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, unmeasured.state());
            assertTrue(unmeasured.reason().contains("not measured"));
        }
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN,
                PolicyInstallMonitoringService.deriveCiscoAsaState("SOMETHING_ELSE", false).state());
    }

    @Test
    void fortiGateDirectShowsNotApplicableWithHaParityAndFortiManagerStaysUnknown() {
        DerivedStatus fgtEqual = PolicyInstallMonitoringService.deriveFortiGateDirectState("PASS", "MATCH", null);
        assertEquals(PolicyInstallMonitoringService.STATE_NOT_APPLICABLE, fgtEqual.state());
        assertEquals(PolicyInstallMonitoringService.PARITY_EQUAL, fgtEqual.haParity());

        DerivedStatus fgtDiffer = PolicyInstallMonitoringService.deriveFortiGateDirectState("FAIL", "MISMATCH", "CHECKSUM_DIFFERS");
        assertEquals(PolicyInstallMonitoringService.STATE_NOT_APPLICABLE, fgtDiffer.state());
        assertEquals(PolicyInstallMonitoringService.PARITY_DIFFER, fgtDiffer.haParity());

        DerivedStatus fgtUnknown = PolicyInstallMonitoringService.deriveFortiGateDirectState(null, null, null);
        assertEquals(PolicyInstallMonitoringService.STATE_NOT_APPLICABLE, fgtUnknown.state());
        assertEquals(PolicyInstallMonitoringService.PARITY_UNKNOWN, fgtUnknown.haParity());

        DerivedStatus fmgUnknown = PolicyInstallMonitoringService.deriveFortiManagerState();
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, fmgUnknown.state());
        assertTrue(fmgUnknown.reason().contains("needs a read not approved yet"));
    }

    @Test
    void candidateReadsGi2Gi3StayUnknownAndAVirtualSystemNeverTakesTheDevicesOwnRead() {
        Instant t12 = Instant.parse("2026-11-17T12:00:00Z");
        DevicePolicyInstall vs0Install = new DevicePolicyInstall(
                "dev-vsx-1",
                Optional.of("VS-Policy"),
                Optional.of("17Nov2026 12:00:00"),
                Optional.of(t12),
                "cp_policy_install_cpstat_vsenv0",
                Optional.of(t12)
        );

        // Non-VS0 context is a virtual system: the device's own (VS 0) read never answers for it.
        DerivedStatus gi1Required = PolicyInstallMonitoringService.deriveCheckPointState(
                "VS-Policy", "3", Boolean.TRUE, vs0Install, t12
        );
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, gi1Required.state());
        assertEquals(PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_NOT_TIED, gi1Required.reason());

        // Panorama unknown sync / missing job history requires GI-2 -> UNKNOWN with "needs a read not approved yet"
        DerivedStatus gi2Required = PolicyInstallMonitoringService.derivePaloAltoState(
                "DG-Branch", "UNKNOWN", true, null, t12
        );
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, gi2Required.state());
        assertTrue(gi2Required.reason().contains("needs a read not approved yet"));

        // FortiManager requires GI-3 -> UNKNOWN with "needs a read not approved yet"
        DerivedStatus gi3Required = PolicyInstallMonitoringService.deriveFortiManagerState();
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, gi3Required.state());
        assertTrue(gi3Required.reason().contains("needs a read not approved yet"));
    }

    // -- GI-1 (PO 2026-12-30): the virtual system's own read -----------------------------------------------------

    private static final Instant INSTALLED = Instant.parse("2026-11-17T12:00:00Z");

    private static DeviceSummaryRecord member(String id) {
        return new DeviceSummaryRecord(id, "gateway", "check_point", DeviceEnrollmentState.ENROLLED, Optional.of("FW-TANGO-" + id),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.of("CLS-ROMEO-01"), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty());
    }

    private static VirtualSystemPolicyInstall read(String vsid, String policy, Instant at) {
        return new VirtualSystemPolicyInstall(vsid, Optional.ofNullable(policy), Optional.ofNullable(at).map(Instant::toString),
                Optional.ofNullable(at), policy == null ? Optional.of("the read timed out") : Optional.empty(), Optional.of(INSTALLED));
    }

    /** Two members that both report {@code VS-ECHO (VSID 2)}; {@code reads} is what each stored for its virtual systems. */
    private static VirtualSystems twoMembers(Map<String, List<VirtualSystemPolicyInstall>> reads) {
        List<DeviceSummaryRecord> members = List.of(member("m1"), member("m2"));
        VirtualSystemLookup lookup = new VirtualSystemLookup(members, id -> Optional.of(new InventoryRun("run-" + id, id,
                "job-" + id, INSTALLED, 0, List.of(), List.of(), Optional.of("VS-ECHO (VSID 2)"))));
        return new VirtualSystems(lookup, Set.of("m1", "m2"), reads);
    }

    /** One policy package whose one target is the virtual system by name; VS 0 of the members runs another policy. */
    private Map<String, Object> virtualSystemRow(PolicySnapshot.Target target, VirtualSystems virtualSystems, Instant lastChange) {
        PolicySnapshot.Metadata pkg = new PolicySnapshot.Metadata("pkg-vs", "mds-1", "MDS-1", "CP", "dom-1", "Domain-One",
                "Package-Echo", INSTALLED.toString(), "art-vs", List.of(target));
        Map<String, DevicePolicyInstall> vsZero = Map.of("m1", new DevicePolicyInstall("m1", Optional.of("Package-VsZero"),
                Optional.of("text"), Optional.of(INSTALLED), "cp_cpstat_policy", Optional.of(INSTALLED)));
        StoredEvidence evidence = new StoredEvidence(List.of(pkg), Map.of(), Map.of("pkg-vs", lastChange), vsZero, List.of(),
                List.of(), virtualSystems);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) new PolicyInstallMonitoringService(() -> evidence, names)
                .status(new Request("", "", "", 0), false).get("rows");
        assertEquals(1, rows.size());
        return rows.get(0);
    }

    private static final PolicySnapshot.Target VS_TARGET =
            new PolicySnapshot.Target("cp-install-target-x", "VS-ECHO", "", "UNKNOWN");

    @Test
    void aVirtualSystemTargetShowsTheReadOfItsMembersWithTheOldestInstallTime() {
        Instant later = INSTALLED.plusSeconds(90);
        Map<String, Object> row = virtualSystemRow(VS_TARGET, twoMembers(Map.of(
                "m1", List.of(read("2", "Package-Echo", later), read("3", "Other", INSTALLED)),
                "m2", List.of(read("2", "Package-Echo", INSTALLED)))), INSTALLED);
        assertEquals(PolicyInstallMonitoringService.STATE_INSTALLED, row.get("state"));
        assertEquals("Package-Echo", row.get("policy_name"));
        assertEquals(INSTALLED.toString(), row.get("installed_at"));

        Map<String, Object> changed = virtualSystemRow(VS_TARGET, twoMembers(Map.of(
                "m1", List.of(read("2", "Package-Echo", later)),
                "m2", List.of(read("2", "Package-Echo", INSTALLED)))), INSTALLED.plusSeconds(30));
        assertEquals(PolicyInstallMonitoringService.STATE_OUT_OF_DATE, changed.get("state"),
                "the member with the older install has not got the change");
    }

    @Test
    void aVirtualSystemWithoutAUsableReadOnEveryMemberIsUnknownWithItsReasonAndNeverTakesVsZero() {
        List<Map<String, List<VirtualSystemPolicyInstall>>> cases = List.of(
                Map.of(),
                Map.of("m1", List.of(read("2", "Package-Echo", INSTALLED))),
                Map.of("m1", List.of(read("2", "Package-Echo", INSTALLED)), "m2", List.of(read("2", null, null))),
                Map.of("m1", List.of(read("2", "Package-Echo", INSTALLED)), "m2", List.of(read("2", "Package-Other", INSTALLED))),
                Map.of("m1", List.of(read("2", "Package-Echo", INSTALLED)), "m2", List.of(read("2", "Package-Echo", null))));
        List<String> reasons = List.of(
                PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_NOT_READ,
                "Policy of this virtual system not read yet on 1 of 2 members",
                PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_READ_FAILED + "the read timed out",
                PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_MEMBERS_DIFFER,
                "Gateway cpstat policy read has no parseable install timestamp");
        for (int i = 0; i < cases.size(); i++) {
            Map<String, Object> row = virtualSystemRow(VS_TARGET, twoMembers(cases.get(i)), INSTALLED);
            assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, row.get("state"), "case " + i);
            assertEquals(reasons.get(i), row.get("reason"), "case " + i);
            assertNull(row.get("installed_at"), "case " + i);
        }
    }

    @Test
    void aTargetInAVirtualSystemContextIsTiedByNameAndAnUnreportedNameStaysUnknown() {
        VirtualSystems read = twoMembers(Map.of("m1", List.of(read("2", "Package-Echo", INSTALLED)),
                "m2", List.of(read("2", "Package-Echo", INSTALLED))));
        Map<String, Object> enrolled = virtualSystemRow(
                new PolicySnapshot.Target("dev-vs", "VS-ECHO", "uid-vs", "UNKNOWN"), read, INSTALLED);
        assertEquals(PolicyInstallMonitoringService.STATE_INSTALLED, enrolled.get("state"));

        Map<String, Object> other = virtualSystemRow(
                new PolicySnapshot.Target("dev-vs", "vs-echo", "uid-vs", "UNKNOWN"), read, INSTALLED);
        assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, other.get("state"), "the name must match exactly");
        assertEquals(PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_NOT_TIED, other.get("reason"));
    }

    // -- a policy name that the virtual system table printed cut off ----------------------------------------------

    private static final String CUT = "Package-Ec";

    private static VirtualSystemPolicyInstall cutRead(String start, Instant at) {
        return new VirtualSystemPolicyInstall("2", Optional.empty(), Optional.of(at.toString()), Optional.of(at),
                Optional.of("the policy name in the virtual system table is cut off; the answer is empty"),
                Optional.of(INSTALLED), Optional.of(start));
    }

    private static VirtualSystems bothCut() {
        return twoMembers(Map.of("m1", List.of(cutRead(CUT, INSTALLED.plusSeconds(60))),
                "m2", List.of(cutRead(CUT, INSTALLED))));
    }

    private static PolicySnapshot.Metadata cpPackage(String id, String name, PolicySnapshot.Target... targets) {
        return new PolicySnapshot.Metadata(id, "mds-1", "MDS-1", "CP", "dom-1", "Domain-One", name, INSTALLED.toString(),
                "art-" + id, List.of(targets));
    }

    private static final PolicySnapshot.Metadata ECHO = cpPackage("pkg-echo", "Package-Echo", VS_TARGET);
    private static final PolicySnapshot.Metadata CLONE = cpPackage("pkg-clone", "Package-Echo_Clone", VS_TARGET);

    /** The gateway list's claim about the virtual system: these packages are installed on it. */
    private static Map<String, DomainGatewayInventory> managementSays(Instant readAt, String... installed) {
        CpObjectInventory.Item vs = new CpObjectInventory.Item("obj-vs", "uid-vs-obj", "VS-ECHO", "CpmiVsClusterNetobj",
                List.of(), List.of(), null, java.util.Arrays.stream(installed)
                        .map(name -> new CpObjectInventory.Installation(name, true)).toList());
        return Map.of("mds-1:dom-1", new DomainGatewayInventory(List.of(vs), Map.of(), readAt));
    }

    private PolicyInstallMonitoringService cutService(List<PolicySnapshot.Metadata> packages,
            Map<String, DomainGatewayInventory> management, VirtualSystems virtualSystems) {
        StoredEvidence evidence = new StoredEvidence(packages, management, Map.of("pkg-echo", INSTALLED,
                "pkg-clone", INSTALLED), Map.of(), List.of(), List.of(), virtualSystems);
        return new PolicyInstallMonitoringService(() -> evidence, names);
    }

    private static Map<String, Object> rowOf(PolicyInstallMonitoringService service, String packageId) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) service.status(new Request("", "", "", 0), false).get("rows");
        return rows.stream().filter(r -> packageId.equals(r.get("package_id"))).findFirst().orElseThrow();
    }

    @Test
    void aCutNameThatFitsOnePackageShowsItsFullNameAndTheOldestInstallTime() {
        Map<String, Object> row = rowOf(cutService(List.of(ECHO), Map.of(), bothCut()), "pkg-echo");
        assertEquals(PolicyInstallMonitoringService.STATE_INSTALLED, row.get("state"));
        assertEquals("Package-Echo", row.get("policy_name"));
        assertEquals(INSTALLED.toString(), row.get("installed_at"));
        assertTrue(row.get("reason").toString().endsWith(PolicyInstallMonitoringService.NOTE_NAME_CUT_MATCHED));
    }

    @Test
    void theManagementsInstalledPolicyDecidesBetweenAPackageAndItsClone() {
        PolicyInstallMonitoringService service = cutService(List.of(ECHO, CLONE),
                managementSays(INSTALLED.plusSeconds(3600), "Package-Echo_Clone"), bothCut());
        Map<String, Object> clone = rowOf(service, "pkg-clone");
        assertEquals(PolicyInstallMonitoringService.STATE_INSTALLED, clone.get("state"));
        assertEquals("Package-Echo_Clone", clone.get("policy_name"));
        Map<String, Object> echo = rowOf(service, "pkg-echo");
        assertEquals(PolicyInstallMonitoringService.STATE_NOT_INSTALLED, echo.get("state"));
        assertEquals("Package-Echo_Clone", echo.get("policy_name"));
    }

    @Test
    void aCutNameThatTheEvidenceDoesNotSettleStaysUnknownWithItsReason() {
        record Case(List<PolicySnapshot.Metadata> packages, Map<String, DomainGatewayInventory> management, String reason) {
        }
        List<Case> cases = List.of(
                new Case(List.of(ECHO, CLONE), Map.of(), PolicyInstallMonitoringService.REASON_NAME_CUT_SEVERAL),
                // read before the install: it cannot speak for it
                new Case(List.of(ECHO, CLONE), managementSays(INSTALLED, "Package-Echo"),
                        PolicyInstallMonitoringService.REASON_NAME_CUT_NOT_SETTLED),
                new Case(List.of(ECHO, CLONE), managementSays(INSTALLED.plusSeconds(3600), "Package-Echo", "Package-Echo_Clone"),
                        PolicyInstallMonitoringService.REASON_NAME_CUT_NOT_SETTLED),
                new Case(List.of(ECHO), managementSays(INSTALLED.plusSeconds(3600), "Other-Package"),
                        PolicyInstallMonitoringService.REASON_NAME_CUT_NOT_SETTLED),
                // the installed one starts alike but is no stored package
                new Case(List.of(ECHO), managementSays(INSTALLED.plusSeconds(3600), "Package-Echo_New"),
                        PolicyInstallMonitoringService.REASON_NAME_CUT_NOT_SETTLED),
                new Case(List.of(cpPackage("pkg-echo", "Other-Package", VS_TARGET)), Map.of(),
                        PolicyInstallMonitoringService.REASON_NAME_CUT_NONE));
        for (int i = 0; i < cases.size(); i++) {
            Case c = cases.get(i);
            Map<String, Object> row = rowOf(cutService(c.packages(), c.management(), bothCut()), "pkg-echo");
            assertEquals(PolicyInstallMonitoringService.STATE_UNKNOWN, row.get("state"), "case " + i);
            assertEquals(c.reason(), row.get("reason"), "case " + i);
            assertNull(row.get("installed_at"), "case " + i);
            assertNull(row.get("policy_name"), "case " + i);
        }
    }

    @Test
    void membersMustShowTheSameStartOrAFullNameThatItFits() {
        Map<String, Object> mixed = rowOf(cutService(List.of(ECHO), Map.of(), twoMembers(Map.of(
                "m1", List.of(read("2", "Package-Echo", INSTALLED.plusSeconds(90))),
                "m2", List.of(cutRead(CUT, INSTALLED))))), "pkg-echo");
        assertEquals(PolicyInstallMonitoringService.STATE_INSTALLED, mixed.get("state"));
        assertEquals(INSTALLED.toString(), mixed.get("installed_at"));

        for (VirtualSystemPolicyInstall other : List.of(cutRead("Package-E", INSTALLED),
                read("2", "Other-Package", INSTALLED))) {
            Map<String, Object> row = rowOf(cutService(List.of(ECHO), Map.of(), twoMembers(Map.of(
                    "m1", List.of(cutRead(CUT, INSTALLED)), "m2", List.of(other)))), "pkg-echo");
            assertEquals(PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_MEMBERS_DIFFER, row.get("reason"));
            assertNull(row.get("installed_at"));
        }
    }

    @Test
    void aNarrowedReadStillSeesTheCloneAndGivesRuleActivityNoTimeForIt() {
        PolicyInstallMonitoringService ambiguous = cutService(List.of(ECHO, CLONE), Map.of(), bothCut());
        List<Map<String, Object>> rows = ambiguous.rowsForPackages(Set.of("pkg-echo"));
        assertEquals(1, rows.size());
        assertEquals(PolicyInstallMonitoringService.REASON_NAME_CUT_SEVERAL, rows.get(0).get("reason"));
        PolicyLastInstall.Install unknown = new PolicyLastInstall(ambiguous).of(Set.of("pkg-echo")).get("pkg-echo");
        assertNull(unknown.lastInstall());
        assertEquals("A virtual system's own install time is not known.", unknown.warning());

        PolicyLastInstall.Install known = new PolicyLastInstall(cutService(List.of(ECHO), Map.of(), bothCut()))
                .of(Set.of("pkg-echo")).get("pkg-echo");
        assertEquals(INSTALLED, known.lastInstall());
        assertTrue(known.crossChecked());
    }

    @Test
    void aCutNameAndItsCompletionNeverAppearInAMaskedAnswer() {
        for (List<PolicySnapshot.Metadata> packages : List.of(List.of(ECHO), List.of(ECHO, CLONE))) {
            String masked = cutService(packages, Map.of(), bothCut()).status(new Request("", "", "", 0), true).toString();
            assertFalse(masked.contains(CUT), "neither the start nor the full name");
        }
    }

    @Test
    void aiviewMaskingPseudonymizesNamesAndEvaluatesSearchAfterMasking() {
        Instant t10 = Instant.parse("2026-11-17T10:00:00Z");
        Instant t12 = Instant.parse("2026-11-17T12:00:00Z");

        PolicySnapshot.Metadata cpPkg = new PolicySnapshot.Metadata(
                "pkg-secret-1", "mds-1", "Customer-MDS", "CP", "dom-secret", "Customer-Finance-Domain", "Finance-ACL-Policy",
                t12.toString(), "art-1", List.of()
        );
        CpObjectInventory.Item gwItem = new CpObjectInventory.Item(
                "obj-gw-1", "uid-gw-1", "fw-customer-dc1", "simple-gateway", List.of(), List.of(), null,
                List.of(new CpObjectInventory.Installation("Finance-ACL-Policy", Boolean.TRUE))
        );
        DomainGatewayInventory domInv = new DomainGatewayInventory(List.of(gwItem), Map.of("uid-gw-1", "dev-cp-fin-1"));
        DevicePolicyInstall cpDirect = new DevicePolicyInstall(
                "dev-cp-fin-1", Optional.of("Finance-ACL-Policy"), Optional.of("17Nov2026 12:00:00"), Optional.of(t12),
                "cp_policy_install_cpstat", Optional.of(t12)
        );
        AsaInput asa = new AsaInput("dev-asa-1", "asa-customer-edge", "MATCH", t12, null);
        FortiGateInput fgt = new FortiGateInput("dev-fgt-1", "fgt-customer-core", "gateway", "PASS", "MATCH", null, t12);

        StoredEvidence evidence = new StoredEvidence(
                List.of(cpPkg),
                Map.of("mds-1:dom-secret", domInv),
                Map.of("pkg-secret-1", t10),
                Map.of("dev-cp-fin-1", cpDirect),
                List.of(asa),
                List.of(fgt)
        );

        PolicyInstallMonitoringService service = new PolicyInstallMonitoringService(() -> evidence, names);

        Map<String, Object> maskedResp = service.status(new Request("", "", "", 0), true);
        assertEquals(Boolean.TRUE, maskedResp.get("masked"));
        assertEquals(3, maskedResp.get("total"));

        String dumped = maskedResp.toString();
        assertFalse(dumped.contains("fw-customer-dc1"));
        assertFalse(dumped.contains("Customer-Finance-Domain"));
        assertFalse(dumped.contains("Finance-ACL-Policy"));
        assertFalse(dumped.contains("asa-customer-edge"));
        assertFalse(dumped.contains("fgt-customer-core"));

        // Probing raw customer hostname in aiview search MUST return 0 rows.
        Map<String, Object> rawProbe = service.status(new Request("", "", "fw-customer-dc1", 0), true);
        assertEquals(0, rawProbe.get("total"));

        // Searching by the masked pseudonym in aiview returns the matching row.
        String expectedPseudoHost = names.maskDeviceName("dev-cp-fin-1", null, "dev-cp-fin-1");
        Map<String, Object> pseudoSearch = service.status(new Request("", "", expectedPseudoHost, 0), true);
        assertEquals(1, pseudoSearch.get("total"));
    }

    /** Masking leak audit round 4 (2026-11-25): a virtual-system name in the context column and row id is configuration text. */
    @Test
    void aiviewMasksTheVirtualSystemContextInTheColumnAndTheRowId() {
        Instant t12 = Instant.parse("2026-11-17T12:00:00Z");
        String vsys = "vsys-synthetic-cardholder";
        PolicySnapshot.Metadata panPkg = new PolicySnapshot.Metadata(
                "pkg-pan-1", "pano-1", "Customer-Panorama", "PAN", "dg-1", "Customer-DG", "Customer-Pkg",
                t12.toString(), "art-pan", List.of(new PolicySnapshot.Target("dev-pan-1", "fw-pan-1", vsys, "IN_SYNC")));
        StoredEvidence evidence = new StoredEvidence(List.of(panPkg), Map.of(), Map.of(), Map.of(), List.of(), List.of());
        PolicyInstallMonitoringService service = new PolicyInstallMonitoringService(() -> evidence, names);

        String masked = service.status(new Request("", "", "", 0), true).toString();
        assertFalse(masked.contains(vsys), "the replay viewer never receives the virtual-system name");
        String raw = service.status(new Request("", "", "", 0), false).toString();
        assertTrue(raw.contains(vsys), "operators keep the real context");
    }
}
