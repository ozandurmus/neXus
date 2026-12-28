package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** The device groups a change touched (lane 6): made-up paths only; the note carries counts, never a name. */
class PanChangedGroupsTest {
    private static final String SOURCE = "manager-1";
    private static final String DEVICE = "/config/devices/entry[@name='localhost.localdomain']";
    private static final String DG = DEVICE + "/device-group/entry[@name='DG-EXAMPLE']";

    private static PanLogPage.Entry entry(String cmd, String fullPath) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("cmd", cmd);
        fields.put("admin", "synthetic-admin");
        if (fullPath != null) fields.put("full-path", fullPath);
        return new PanLogPage.Entry("2026/12/28 03:00:00", "1", fields);
    }

    private static String ref(String name) { return PolicySnapshot.ref(SOURCE, "device-group", name); }

    private static PanChangedGroups of(PanLogPage.Entry... entries) { return PanChangedGroups.of(SOURCE, List.of(entries)); }

    @Test void preAndPostRulesNatObjectsAndTheGroupItselfNameTheirGroup() {
        for (String below : List.of("/pre-rulebase/security/rules/entry[@name='Rule 1']", "/post-rulebase/security/rules/entry[@name='Rule 1']/source",
                "/pre-rulebase/nat/rules/entry[@name='Rule 1']", "/post-rulebase/nat/rules/entry[@name='Rule 1']/destination-translation",
                "/address/entry[@name='obj-1']", "/pre-rulebase/security/rules", "/pre-rulebase/security/rules/entry[@name='cut inside the na", "")) {
            var result = of(entry("edit", DG + below));
            assertTrue(result.determined(), below);
            assertEquals(Set.of(ref("DG-EXAMPLE")), result.groupRefs(), below);
        }
    }

    @Test void aGroupNameWithQuotesOrSlashesIsReadWhole() {
        assertEquals(PanRuleRef.DeviceGroup.named("DG 'quoted'"),
                PanRuleRef.deviceGroup(DEVICE + "/device-group/entry[@name=\"DG 'quoted'\"]/address"));
        assertEquals(PanRuleRef.DeviceGroup.named("DG \"two\""),
                PanRuleRef.deviceGroup(DEVICE + "/device-group/entry[@name='DG \"two\"']"));
        assertEquals(PanRuleRef.DeviceGroup.named("DG/A/template"),
                PanRuleRef.deviceGroup(DEVICE + "/device-group/entry[@name='DG/A/template']/address"));
    }

    @Test void everyOtherPathIsUnnamedForAClosedReason() {
        record Case(String path, PanRuleRef.Unnamed reason) {}
        for (Case c : List.of(
                new Case(null, PanRuleRef.Unnamed.NO_PATH),
                new Case("", PanRuleRef.Unnamed.NO_PATH),
                new Case("/config/shared", PanRuleRef.Unnamed.SHARED),
                new Case("/config/shared/pre-rulebase/security/rules/entry[@name='R']", PanRuleRef.Unnamed.SHARED),
                new Case(DEVICE + "/template/entry[@name='T']/config/devices", PanRuleRef.Unnamed.TEMPLATE),
                new Case(DEVICE + "/template-stack/entry[@name='TS']", PanRuleRef.Unnamed.TEMPLATE),
                new Case("/config/sharedness", PanRuleRef.Unnamed.OTHER_FORM),
                new Case(DEVICE + "/device-group", PanRuleRef.Unnamed.OTHER_FORM),
                new Case(DEVICE + "/device-group/entry[@name='cut inside the na", PanRuleRef.Unnamed.OTHER_FORM),
                new Case(DEVICE + "/device-group/entry[@name='DG']no-step", PanRuleRef.Unnamed.OTHER_FORM),
                new Case(DEVICE + "/device-group/entry[@name='<redacted>']/address", PanRuleRef.Unnamed.OTHER_FORM),
                new Case(DEVICE + "/deviceconfig/system", PanRuleRef.Unnamed.OTHER_FORM),
                new Case("/config/readonly/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='DG']", PanRuleRef.Unnamed.OTHER_FORM),
                new Case("/config/devices/entry[@name='other']/device-group/entry[@name='DG']", PanRuleRef.Unnamed.OTHER_FORM),
                new Case("device-group  DG-EXAMPLE pre-rulebase security rules  R", PanRuleRef.Unnamed.OTHER_FORM))) {
            assertEquals(PanRuleRef.DeviceGroup.unnamed(c.reason()), PanRuleRef.deviceGroup(c.path()), String.valueOf(c.path()));
            var result = of(entry("set", DG), entry("set", c.path()));
            assertFalse(result.determined(), String.valueOf(c.path()));
            assertEquals(c.reason().name(), result.reason().name(), String.valueOf(c.path()));
            assertTrue(result.groupRefs().isEmpty(), "one unnamed change leaves no partial set");
        }
    }

    @Test void theCliPathAloneNamesNoGroup() {
        var entry = new PanLogPage.Entry("2026/12/28 03:00:00", "1", Map.of("cmd", "edit", "path", "device-group  DG-EXAMPLE address  obj-1"));
        assertEquals(PanChangedGroups.Reason.NO_PATH, of(entry).reason());
    }

    @Test void commitsAndPushesAreNotChangesAndAnUndocumentedCommandIsDoubt() {
        var none = of(entry("commit", ""), entry("commit-all", null));
        assertTrue(none.determined());
        assertTrue(none.groupRefs().isEmpty());
        assertTrue(of().determined());
        assertEquals(PanChangedGroups.Reason.OTHER_FORM, of(entry("multi-clone", DG)).reason());
        assertEquals(PanChangedGroups.Reason.OTHER_FORM, of(entry("", DG)).reason());
    }

    @Test void manyEntriesGiveEachGroupOnceAndTheNoteCountsOnly() {
        List<PanLogPage.Entry> entries = new ArrayList<>();
        for (int i = 0; i < 300; i++)
            entries.add(entry("edit", DEVICE + "/device-group/entry[@name='DG-EXAMPLE-" + (i % 3) + "']/address/entry[@name='obj-" + i + "']"));
        assertEquals(Set.of(ref("DG-EXAMPLE-0"), ref("DG-EXAMPLE-1"), ref("DG-EXAMPLE-2")), PanChangedGroups.of(SOURCE, entries).groupRefs());
        entries.add(entry("set", "/config/shared/address"));
        entries.add(entry("set", DEVICE + "/template/entry[@name='T']"));
        entries.add(entry("delete", null));
        entries.add(entry("commit", ""));
        String note = PanConfigLogShapes.of(entries).note();
        assertTrue(note.endsWith("deviceGroups named=300 unnamed={NO_PATH=1, OTHER_FORM=0, SHARED=1, TEMPLATE=1} distinct=3"), note);
        for (String raw : List.of("DG-EXAMPLE", "obj-", "synthetic-admin", "/config")) assertFalse(note.contains(raw), raw);
        assertEquals(PanChangedGroups.Reason.NO_PATH, PanChangedGroups.of(SOURCE, entries).reason(), "one fixed reason, whatever the order");
    }
}
