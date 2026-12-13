package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;

/** The pure decisions of a suppression: active, expired, revoked; which rule key names which finding; the S = 1.0 exemption. */
class LogSuppressionRulesTest {
    private static final Instant NOW = Instant.parse("2026-11-29T12:00:00Z");
    private static final LocalDate DAY = LocalDate.of(2026, 11, 29);
    static final String TEMPLATE = "t" + "0123456789abcdef".repeat(2).substring(0, 31);

    static SuppressionRow suppression(String kind, String key, List<String> devices, Instant expires, Instant revoked) {
        return new SuppressionRow("00000000-0000-0000-0000-000000000001", kind, key, devices, "known noise on the test pair", "actor-synthetic",
                NOW.minusSeconds(3600), expires, revoked, revoked == null ? null : "actor-synthetic", revoked == null ? null : "reopened");
    }

    static FindingRow layerA(String device, String marker, double weight) {
        return new FindingRow("a".repeat(32), device, "cp_messages", "layer-a-severity", "p1-1", "MARKER", marker, "", DAY,
                DAY.atTime(1, 0), DAY.atTime(2, 0), weight >= 1.0 ? "CRITICAL" : "ATTENTION", "WEIGHT", weight, "PROVISIONAL", 5, 2, 1, 0, 0, 0, 0,
                false, false, List.of(), "0123456789abcdef", "EVALUATED", List.of(), "logmask-v8", "markers-p1-2", "p1-config-1", "OPEN", null,
                null, NOW, NOW);
    }

    static FindingRow layerB(String device, String template) {
        LayerB b = new LayerB(template, "tpl text", "cat-1", "norm-1", List.of("NEW_ON_DEVICE"), 0.5, 0.5, 20, null, null, null, DAY, DAY);
        return new FindingRow("b".repeat(32), device, "cp_messages", "layer-b", "p2-1", "NEW_ON_DEVICE", "tpl.synthetic", "", DAY, DAY.atTime(1, 0),
                DAY.atTime(2, 0), "ATTENTION", "SCORE", 0.5, "PROVISIONAL", 5, 2, 1, 0, 0, 0, 0, false, false, List.of(), "0123456789abcdef",
                "EVALUATED", List.of(), "logmask-v8", "markers-p1-2", "p1-config-1", "OPEN", null, null, NOW, NOW, b);
    }

    @Test
    void activeExpiredAndRevokedAreDecidedFromTheRowAndTheClockAlone() {
        assertEquals("ACTIVE", suppression("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), NOW.plusSeconds(1), null).state(NOW));
        assertEquals("EXPIRED", suppression("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), NOW, null).state(NOW), "the expiry instant itself is expired");
        assertEquals("EXPIRED", suppression("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), NOW.minusSeconds(1), null).state(NOW));
        assertEquals("REVOKED", suppression("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), NOW.plusSeconds(1000), NOW).state(NOW));
        assertEquals("REVOKED", suppression("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), NOW.minusSeconds(10), NOW.minusSeconds(100)).state(NOW),
                "a revoked suppression stays revoked after its expiry");
    }

    @Test
    void aRuleKeyIsATemplateIdOrAMarkerIdAndNothingElse() {
        assertEquals("TEMPLATE", LogSuppressionRules.ruleKind(TEMPLATE));
        assertEquals("TEMPLATE", LogSuppressionRules.ruleKind("p" + TEMPLATE.substring(1)));
        assertEquals("MARKER", LogSuppressionRules.ruleKind("hw.edac.ce"));
        assertEquals("MARKER", LogSuppressionRules.ruleKind("sev.pan.synthetic_id"));
        assertNull(LogSuppressionRules.ruleKind("HW EDAC"));
        assertNull(LogSuppressionRules.ruleKind(""));
        assertNull(LogSuppressionRules.ruleKind(null));
        assertNull(LogSuppressionRules.ruleKind("x"), "a one-character key is not a marker id");
    }

    @Test
    void aMarkerWithSeverityWeightOneCannotBeSuppressed() {
        assertFalse(LogSuppressionRules.suppressible("hw.edac.ue"));
        assertFalse(LogSuppressionRules.suppressible("kern.panic"));
        assertFalse(LogSuppressionRules.suppressible("fs.readonly"));
        assertTrue(LogSuppressionRules.suppressible("hw.edac.ce"));
        assertTrue(LogSuppressionRules.suppressible("sev.pan.synthetic_id"), "a vendor severity marker is not on the hardware list");
        assertTrue(LogSuppressionRules.suppressible(TEMPLATE));
        assertFalse(LogSuppressionRules.suppressible("not a key"));
    }

    @Test
    void aLayerAKeyNamesTheMarkerOnTheListedDevicesOnly() {
        SuppressionRow s = suppression("MARKER", "hw.edac.ce", List.of("FW-TANGO-04", "FW-JULIET-06"), NOW.plusSeconds(1000), null);
        assertTrue(LogSuppressionRules.matches(s, layerA("FW-TANGO-04", "hw.edac.ce", 0.8)));
        assertTrue(LogSuppressionRules.matches(s, layerA("FW-JULIET-06", "hw.edac.ce", 0.8)));
        assertFalse(LogSuppressionRules.matches(s, layerA("FW-BRAVO-02", "hw.edac.ce", 0.8)), "another device");
        assertFalse(LogSuppressionRules.matches(s, layerA("FW-TANGO-04", "hw.mce", 0.8)), "another marker");
        assertFalse(LogSuppressionRules.matches(s, layerB("FW-TANGO-04", TEMPLATE)), "a marker key never names a layer-B finding");
    }

    @Test
    void aLayerBKeyNamesTheTemplateAndNeverTheMarkerOfAnotherLayer() {
        SuppressionRow s = suppression("TEMPLATE", TEMPLATE, List.of("FW-TANGO-04"), NOW.plusSeconds(1000), null);
        assertTrue(LogSuppressionRules.matches(s, layerB("FW-TANGO-04", TEMPLATE)));
        assertFalse(LogSuppressionRules.matches(s, layerB("FW-TANGO-04", "t" + "f".repeat(31))), "another template");
        assertFalse(LogSuppressionRules.matches(s, layerB("FW-BRAVO-02", TEMPLATE)), "another device");
        assertFalse(LogSuppressionRules.matches(s, layerA("FW-TANGO-04", "hw.edac.ce", 0.8)), "a template key never names a layer-A finding");
    }

    @Test
    void aLayerAFindingOfWeightOneIsNeverHeldEvenIfARowForItIsForcedIn() {
        SuppressionRow forced = suppression("MARKER", "hw.edac.ue", List.of("FW-TANGO-04"), NOW.plusSeconds(1000), null);
        FindingRow critical = layerA("FW-TANGO-04", "hw.edac.ue", 1.0);
        assertTrue(forced.deviceIds().contains(critical.deviceId()));
        assertFalse(LogSuppressionRules.matches(forced, critical));
        assertFalse(LogSuppressionRules.holds(forced, critical, NOW));
    }

    @Test
    void holdsNeedsBothAnActiveRowAndAMatch() {
        FindingRow f = layerA("FW-TANGO-04", "hw.edac.ce", 0.8);
        assertTrue(LogSuppressionRules.holds(suppression("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), NOW.plusSeconds(1), null), f, NOW));
        assertFalse(LogSuppressionRules.holds(suppression("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), NOW, null), f, NOW), "expired");
        assertFalse(LogSuppressionRules.holds(suppression("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), NOW.plusSeconds(99), NOW), f, NOW), "revoked");
    }

    private static SuppressionRow cohort(String vendor, String source, String key) {
        return SuppressionRow.cohort("00000000-0000-0000-0000-000000000002", "MARKER", key, vendor, source, "known noise on a vendor",
                "actor-synthetic", NOW.minusSeconds(3600), NOW.plusSeconds(1000), null, null, null);
    }

    @Test
    void aCohortHoldsAFindingOfItsVendorAndSourceOnly() {
        SuppressionRow s = cohort("check_point", "cp_messages", "hw.edac.ce");
        FindingRow f = layerA("FW-TANGO-04", "hw.edac.ce", 0.8);
        assertTrue(LogSuppressionRules.holds(s, f, "check_point", NOW));
        assertFalse(LogSuppressionRules.holds(s, f, "palo_alto", NOW), "another vendor");
        assertFalse(LogSuppressionRules.holds(s, f, null, NOW), "no stored vendor: never held");
        assertFalse(LogSuppressionRules.holds(cohort("check_point", "pan_system", "hw.edac.ce"), f, "check_point", NOW), "another source");
        assertFalse(LogSuppressionRules.holds(cohort("check_point", "cp_messages", "hw.mce"), f, "check_point", NOW), "another marker");
        assertFalse(LogSuppressionRules.holds(s, f, NOW), "the two-argument form has no vendor and so never holds a cohort");
    }

    @Test
    void aCohortNeverHoldsAnS1MarkerAndExpiredOrRevokedOnesHoldNothing() {
        FindingRow critical = layerA("FW-TANGO-04", "hw.edac.ue", 1.0);
        assertFalse(LogSuppressionRules.holds(cohort("check_point", "cp_messages", "hw.edac.ue"), critical, "check_point", NOW));
        FindingRow f = layerA("FW-TANGO-04", "hw.edac.ce", 0.8);
        SuppressionRow expired = SuppressionRow.cohort("00000000-0000-0000-0000-000000000002", "MARKER", "hw.edac.ce", "check_point",
                "cp_messages", "noise", "a", NOW.minusSeconds(100), NOW, null, null, null);
        SuppressionRow revoked = SuppressionRow.cohort("00000000-0000-0000-0000-000000000002", "MARKER", "hw.edac.ce", "check_point",
                "cp_messages", "noise", "a", NOW.minusSeconds(100), NOW.plusSeconds(100), NOW, "a", "reopened");
        assertFalse(LogSuppressionRules.holds(expired, f, "check_point", NOW));
        assertFalse(LogSuppressionRules.holds(revoked, f, "check_point", NOW));
    }

    @Test
    void aCohortSuppressionOfATemplateHoldsALayerBFindingOfItsCohort() {
        SuppressionRow s = SuppressionRow.cohort("00000000-0000-0000-0000-000000000002", "TEMPLATE", TEMPLATE, "check_point", "cp_messages",
                "noise", "a", NOW.minusSeconds(100), NOW.plusSeconds(100), null, null, null);
        assertTrue(LogSuppressionRules.holds(s, layerB("FW-TANGO-04", TEMPLATE), "check_point", NOW));
        assertFalse(LogSuppressionRules.holds(s, layerA("FW-TANGO-04", "hw.edac.ce", 0.8), "check_point", NOW));
    }

    @Test
    void theWordsOfAVendorAndASourceReadAsASentence() {
        assertEquals("Cohort: Check Point, source cp messages", LogSuppressionRules.cohortLabel("check_point", "cp_messages"));
        assertEquals("Cohort: Cisco ASA, source asa syslog", LogSuppressionRules.cohortLabel("cisco_asa", "asa_syslog"));
        assertEquals("Cohort: new vendor, source x1", LogSuppressionRules.cohortLabel("new_vendor", "x1"));
        assertTrue(LogSuppressionRules.validVendor("check_point"));
        assertFalse(LogSuppressionRules.validVendor("Check Point"));
        assertFalse(LogSuppressionRules.validSourceKey("cp messages"));
    }

    // ------------------------------------------------------------ a scenario card as the rule (design 7.3, 2026-12-13)

    @Test
    void theSuppressibleCardsAreTheDerivedOnesOnly() {
        assertEquals("MARKER", LogSuppressionRules.ruleKind("card.memory.dimm"), "stored as a marker-kind rule");
        assertTrue(LogSuppressionRules.suppressible("card.memory.dimm"));
        assertTrue(LogSuppressionRules.suppressible("card.disk"));
        assertFalse(LogSuppressionRules.suppressible("card.reboot.unexpected"), "not derived yet");
        assertFalse(LogSuppressionRules.suppressible("card.unknown"));
        assertTrue(LogSuppressionRules.isCardKey("card.unknown"));
        assertFalse(LogSuppressionRules.isCardKey("hw.edac.ce"));
        assertFalse(LogSuppressionRules.isCardKey(null));
        assertEquals(List.of("card.memory.dimm", "card.disk"), LogScenarioCards.derivedCardIds());
    }

    @Test
    void aCardKeyNamesNoFindingByMarkerOrTemplate() {
        SuppressionRow s = suppression("MARKER", "card.memory.dimm", List.of("FW-TANGO-04"), NOW.plusSeconds(1000), null);
        assertFalse(LogSuppressionRules.matches(s, layerA("FW-TANGO-04", "hw.edac.ce", 0.8)));
        assertFalse(LogSuppressionRules.holds(s, layerA("FW-TANGO-04", "hw.edac.ce", 0.8), NOW));
    }

    @Test
    void aCardSuppressionNamesTheCardOfAListedDeviceWhileActive() {
        FindingRow f = layerA("FW-TANGO-04", "hw.edac.ce", 0.8);
        SuppressionRow s = suppression("MARKER", "card.memory.dimm", List.of("FW-TANGO-04", "FW-JULIET-06"), NOW.plusSeconds(1000), null);
        assertTrue(LogSuppressionRules.holdsCard(s, "card.memory.dimm", "FW-TANGO-04", List.of(f), null, NOW));
        assertFalse(LogSuppressionRules.holdsCard(s, "card.memory.dimm", "FW-BRAVO-02", List.of(f), null, NOW), "another device");
        assertFalse(LogSuppressionRules.holdsCard(s, "card.disk", "FW-TANGO-04", List.of(f), null, NOW), "another card");
        assertFalse(LogSuppressionRules.holdsCard(s, "card.memory.dimm", "FW-TANGO-04", List.of(f), null, NOW.plusSeconds(1000)), "expired at its instant");
        SuppressionRow revoked = suppression("MARKER", "card.memory.dimm", List.of("FW-TANGO-04"), NOW.plusSeconds(1000), NOW);
        assertTrue(LogSuppressionRules.namesCard(revoked, "card.memory.dimm", "FW-TANGO-04", List.of(f), null), "names it whatever the dates");
        assertFalse(LogSuppressionRules.holdsCard(revoked, "card.memory.dimm", "FW-TANGO-04", List.of(f), null, NOW));
        SuppressionRow template = suppression("TEMPLATE", TEMPLATE, List.of("FW-TANGO-04"), NOW.plusSeconds(1000), null);
        assertFalse(LogSuppressionRules.namesCard(template, "card.memory.dimm", "FW-TANGO-04", List.of(f), null));
    }

    @Test
    void aCohortSuppressionNamesACardOnlyWhenTheVendorIsStoredAndEveryRaisingFindingIsOfTheCohortSource() {
        FindingRow f = layerA("FW-TANGO-04", "hw.edac.ce", 0.8); // source cp_messages
        SuppressionRow s = SuppressionRow.cohort("00000000-0000-0000-0000-000000000002", "MARKER", "card.disk", "check_point", "cp_messages",
                "known noise", "actor-synthetic", NOW.minusSeconds(60), NOW.plusSeconds(1000), null, null, null);
        assertTrue(LogSuppressionRules.holdsCard(s, "card.disk", "FW-TANGO-04", List.of(f), "check_point", NOW));
        assertFalse(LogSuppressionRules.holdsCard(s, "card.disk", "FW-TANGO-04", List.of(f), "palo_alto", NOW), "another vendor");
        assertFalse(LogSuppressionRules.holdsCard(s, "card.disk", "FW-TANGO-04", List.of(f), null, NOW), "no stored vendor: fail closed");
        assertFalse(LogSuppressionRules.holdsCard(s, "card.disk", "FW-TANGO-04", List.of(), "check_point", NOW), "no raising finding to read a source from");
        FindingRow other = new FindingRow("c".repeat(32), "FW-TANGO-04", "gaia_audit", f.ruleId(), f.ruleVersion(), f.kind(), f.markerId(), "", DAY,
                f.windowStart(), f.windowEnd(), f.severity(), f.severityRule(), 0.8, f.provenance(), 5, 2, 1, 0, 0, 0, 0, false, false, List.of(),
                f.incidentGroup(), "EVALUATED", List.of(), f.maskingRuleSet(), f.markerListVersion(), f.configVersion(), "OPEN", null, null, NOW, NOW);
        assertFalse(LogSuppressionRules.holdsCard(s, "card.disk", "FW-TANGO-04", List.of(f, other), "check_point", NOW), "one raising finding is of another source");
    }

    @Test
    void aCardRestsOnWeightOneWhenAnyRaisingFindingIsALayerAMarkerOfWeightOne() {
        assertTrue(LogSuppressionRules.restsOnWeightOne(List.of(layerA("FW-TANGO-04", "hw.edac.ue", 1.0))));
        assertTrue(LogSuppressionRules.restsOnWeightOne(List.of(layerA("FW-TANGO-04", "hw.edac.ce", 0.8), layerA("FW-TANGO-04", "fs.readonly", 1.0))));
        assertFalse(LogSuppressionRules.restsOnWeightOne(List.of(layerA("FW-TANGO-04", "hw.edac.ce", 0.8))));
        assertFalse(LogSuppressionRules.restsOnWeightOne(List.of()));
    }
}
