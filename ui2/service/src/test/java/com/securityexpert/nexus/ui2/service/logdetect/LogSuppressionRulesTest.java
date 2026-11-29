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
}
