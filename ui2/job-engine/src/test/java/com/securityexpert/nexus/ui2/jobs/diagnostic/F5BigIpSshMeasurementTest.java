package com.securityexpert.nexus.ui2.jobs.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.Row;

/** The ten approved tmsh literals (PO 2026-12-24): byte for byte, in order, and nothing else is a row. */
class F5BigIpSshMeasurementTest {

    /** Copied by hand from the approval, in its order. */
    private static final List<String> APPROVED = List.of(
            "show sys version",
            "list auth partition",
            "list net route-domain id parent partition strict vlans",
            "list net self",
            "list net route",
            "show net route static dynamic field-fmt",
            "list ltm virtual recursive",
            "list ltm pool recursive",
            "list ltm snatpool recursive",
            "list ltm snat-translation recursive");

    @Test
    void theRowsAreTheApprovedLiteralsInOrder() {
        assertEquals(APPROVED, F5BigIpSshMeasurement.ISSUE_ORDER.stream().map(Row::literal).toList());
        for (String literal : APPROVED) {
            assertTrue(F5BigIpSshMeasurement.rowForLiteral(literal).isPresent(), literal);
            assertTrue(literal.startsWith("show ") || literal.startsWith("list "), literal);
        }
        for (String other : List.of("show running-config", "list sys", "Show sys version", "show sys version ",
                "modify cli preference pager disabled", "cd /", "bash")) {
            assertTrue(F5BigIpSshMeasurement.rowForLiteral(other).isEmpty(), other);
        }
        assertEquals(22, F5BigIpSshMeasurement.SSH_PORT);
    }

    @Test
    void theSettingEnablesOnlyNamedRowsAndAnUnknownTokenRefusesAll() {
        assertEquals(List.of(), new F5BigIpSshMeasurement.Settings(null).allowedRows());
        assertEquals(List.of(), F5BigIpSshMeasurement.Settings.from(Map.<String, String>of()::get).allowedRows());
        assertEquals(List.of(Row.S1, Row.S3, Row.S10), new F5BigIpSshMeasurement.Settings(" S10,S1, S3 ").allowedRows());
        for (String bad : List.of("S0", "S11", "s1", "S1,F0a", "all")) {
            var settings = new F5BigIpSshMeasurement.Settings(bad);
            assertTrue(settings.allowedSettingInvalid(), bad);
            assertEquals(List.of(), settings.allowedRows(), bad);
        }
        assertFalse(new F5BigIpSshMeasurement.Settings("S1").allowedSettingInvalid());
    }
}
