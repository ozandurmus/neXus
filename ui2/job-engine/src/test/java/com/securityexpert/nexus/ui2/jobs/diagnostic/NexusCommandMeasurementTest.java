package com.securityexpert.nexus.ui2.jobs.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.Settings;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/** The closed Nexus measurement set: literal gate, per-row setting, approved order and the MEASUREMENT_ONLY-only resolver. */
class NexusCommandMeasurementTest {

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(NexusCommandMeasurementTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static GateRegistryPort registry(List<GateRow> rows) {
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }

    private static Settings all() {
        return new Settings("N1,N2,N3,N4,N5,N6,N7,N8,N9,N10,N11,N12,N13,N14,N15,N16", null);
    }

    private static GateRow copy(GateRow row, String gateId, String literal, ActionClass actionClass, SignOffState state, int timeout) {
        return new GateRow(gateId, row.vendor(), row.platformRoleScope(), row.shellContext(), row.transportKind(), literal,
                actionClass, state, timeout, row.retryRule(), row.maxFrequency(), row.sessionReuseRule(),
                row.unsupportedBehaviorRef(), row.secretOutputRisk(), row.safeTelemetryFields(), row.sourceDocumentPointer());
    }

    @Test
    void everyRowResolvesAgainstItsOwnFixtureRow() {
        GateRegistryPort gates = registry(fixture());
        for (Row row : Row.values()) {
            var gate = NexusCommandMeasurement.gate(row, gates);
            assertTrue(gate.isPresent(), row.name());
            assertEquals(row.gateId(), gate.get().gateId());
            assertEquals(row.timeoutS(), gate.get().timeoutS());
            assertEquals(ActionClass.CLASS_0_READ, gate.get().actionClass());
            assertEquals(Optional.of(row), NexusCommandMeasurement.rowForLiteral(row.literal()));
            assertTrue(NexusCommandMeasurement.issuable(row.literal(), all(), gates).isPresent(), row.name());
        }
    }

    @Test
    void theGateRefusesEveryLiteralThatIsNotOneOfTheSixteen() {
        GateRegistryPort gates = registry(fixture());
        List<String> refused = new ArrayList<>(List.of("show version", "show version | json ", " show version | json",
                "SHOW VERSION | JSON", "show version | json\n", "show version | json; configure terminal", "show running-config",
                "show running-config | json", "terminal length 0", "terminal width 511", "show hsrp brief | json", "show hsrp",
                "show hsrp detail", "show vpc peer-keepalive", "show ip nat translations", "switchto vdc synthetic",
                "configure terminal", "copy running-config startup-config", "show clock", "", "show vrrp detail"));
        refused.add(null);
        for (String literal : refused) {
            assertTrue(NexusCommandMeasurement.rowForLiteral(literal).isEmpty(), String.valueOf(literal));
            assertTrue(NexusCommandMeasurement.issuable(literal, all(), gates).isEmpty(), String.valueOf(literal));
        }
    }

    @Test
    void aRowNotNamedByTheSettingIsNotIssuable() {
        GateRegistryPort gates = registry(fixture());
        Settings settings = new Settings("N10", null);
        assertTrue(NexusCommandMeasurement.issuable(Row.N10.literal(), settings, gates).isPresent());
        for (Row row : Row.values()) {
            if (row == Row.N10) continue;
            assertTrue(NexusCommandMeasurement.issuable(row.literal(), settings, gates).isEmpty(), row.name());
        }
        for (Row row : Row.values()) {
            assertTrue(NexusCommandMeasurement.issuable(row.literal(), new Settings("", null), gates).isEmpty());
            assertTrue(NexusCommandMeasurement.issuable(row.literal(), new Settings(null, null), gates).isEmpty());
            assertTrue(NexusCommandMeasurement.issuable(row.literal(), null, gates).isEmpty());
        }
    }

    @Test
    void theSettingIsOffByDefaultAndRunsTheEnabledRowsInTheApprovedOrder() {
        assertEquals(List.of(), new Settings(null, null).allowedRows());
        assertEquals(List.of(), new Settings("  ", null).allowedRows());
        assertEquals(List.of(), Settings.from(name -> null).allowedRows(), "unset in the environment: nothing runs");
        assertEquals(List.of(Row.N10, Row.N1), new Settings("N10,N1", null).allowedRows());
        assertEquals(List.of(Row.N10, Row.N1), new Settings("N1, N10", null).allowedRows(), "the approved order, not the setting's");
        assertEquals(List.of(Row.N1, Row.N2, Row.N3), new Settings("N3,N2,N1,N2", null).allowedRows());
        assertEquals(List.of(Row.N2), Settings.from(Map.of("UI2_NEXUS_MEASURE_ALLOWED", "N2")::get).allowedRows());
        for (String invalid : List.of("N17", "N0", "n1", "N1,foo", "N01", "ALL", "N1;N2", "*")) {
            Settings settings = new Settings(invalid, null);
            assertEquals(List.of(), settings.allowedRows(), invalid);
            assertTrue(settings.allowedSettingInvalid(), invalid);
        }
        assertEquals(EnumSet.allOf(Row.class), EnumSet.copyOf(NexusCommandMeasurement.ISSUE_ORDER));
        assertEquals(16, NexusCommandMeasurement.ISSUE_ORDER.size());
        assertEquals(Row.N10, NexusCommandMeasurement.ISSUE_ORDER.get(0), "N10 first: feature state before everything");
        assertEquals(Row.N1, NexusCommandMeasurement.ISSUE_ORDER.get(1));
        assertEquals(List.of(Row.N10, Row.N1, Row.N2, Row.N4, Row.N5, Row.N6, Row.N7, Row.N8, Row.N9, Row.N11, Row.N12, Row.N13,
                Row.N14, Row.N15, Row.N16), new Settings("N1,N2,N4,N5,N6,N7,N8,N9,N10,N11,N12,N13,N14,N15,N16", null).allowedRows(),
                "N3 runs only when the setting names it (Nexus 7000)");
    }

    @Test
    void onlyAMeasurementOnlyClassZeroRowWithTheExactShapeResolves() {
        GateRow base = fixture().stream().filter(r -> r.gateId().equals(Row.N10.gateId())).findFirst().orElseThrow();
        for (SignOffState state : SignOffState.values()) {
            if (state == SignOffState.MEASUREMENT_ONLY) continue;
            GateRow other = copy(base, base.gateId(), base.canonicalCommandKey(), ActionClass.CLASS_0_READ, state, base.timeoutS());
            assertTrue(NexusCommandMeasurement.gate(Row.N10, registry(List.of(other))).isEmpty(), state.name());
        }
        assertTrue(NexusCommandMeasurement.gate(Row.N10, registry(List.of(copy(base, base.gateId(), base.canonicalCommandKey(),
                ActionClass.CLASS_1_RECOVERY_WRITE, SignOffState.MEASUREMENT_ONLY, base.timeoutS())))).isEmpty(), "a write class");
        assertTrue(NexusCommandMeasurement.gate(Row.N10, registry(List.of(copy(base, base.gateId(), base.canonicalCommandKey(),
                ActionClass.CLASS_0_READ, SignOffState.MEASUREMENT_ONLY, 300)))).isEmpty(), "another timeout");
        assertTrue(NexusCommandMeasurement.gate(Row.N10, registry(List.of(copy(base, "nxos_measure_other", base.canonicalCommandKey(),
                ActionClass.CLASS_0_READ, SignOffState.MEASUREMENT_ONLY, base.timeoutS())))).isEmpty(), "another gate id");
        assertTrue(NexusCommandMeasurement.gate(Row.N10, registry(List.of(base, base))).isEmpty(), "ambiguous: two rows");
        assertTrue(NexusCommandMeasurement.gate(Row.N10, registry(List.of())).isEmpty(), "no row");
        assertTrue(NexusCommandMeasurement.gate(Row.N10, null).isEmpty());
        assertTrue(NexusCommandMeasurement.gate(Row.N10, key -> { throw new IllegalStateException("database down"); }).isEmpty());
        assertTrue(NexusCommandMeasurement.gate(Row.N10, registry(List.of(base))).isPresent());
    }

    @Test
    void theIdentitySettingHoldsDigestsForTheIdentityRowsOnly() {
        String digest = "0123456789abcdef".repeat(4);
        Settings settings = new Settings("N1", "device-1:N1:" + digest.toUpperCase() + ",device-1:N2:" + digest
                + ",device-1:N5:" + digest + ",device-2:N1:not-a-digest,broken");
        assertEquals(Optional.of(digest), settings.identityDigest("device-1", Row.N1));
        assertEquals(Optional.of(digest), settings.identityDigest("device-1", Row.N2));
        assertEquals(Optional.empty(), settings.identityDigest("device-1", Row.N5), "not an identity row");
        assertEquals(Optional.empty(), settings.identityDigest("device-2", Row.N1), "not a digest");
        assertEquals(Optional.empty(), settings.identityDigest("device-3", Row.N1));
        assertFalse(Row.N10.identity());
        assertTrue(Row.N1.identity() && Row.N2.identity());
        assertFalse(Row.N7.json(), "N7 is the text brief (NQ-5)");
    }
}
