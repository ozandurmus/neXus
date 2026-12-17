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
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.Settings;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/** The closed F5 BIG-IP measurement set: literal gate, per-row setting, approved order and the MEASUREMENT_ONLY-only resolver. */
class F5BigIpCommandMeasurementTest {

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(F5BigIpCommandMeasurementTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static GateRegistryPort registry(List<GateRow> rows) {
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }

    private static Settings all() {
        return new Settings("F0a,F1,F2,F3,F4,F5,F6,F7,F8,F9");
    }

    private static GateRow copy(GateRow row, String gateId, String literal, ActionClass actionClass, SignOffState state, int timeout) {
        return new GateRow(gateId, row.vendor(), row.platformRoleScope(), row.shellContext(), row.transportKind(), literal,
                actionClass, state, timeout, row.retryRule(), row.maxFrequency(), row.sessionReuseRule(),
                row.unsupportedBehaviorRef(), row.secretOutputRisk(), row.safeTelemetryFields(), row.sourceDocumentPointer());
    }

    @Test
    void theLiteralsAreTheProposalsExactRequestLines() {
        // F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md section 3, copied by hand.
        assertEquals("POST /mgmt/shared/authn/login", Row.F0A.literal());
        assertEquals("GET /mgmt/tm/net/self?$select=name,partition,fullPath,address,vlan,floating,trafficGroup", Row.F1.literal());
        assertEquals("GET /mgmt/tm/net/route?$select=name,partition,fullPath,network,gw,tmInterface,blackhole,pool", Row.F2.literal());
        assertEquals("GET /mgmt/tm/net/route-domain?$select=name,partition,fullPath,id,parent,strict,vlans", Row.F3.literal());
        assertEquals("GET /mgmt/tm/ltm/virtual?expandSubcollections=true", Row.F4.literal());
        assertEquals("GET /mgmt/tm/ltm/pool?expandSubcollections=true", Row.F5.literal());
        assertEquals("GET /mgmt/tm/ltm/snatpool?$select=name,partition,fullPath,members", Row.F6.literal());
        assertEquals("GET /mgmt/tm/ltm/snat-translation?$select=name,partition,fullPath,address", Row.F7.literal());
        assertEquals("GET /mgmt/tm/ltm/snat?$select=name,partition,fullPath,origins,translation,snatpool,automap,vlans,vlansEnabled,"
                + "vlansDisabled", Row.F8.literal());
        assertEquals("GET /mgmt/tm/ltm/nat?$select=name,partition,fullPath,originatingAddress,translationAddress,vlans,vlansEnabled,"
                + "vlansDisabled,enabled,disabled", Row.F9.literal());
        assertEquals("{\"username\":\"<USER>\",\"password\":\"<SECRET>\",\"loginProviderName\":\"tmos\"}",
                F5BigIpCommandMeasurement.LOGIN_BODY_TEMPLATE);
        assertEquals("application/json", F5BigIpCommandMeasurement.LOGIN_CONTENT_TYPE);
        for (Row row : Row.values()) {
            assertEquals(30, row.timeoutS(), row.name());
            assertEquals(row.session() ? "POST" : "GET", row.method(), "only F0a is a POST; no PUT, PATCH or DELETE");
            assertEquals(row.literal().contains("$select="), row.select(), row.name());
            assertFalse(row.literal().contains("$filter") || row.literal().contains("$top") || row.literal().contains("$skip"),
                    "no paging, no partition filter");
            assertFalse(row.literal().contains("/mgmt/tm/sys") || row.literal().contains("/mgmt/tm/util")
                    || row.literal().contains("/mgmt/tm/cm") || row.literal().contains("stats"), row.name());
        }
    }

    @Test
    void everyRowResolvesAgainstItsOwnFixtureRow() {
        GateRegistryPort gates = registry(fixture());
        for (Row row : Row.values()) {
            var gate = F5BigIpCommandMeasurement.gate(row, gates);
            assertTrue(gate.isPresent(), row.name());
            assertEquals(row.gateId(), gate.get().gateId());
            assertEquals(row.timeoutS(), gate.get().timeoutS());
            assertEquals(ActionClass.CLASS_0_READ, gate.get().actionClass());
            assertEquals(Optional.of(row), F5BigIpCommandMeasurement.rowForLiteral(row.literal()));
            assertTrue(F5BigIpCommandMeasurement.issuable(row.literal(), all(), gates).isPresent(), row.name());
        }
    }

    @Test
    void theGateRefusesEveryLiteralThatIsNotOneOfTheTen() {
        GateRegistryPort gates = registry(fixture());
        List<String> refused = new ArrayList<>(List.of(
                "GET /mgmt/tm/net/self", "GET /mgmt/tm/net/self?%24select=name,partition,fullPath,address,vlan,floating,trafficGroup",
                "GET /mgmt/tm/net/self?$select=name%2Cpartition%2CfullPath%2Caddress%2Cvlan%2Cfloating%2CtrafficGroup",
                "get /mgmt/tm/ltm/virtual?expandSubcollections=true", " GET /mgmt/tm/ltm/virtual?expandSubcollections=true",
                "GET /mgmt/tm/ltm/virtual?expandSubcollections=true ", "GET /mgmt/tm/ltm/virtual?expandSubcollections=true\n",
                "GET /mgmt/tm/ltm/virtual", "GET /mgmt/tm/ltm/pool?expandSubcollections=true&$top=50",
                "GET /mgmt/tm/ltm/pool?expandSubcollections=true&$filter=partition%20eq%20Common",
                "DELETE /mgmt/shared/authz/tokens", "GET /mgmt/shared/authz/tokens", "PATCH /mgmt/shared/authz/tokens/x",
                "POST /mgmt/tm/util/bash", "GET /mgmt/tm/sys/version", "GET /mgmt/tm/sys/running-config", "GET /mgmt/tm/ltm/rule",
                "GET /mgmt/tm/auth/partition", "GET /mgmt/tm/ltm/node", "GET /mgmt/tm/cm/device", "POST /mgmt/shared/authn/login ",
                "GET /mgmt/shared/authn/login", "/mgmt/tm/net/route", ""));
        refused.add(null);
        for (String literal : refused) {
            assertTrue(F5BigIpCommandMeasurement.rowForLiteral(literal).isEmpty(), String.valueOf(literal));
            assertTrue(F5BigIpCommandMeasurement.issuable(literal, all(), gates).isEmpty(), String.valueOf(literal));
        }
    }

    @Test
    void aRowNotNamedByTheSettingIsNotIssuable() {
        GateRegistryPort gates = registry(fixture());
        Settings settings = new Settings("F0a,F3");
        assertTrue(F5BigIpCommandMeasurement.issuable(Row.F0A.literal(), settings, gates).isPresent());
        assertTrue(F5BigIpCommandMeasurement.issuable(Row.F3.literal(), settings, gates).isPresent());
        for (Row row : Row.values()) {
            if (row == Row.F0A || row == Row.F3) continue;
            assertTrue(F5BigIpCommandMeasurement.issuable(row.literal(), settings, gates).isEmpty(), row.name());
        }
        for (Row row : Row.values()) {
            assertTrue(F5BigIpCommandMeasurement.issuable(row.literal(), new Settings(""), gates).isEmpty());
            assertTrue(F5BigIpCommandMeasurement.issuable(row.literal(), new Settings(null), gates).isEmpty());
            assertTrue(F5BigIpCommandMeasurement.issuable(row.literal(), null, gates).isEmpty());
        }
    }

    @Test
    void theSettingIsOffByDefaultAndRunsTheEnabledRowsInTheApprovedOrder() {
        assertEquals(List.of(), new Settings(null).allowedRows());
        assertEquals(List.of(), new Settings("  ").allowedRows());
        assertEquals(List.of(), Settings.from(name -> null).allowedRows(), "unset in the environment: nothing runs");
        assertEquals(List.of(Row.F0A), new Settings("F0a").allowedRows(), "F0a alone: the session start, no read");
        assertEquals(List.of(Row.F0A, Row.F3, Row.F1), new Settings("F1, F3,F0a").allowedRows(), "the approved order, not the setting's");
        assertEquals(List.of(Row.F0A, Row.F5, Row.F4), new Settings("F0a,F4,F5,F4").allowedRows());
        assertEquals(List.of(Row.F0A, Row.F2), Settings.from(Map.of("UI2_F5_MEASURE_ALLOWED", "F0a,F2")::get).allowedRows());
        for (String invalid : List.of("F10", "F0", "F0b", "f0a", "F0A", "f1", "F0a,foo", "F01", "ALL", "F0a;F1", "*",
                "F1", "F3,F1", "F8,F9")) {
            Settings settings = new Settings(invalid);
            assertEquals(List.of(), settings.allowedRows(), invalid);
            assertTrue(settings.allowedSettingInvalid(), invalid + ": unknown token, or a read without the F0a session row");
        }
        assertEquals(EnumSet.allOf(Row.class), EnumSet.copyOf(F5BigIpCommandMeasurement.ISSUE_ORDER));
        assertEquals(List.of(Row.F0A, Row.F3, Row.F1, Row.F2, Row.F7, Row.F6, Row.F5, Row.F4, Row.F8, Row.F9),
                F5BigIpCommandMeasurement.ISSUE_ORDER, "section 3.2 issue order");
        assertEquals(List.of(Row.F0A, Row.F3, Row.F1, Row.F2, Row.F7, Row.F6, Row.F5, Row.F4),
                new Settings("F0a,F1,F2,F3,F4,F5,F6,F7").allowedRows(), "F8 and F9 run only when the setting names them (FQ-3)");
    }

    @Test
    void onlyAMeasurementOnlyClassZeroRowWithTheExactShapeResolves() {
        GateRow base = fixture().stream().filter(r -> r.gateId().equals(Row.F1.gateId())).findFirst().orElseThrow();
        for (SignOffState state : SignOffState.values()) {
            if (state == SignOffState.MEASUREMENT_ONLY) continue;
            GateRow other = copy(base, base.gateId(), base.canonicalCommandKey(), ActionClass.CLASS_0_READ, state, base.timeoutS());
            assertTrue(F5BigIpCommandMeasurement.gate(Row.F1, registry(List.of(other))).isEmpty(), state.name());
        }
        assertTrue(F5BigIpCommandMeasurement.gate(Row.F1, registry(List.of(copy(base, base.gateId(), base.canonicalCommandKey(),
                ActionClass.CLASS_1_RECOVERY_WRITE, SignOffState.MEASUREMENT_ONLY, base.timeoutS())))).isEmpty(), "a write class");
        assertTrue(F5BigIpCommandMeasurement.gate(Row.F1, registry(List.of(copy(base, base.gateId(), base.canonicalCommandKey(),
                ActionClass.CLASS_0_READ, SignOffState.MEASUREMENT_ONLY, 300)))).isEmpty(), "another timeout");
        assertTrue(F5BigIpCommandMeasurement.gate(Row.F1, registry(List.of(copy(base, "f5_measure_other", base.canonicalCommandKey(),
                ActionClass.CLASS_0_READ, SignOffState.MEASUREMENT_ONLY, base.timeoutS())))).isEmpty(), "another gate id");
        assertTrue(F5BigIpCommandMeasurement.gate(Row.F1, registry(List.of(base, base))).isEmpty(), "ambiguous: two rows");
        assertTrue(F5BigIpCommandMeasurement.gate(Row.F1, registry(List.of())).isEmpty(), "no row");
        assertTrue(F5BigIpCommandMeasurement.gate(Row.F1, null).isEmpty());
        assertTrue(F5BigIpCommandMeasurement.gate(Row.F1, key -> { throw new IllegalStateException("database down"); }).isEmpty());
        assertTrue(F5BigIpCommandMeasurement.gate(Row.F1, registry(List.of(base))).isPresent());
    }

    @Test
    void theRowShapesFollowTheProposal() {
        assertTrue(Row.F0A.session());
        assertEquals("f5_measure_f0a", Row.F0A.gateId());
        assertEquals("F0a", Row.F0A.token());
        assertEquals("f5_measure_f9", Row.F9.gateId());
        assertEquals(Optional.of("membersReference"), Row.F5.expandedSubcollection());
        assertEquals(Optional.empty(), Row.F4.expandedSubcollection(), "F4 subcollection items are skipped, not named");
        assertFalse(Row.F4.select());
        assertFalse(Row.F5.select());
        assertTrue(Row.F6.select(), "C-4: F6 carries $select so free-text fields are not sent");
        for (Row row : Row.values()) {
            if (row.session()) continue;
            assertTrue(row.documentedKeys().contains("fullPath"), "C-3: every read keeps fullPath: " + row.name());
        }
    }
}
