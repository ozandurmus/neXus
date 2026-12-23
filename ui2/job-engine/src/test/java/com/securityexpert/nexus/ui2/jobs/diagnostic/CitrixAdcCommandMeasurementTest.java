package com.securityexpert.nexus.ui2.jobs.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.Settings;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/** The closed Citrix ADC measurement set: literal gate, per-row setting and issue order. */
class CitrixAdcCommandMeasurementTest {

    private static final String ALL = "N0a,N15,N5,N6,N7,N9,N11a,N11b,N12a,N12b,N12c,N12d,N13a,N13b,N0b";

    private static GateRegistryPort registry() {
        List<GateRow> rows = GateRegistryFixtureLoader.loadFromStream(CitrixAdcCommandMeasurementTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }

    @Test
    void everyRowResolvesAgainstItsOwnFixtureRowInTheProposalsOrder() {
        GateRegistryPort gates = registry();
        Settings all = new Settings(ALL);
        assertFalse(all.allowedSettingInvalid());
        assertEquals(CitrixAdcCommandMeasurement.ISSUE_ORDER, all.allowedRows());
        assertEquals(ALL, String.join(",", all.allowedRows().stream().map(Row::token).toList()), "proposal section 3 issue order");
        for (Row row : Row.values()) {
            var gate = CitrixAdcCommandMeasurement.gate(row, gates);
            assertTrue(gate.isPresent(), row.name());
            assertEquals(row.gateId(), gate.get().gateId());
            assertEquals(ActionClass.CLASS_0_READ, gate.get().actionClass());
            assertEquals(Optional.of(row), CitrixAdcCommandMeasurement.rowForLiteral(row.literal()));
            assertEquals(row.read() ? "GET" : "POST", row.method(), "only the session start and end are POSTs");
        }
        assertEquals("{\"login\":{\"username\":\"<USER>\",\"password\":\"<SECRET>\"}}",
                CitrixAdcCommandMeasurement.LOGIN_BODY_TEMPLATE);
        assertEquals("{\"logout\":{}}", CitrixAdcCommandMeasurement.LOGOUT_BODY);
        assertEquals("nsip", Row.N5.resource());
        assertEquals("nsmode", Row.N15.resource());
    }

    @Test
    void theSettingIsOffByDefaultAndNeedsBothSessionRows() {
        for (String off : new String[] {null, "", "  "}) {
            assertEquals(List.of(), new Settings(off).allowedRows());
            assertFalse(new Settings(off).allowedSettingInvalid());
        }
        assertEquals(List.of(), Settings.from(name -> null).allowedRows(), "unset in the environment: nothing runs");
        assertEquals(List.of(Row.N0A, Row.N0B), new Settings("N0b,N0a").allowedRows(), "a login and logout proof");
        assertEquals(List.of(Row.N0A, Row.N5, Row.N9, Row.N0B),
                Settings.from(Map.of("UI2_CITRIX_ADC_MEASURE_ALLOWED", "N9, N0b,N5,N0a")::get).allowedRows());
        for (String invalid : List.of("N0a", "N0b", "N5", "N0a,N5", "N5,N0b", "n0a,n0b", "N0a,N0b,N16", "N0a,N0b,N1",
                "N0a,N0b,ALL", "N0a;N0b", "*")) {
            Settings settings = new Settings(invalid);
            assertEquals(List.of(), settings.allowedRows(), invalid);
            assertTrue(settings.allowedSettingInvalid(), invalid);
        }
    }

    @Test
    void aRowNotNamedAndALiteralNotInTheSetAreNotIssuable() {
        GateRegistryPort gates = registry();
        Settings settings = new Settings("N0a,N5,N0b");
        assertTrue(CitrixAdcCommandMeasurement.issuable(Row.N5.literal(), settings, gates).isPresent());
        assertTrue(CitrixAdcCommandMeasurement.issuable(Row.N9.literal(), settings, gates).isEmpty());
        for (String literal : new String[] {null, "", "GET /nitro/v1/config/nsip", "GET /nitro/v1/config/nsrunningconfig",
                "GET /nitro/v1/config/nsconfig", "POST /nitro/v1/config/nsconfig?action=save", Row.N5.literal() + " ",
                Row.N5.literal().toLowerCase(java.util.Locale.ROOT), "DELETE /nitro/v1/config/nsip"}) {
            assertTrue(CitrixAdcCommandMeasurement.rowForLiteral(literal).isEmpty(), String.valueOf(literal));
            assertTrue(CitrixAdcCommandMeasurement.issuable(literal, new Settings(ALL), gates).isEmpty(), String.valueOf(literal));
        }
    }
}
