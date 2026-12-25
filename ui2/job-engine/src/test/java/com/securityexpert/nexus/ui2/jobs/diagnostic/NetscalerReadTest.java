package com.securityexpert.nexus.ui2.jobs.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The approved NetScaler requests are byte for byte those of NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1: in the
 * code, in the gate fixture and in the gate migration, in the contract's order, and nothing else.
 */
class NetscalerReadTest {

    private static final Path REPOSITORY = Paths.get(System.getProperty("user.dir")).getParent().getParent();

    /** The rows of the contract's section 3.1 table: request id -> literal. */
    private static Map<String, String> contract() throws Exception {
        String text = Files.readString(REPOSITORY.resolve("docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md"),
                StandardCharsets.UTF_8);
        String section = text.substring(text.indexOf("### 3.1 "), text.indexOf("### 3.2 "));
        Matcher row = Pattern.compile("(?m)^\\| \\d+ \\| (N\\d+[a-d]?) \\| `((?:GET|POST) /nitro/[^`]+)`").matcher(section);
        Map<String, String> rows = new LinkedHashMap<>();
        while (row.find()) rows.put(row.group(1), row.group(2));
        return rows;
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(NetscalerReadTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    @Test
    void theCodeSendsExactlyTheFifteenContractLiteralsInTheContractOrder() throws Exception {
        Map<String, String> contract = contract();
        assertEquals(15, contract.size(), "the contract table was read");
        assertEquals(List.copyOf(contract.keySet()), NetscalerRead.ISSUE_ORDER.stream().map(Row::token).toList());
        assertEquals(List.copyOf(contract.values()), NetscalerRead.ISSUE_ORDER.stream().map(Row::literal).toList());
        assertEquals(List.of(Row.N0A, Row.N15, Row.N0B), NetscalerRead.CONFIRM_ROWS);
        assertEquals(ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC, NetscalerRead.CONFIRM_CAPABILITY);
        assertTrue(ConfirmCapabilityIds.isConfirmCapability(NetscalerRead.CONFIRM_CAPABILITY), "admissible against a DRAFT unit");
        assertFalse(ConfirmCapabilityIds.isConfirmCapability(NetscalerRead.CAPABILITY), "the read needs an enrolled unit");
    }

    @Test
    void theFixtureHoldsOneSignedOffRowPerRequestAndTheGateResolvesOnlyThose() throws Exception {
        List<GateRow> rows = fixture().stream().filter(r -> r.gateId().startsWith("citrix_read_")).toList();
        assertEquals(List.copyOf(contract().values()), rows.stream().map(GateRow::canonicalCommandKey).toList());
        assertEquals(rows.size(), fixture().stream()
                .filter(r -> NetscalerRead.PLATFORM_ROLE_SCOPE.equals(r.platformRoleScope())).count());
        for (GateRow row : rows) {
            assertEquals(SignOffState.SIGNED_OFF, row.signOffState(), row.gateId());
            assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            assertEquals(30, row.timeoutS(), row.gateId());
            assertEquals("none", row.retryRule(), row.gateId());
            assertFalse(row.violatesWriteMarkerDenylist(), row.gateId());
        }
        List<GateRow> all = fixture();
        GateRegistryPort registry = key -> all.stream().filter(r -> r.key().equals(key)).toList();
        for (Row row : Row.values()) assertTrue(NetscalerRead.gate(row, registry).isPresent(), row.name());
        // The measurement gate does not open the regular read.
        GateRegistryPort measurementOnly = key -> all.stream().filter(r -> r.gateId().startsWith("citrix_measure_"))
                .filter(r -> r.key().equals(key)).toList();
        for (Row row : Row.values()) assertTrue(NetscalerRead.gate(row, measurementOnly).isEmpty(), row.name());
    }

    @Test
    void theMigrationInsertsTheSameRows() throws Exception {
        String sql;
        try (Stream<Path> files = Files.list(REPOSITORY.resolve("ui2/service/src/main/resources/db/migration"))) {
            sql = Files.readString(files.filter(p -> p.getFileName().toString().endsWith("__netscaler_topology_read.sql"))
                    .findFirst().orElseThrow());
        }
        List<String> inserted = new ArrayList<>();
        Matcher tuple = Pattern.compile("\\('(citrix_read_[a-z0-9]+)', ").matcher(sql);
        while (tuple.find()) inserted.add(tuple.group(1));
        assertEquals(NetscalerRead.ISSUE_ORDER.stream().map(NetscalerRead::gateId).toList(), inserted);
        for (GateRow row : fixture().stream().filter(r -> r.gateId().startsWith("citrix_read_")).toList()) {
            String expected = "('" + row.gateId() + "', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',\n     '"
                    + row.canonicalCommandKey() + "', 'read', 'SIGNED_OFF', 30, 'none',\n     '"
                    + row.maxFrequency().replace("'", "''") + "',\n     '" + row.sessionReuseRule().replace("'", "''") + "',\n     '"
                    + row.unsupportedBehaviorRef().replace("'", "''") + "',\n     '" + row.secretOutputRisk().replace("'", "''")
                    + "',\n";
            assertTrue(sql.contains(expected), "the migration row equals the fixture row: " + row.gateId());
        }
    }
}
