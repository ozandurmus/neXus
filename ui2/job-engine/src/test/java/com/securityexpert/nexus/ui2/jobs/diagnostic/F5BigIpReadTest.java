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
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.Row;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The approved F5 commands are byte for byte those of F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1: in the code, in
 * the gate fixture and in the gate migration, in the contract's order, and nothing else.
 */
class F5BigIpReadTest {

    private static final Path REPOSITORY = Paths.get(System.getProperty("user.dir")).getParent().getParent();

    private record Contracted(String literal, int timeoutS) {
    }

    /** The rows of the contract's section 4.1 table: row id -> literal and timeout. */
    private static Map<String, Contracted> contract() throws Exception {
        String text = Files.readString(REPOSITORY.resolve("docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md"),
                StandardCharsets.UTF_8);
        String section = text.substring(text.indexOf("### 4.1 "), text.indexOf("### 4.2 "));
        Matcher row = Pattern.compile("(?m)^\\| \\d+ \\| (S\\d+) \\| `([^`]+)` \\| (\\d+) s \\|").matcher(section);
        Map<String, Contracted> rows = new LinkedHashMap<>();
        while (row.find()) rows.put(row.group(1), new Contracted(row.group(2), Integer.parseInt(row.group(3))));
        return rows;
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(F5BigIpReadTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static List<GateRow> readRows() {
        return fixture().stream().filter(r -> r.gateId().startsWith("f5_read_")).toList();
    }

    @Test
    void theFixtureHoldsExactlyTheTenContractCommandsInTheContractOrder() throws Exception {
        Map<String, Contracted> contract = contract();
        assertEquals(10, contract.size(), "the contract table was read");
        assertEquals(List.copyOf(contract.keySet()), F5BigIpSshMeasurement.ISSUE_ORDER.stream().map(Row::name).toList());
        List<GateRow> rows = readRows();
        assertEquals(contract.values().stream().map(Contracted::literal).toList(),
                rows.stream().map(GateRow::canonicalCommandKey).toList());
        assertEquals(contract.values().stream().map(Contracted::timeoutS).toList(), rows.stream().map(GateRow::timeoutS).toList());
        assertEquals(rows.size(), fixture().stream()
                .filter(r -> F5BigIpRead.PLATFORM_ROLE_SCOPE.equals(r.platformRoleScope())).count());
        for (GateRow row : rows) {
            assertEquals(SignOffState.SIGNED_OFF, row.signOffState(), row.gateId());
            assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            assertEquals("none", row.retryRule(), row.gateId());
            assertFalse(row.violatesWriteMarkerDenylist(), row.gateId());
        }
    }

    @Test
    void theConfirmIsS1AloneAndOnlyItIsAdmissibleAgainstADraftUnit() {
        assertEquals(List.of(Row.S1), F5BigIpRead.CONFIRM_ROWS);
        assertEquals(ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP, F5BigIpRead.CONFIRM_CAPABILITY);
        assertTrue(ConfirmCapabilityIds.isConfirmCapability(F5BigIpRead.CONFIRM_CAPABILITY));
    }

    @Test
    void theReadAndTheConfirmAreTheLoginJobsAndBothAreAdmissibleAgainstAnF5() {
        assertEquals("f5_bigip_topology_read", F5BigIpRead.CAPABILITY);
        assertFalse(ConfirmCapabilityIds.isConfirmCapability(F5BigIpRead.CAPABILITY));
        assertEquals(List.of(F5BigIpRead.CONFIRM_CAPABILITY, F5BigIpRead.CAPABILITY, F5BigIpSshMeasurement.CAPABILITY),
                F5BigIpRead.LOGIN_JOB_TYPES);
        assertTrue(F5BigIpRead.DEVICE_CAPABILITIES.containsAll(F5BigIpRead.LOGIN_JOB_TYPES));
    }

    @Test
    void theRegularGateResolvesOnlyTheSignedOffRows() {
        List<GateRow> all = fixture();
        GateRegistryPort registry = key -> all.stream().filter(r -> r.key().equals(key)).toList();
        for (Row row : Row.values()) assertTrue(F5BigIpRead.gate(row, registry).isPresent(), row.name());
        // The measurement rows do not open the regular read, and the regular rows do not open the measurement.
        GateRegistryPort measurementOnly = key -> all.stream().filter(r -> r.gateId().startsWith("f5_ssh_measure_"))
                .filter(r -> r.key().equals(key)).toList();
        GateRegistryPort regularOnly = key -> readRows().stream().filter(r -> r.key().equals(key)).toList();
        for (Row row : Row.values()) {
            assertTrue(F5BigIpRead.gate(row, measurementOnly).isEmpty(), row.name());
            assertTrue(F5BigIpSshMeasurement.gate(row, regularOnly).isEmpty(), row.name());
        }
    }

    @Test
    void theMigrationInsertsTheSameRows() throws Exception {
        String sql;
        try (Stream<Path> files = Files.list(REPOSITORY.resolve("ui2/service/src/main/resources/db/migration"))) {
            sql = Files.readString(files.filter(p -> p.getFileName().toString().endsWith("__f5_bigip_confirm.sql"))
                    .findFirst().orElseThrow());
        }
        List<String> inserted = new ArrayList<>();
        Matcher tuple = Pattern.compile("\\('(f5_read_[a-z0-9]+)', ").matcher(sql);
        while (tuple.find()) inserted.add(tuple.group(1));
        assertEquals(F5BigIpSshMeasurement.ISSUE_ORDER.stream().map(F5BigIpRead::gateId).toList(), inserted);
        for (GateRow row : readRows()) {
            String expected = "('" + row.gateId() + "', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',\n     '"
                    + row.canonicalCommandKey() + "', 'read', 'SIGNED_OFF', " + row.timeoutS() + ", 'none',\n     '"
                    + row.maxFrequency().replace("'", "''") + "',\n     '" + row.sessionReuseRule().replace("'", "''") + "',\n     '"
                    + row.unsupportedBehaviorRef().replace("'", "''") + "',\n     '" + row.secretOutputRisk().replace("'", "''")
                    + "',\n";
            assertTrue(sql.contains(expected), "the migration row equals the fixture row: " + row.gateId());
        }
    }
}
