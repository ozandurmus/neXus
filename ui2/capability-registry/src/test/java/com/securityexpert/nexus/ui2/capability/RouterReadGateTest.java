package com.securityexpert.nexus.ui2.capability;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The twenty Cisco router read rows (PO 2026-12-26, PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md): the fixture and
 * the migration carry the literals of the record byte for byte and in its order, every row is a MEASUREMENT_ONLY class 0 read
 * with no retry, marked with that approval, and the general resolver never resolves one.
 */
class RouterReadGateTest {

    /** A row of the record's two literal tables: order, row id, literal, timeout. */
    private static final Pattern RECORD_ROW = Pattern.compile(
            "^\\| *\\d+ *\\| *((?:XR|IO)\\d+) *\\| *`([^`]+)` *\\| *(\\d+) s *\\|$");

    private static Path ui2() {
        return Paths.get(System.getProperty("user.dir")).getParent();
    }

    /** {@code gate id, literal, timeout} per row of the decision record, in its order. */
    private static List<String> approved() throws Exception {
        List<String> rows = new ArrayList<>();
        for (String line : Files.readAllLines(ui2().getParent()
                .resolve("docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md"))) {
            Matcher row = RECORD_ROW.matcher(line.strip());
            if (!row.matches()) continue;
            String id = row.group(1);
            String gate = (id.startsWith("XR") ? "iosxr_read_" : "ios_read_") + id.toLowerCase(java.util.Locale.ROOT);
            rows.add(gate + " | " + row.group(2) + " | " + row.group(3));
        }
        return rows;
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(RouterReadGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static List<GateRow> routerRows() {
        return fixture().stream()
                .filter(row -> row.gateId().startsWith("iosxr_read_") || row.gateId().startsWith("ios_read_")).toList();
    }

    @Test
    void theFixtureHoldsExactlyTheTwentyApprovedReadsAsMeasurementOnly() throws Exception {
        List<String> approved = approved();
        assertEquals(20, approved.size(), "eleven IOS XR and nine IOS rows in the record");
        List<GateRow> rows = routerRows();
        assertEquals(approved,
                rows.stream().map(r -> r.gateId() + " | " + r.canonicalCommandKey() + " | " + r.timeoutS()).toList());
        for (GateRow row : rows) {
            String vendor = row.gateId().startsWith("iosxr_") ? "cisco_iosxr" : "cisco_ios";
            assertEquals(vendor, row.vendor());
            assertEquals(vendor, row.platformRoleScope());
            assertEquals("exec", row.shellContext());
            assertEquals("SSH_INTERACTIVE", row.transportKind());
            assertEquals(SignOffState.MEASUREMENT_ONLY, row.signOffState(), row.gateId());
            assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            assertEquals("none", row.retryRule());
            assertFalse(row.violatesWriteMarkerDenylist(), row.gateId());
            assertTrue(row.sourceDocumentPointer().contains("PO APPROVED 2026-12-26"), row.gateId());
        }
    }

    @Test
    void theGeneralResolverNeverResolvesOne() {
        List<GateRow> rows = fixture();
        GateRegistryPort registry = key -> rows.stream().filter(row -> row.key().equals(key)).toList();
        for (GateRow row : routerRows()) {
            GateResolution resolution = GateResolver.resolve(row.key(), Optional.of(ActionClass.CLASS_0_READ), registry);
            assertInstanceOf(GateResolution.Unknown.class, resolution, row.gateId());
            assertFalse(resolution.executionEligible(), row.gateId());
        }
    }

    @Test
    void theMigrationInsertsTheSameTwentyRows() throws Exception {
        String sql;
        try (Stream<Path> files = Files.list(ui2().resolve("service/src/main/resources/db/migration"))) {
            sql = Files.readString(files.filter(p -> p.getFileName().toString().endsWith("__router_command_trial.sql"))
                    .findFirst().orElseThrow());
        }
        for (GateRow row : routerRows()) {
            String tuple = "('" + row.gateId() + "', '" + row.vendor() + "', '" + row.platformRoleScope()
                    + "', 'exec', 'SSH_INTERACTIVE',\n     '" + row.canonicalCommandKey() + "', 'read', 'MEASUREMENT_ONLY', "
                    + row.timeoutS() + ", 'none',\n     '" + quoted(row.maxFrequency()) + "',\n     '"
                    + quoted(row.sessionReuseRule()) + "',\n     '" + quoted(row.unsupportedBehaviorRef()) + "',\n     '"
                    + quoted(row.secretOutputRisk()) + "',\n";
            assertTrue(sql.contains(tuple), "the migration row equals the fixture row: " + row.gateId());
        }
        assertEquals(20, sql.split("'MEASUREMENT_ONLY', ", -1).length - 1, "twenty rows inserted");
        assertTrue(sql.contains("ON CONFLICT (gate_id) DO NOTHING"), "repeatable");
    }

    private static String quoted(String value) {
        return value.replace("'", "''");
    }
}
