package com.securityexpert.nexus.ui2.capability;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The ten F5 BIG-IP SSH measurement rows (PO 2026-12-24, PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md): the fixture and
 * the V437 migration carry the approved literals, every row is a MEASUREMENT_ONLY class 0 read with no retry, marked with that
 * approval, and the general resolver never resolves one.
 */
class F5BigIpSshMeasurementGateTest {

    private static final List<String> APPROVED = List.of("show sys version", "list auth partition",
            "list net route-domain id parent partition strict vlans", "list net self", "list net route",
            "show net route static dynamic field-fmt", "list ltm virtual recursive", "list ltm pool recursive",
            "list ltm snatpool recursive", "list ltm snat-translation recursive");

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(F5BigIpSshMeasurementGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static List<GateRow> sshRows() {
        return fixture().stream().filter(row -> row.gateId().startsWith("f5_ssh_measure_")).toList();
    }

    @Test
    void theFixtureHoldsExactlyTheTenApprovedReadsAsMeasurementOnly() {
        List<GateRow> rows = sshRows();
        assertEquals(APPROVED, rows.stream().map(GateRow::canonicalCommandKey).toList());
        for (GateRow row : rows) {
            assertEquals("f5_bigip", row.vendor());
            assertEquals("f5_bigip_ltm", row.platformRoleScope());
            assertEquals("tmsh", row.shellContext());
            assertEquals("SSH_INTERACTIVE", row.transportKind());
            assertEquals(SignOffState.MEASUREMENT_ONLY, row.signOffState(), row.gateId());
            assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            assertEquals("none", row.retryRule());
            assertFalse(row.violatesWriteMarkerDenylist(), row.gateId());
            assertTrue(row.maxFrequency().contains("UI2_F5_SSH_MEASURE_ALLOWED"), row.gateId());
            assertTrue(row.sourceDocumentPointer().contains("PO APPROVED 2026-12-24"), row.gateId());
        }
    }

    @Test
    void theGeneralResolverNeverResolvesOne() {
        List<GateRow> rows = fixture();
        GateRegistryPort registry = key -> rows.stream().filter(row -> row.key().equals(key)).toList();
        for (GateRow row : sshRows()) {
            GateResolution resolution = GateResolver.resolve(row.key(), Optional.of(ActionClass.CLASS_0_READ), registry);
            assertInstanceOf(GateResolution.Unknown.class, resolution, row.gateId());
            assertFalse(resolution.executionEligible(), row.gateId());
        }
    }

    @Test
    void theMigrationInsertsTheSameTenRows() throws Exception {
        Path migrations = Paths.get(System.getProperty("user.dir")).getParent()
                .resolve("service/src/main/resources/db/migration");
        String sql;
        try (Stream<Path> files = Files.list(migrations)) {
            sql = Files.readString(files.filter(p -> p.getFileName().toString().endsWith("__f5_bigip_ssh_measurement.sql"))
                    .findFirst().orElseThrow());
        }
        for (GateRow row : sshRows()) {
            String tuple = "('" + row.gateId() + "', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',\n     '"
                    + row.canonicalCommandKey() + "', 'read', 'MEASUREMENT_ONLY', " + row.timeoutS() + ", 'none',\n     '"
                    + row.maxFrequency().replace("'", "''") + "',\n     '" + row.sessionReuseRule().replace("'", "''") + "',\n     '"
                    + row.unsupportedBehaviorRef().replace("'", "''") + "',\n     '"
                    + row.secretOutputRisk().replace("'", "''") + "',\n";
            assertTrue(sql.contains(tuple), "V437 row equals the fixture row: " + row.gateId());
        }
        assertEquals(10, sql.split("'MEASUREMENT_ONLY', ", -1).length - 1, "ten rows inserted");
        assertTrue(sql.contains("ON CONFLICT (gate_id) DO NOTHING"), "repeatable");
    }
}
