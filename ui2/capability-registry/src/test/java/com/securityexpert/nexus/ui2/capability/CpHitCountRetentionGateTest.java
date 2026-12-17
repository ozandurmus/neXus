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
 * The one Check Point hit-count retention measurement row (PO 2026-12-16; docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md
 * section 2): the fixture and the V404 migration carry exactly the proposal's literal as a MEASUREMENT_ONLY class 0 read with no retry,
 * and the general resolver never resolves it, so no collection or capability step can issue it.
 */
class CpHitCountRetentionGateTest {
    private static final String GATE_ID = "cp_policy_global_properties_hit_count";
    private static final String LITERAL = "mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties";

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(CpHitCountRetentionGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static GateRow row() {
        List<GateRow> rows = fixture().stream().filter(r -> r.gateId().equals(GATE_ID)).toList();
        assertEquals(1, rows.size());
        return rows.get(0);
    }

    @Test
    void theFixtureRowIsTheProposalLiteralAsAMeasurementOnlyRead() {
        GateRow row = row();
        assertEquals(LITERAL, row.canonicalCommandKey());
        assertEquals("check_point", row.vendor());
        assertEquals("cp_multi_domain_server", row.platformRoleScope());
        assertEquals("expert", row.shellContext());
        assertEquals("SSH_EXEC", row.transportKind());
        assertEquals(SignOffState.MEASUREMENT_ONLY, row.signOffState());
        assertEquals(ActionClass.CLASS_0_READ, row.actionClass());
        assertEquals(30, row.timeoutS());
        assertEquals("none", row.retryRule());
        assertFalse(row.violatesWriteMarkerDenylist());
    }

    @Test
    void theGeneralResolverNeverResolvesIt() {
        List<GateRow> rows = fixture();
        GateRegistryPort registry = key -> rows.stream().filter(r -> r.key().equals(key)).toList();
        GateResolution resolution = GateResolver.resolve(row().key(), Optional.of(ActionClass.CLASS_0_READ), registry);
        GateResolution.Unknown unknown = assertInstanceOf(GateResolution.Unknown.class, resolution);
        assertTrue(unknown.reason().contains("MEASUREMENT_ONLY"), unknown.reason());
        assertFalse(resolution.executionEligible());
    }

    @Test
    void theMigrationInsertsTheSameRowAndWidensTheSourceList() throws Exception {
        Path migrations = Paths.get(System.getProperty("user.dir")).getParent().resolve("service/src/main/resources/db/migration");
        String sql;
        try (Stream<Path> files = Files.list(migrations)) {
            sql = Files.readString(files.filter(p -> p.getFileName().toString().endsWith("__cp_hitcount_retention_measurement.sql"))
                    .findFirst().orElseThrow());
        }
        GateRow row = row();
        String tuple = "('" + GATE_ID + "', 'check_point', 'cp_multi_domain_server', 'expert', 'SSH_EXEC',\n     '"
                + row.canonicalCommandKey().replace("'", "''") + "', 'read', 'MEASUREMENT_ONLY', 30, 'none',";
        assertTrue(sql.contains(tuple), "the V404 row equals the fixture row");
        assertEquals(1, sql.split("'MEASUREMENT_ONLY', ", -1).length - 1, "exactly one row inserted");
        assertTrue(sql.contains("'cp_spike_layout_review', '" + GATE_ID + "'"), "the measurement source is accepted");
    }
}
