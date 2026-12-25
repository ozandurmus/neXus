package com.securityexpert.nexus.ui2.capability;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The 16 Cisco Nexus measurement rows (PO 2026-12-16; docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md section 2): the
 * fixture and the V396 migration carry exactly the proposal's literals, every row is a MEASUREMENT_ONLY class 0 read with no
 * retry, and the general resolver never resolves one (so no collection, diagnostic read or capability step can issue it).
 */
class NexusMeasurementGateTest {

    /** The proposal's section 2, copied by hand: row id -> literal and timeout. */
    static final Map<String, Object[]> PROPOSAL = new LinkedHashMap<>();
    static {
        PROPOSAL.put("n1", new Object[] {"show version | json", 30});
        PROPOSAL.put("n2", new Object[] {"show inventory | json", 30});
        PROPOSAL.put("n3", new Object[] {"show vdc | json", 30});
        PROPOSAL.put("n4", new Object[] {"show vrf | json", 30});
        PROPOSAL.put("n5", new Object[] {"show ip interface vrf all | json", 60});
        PROPOSAL.put("n6", new Object[] {"show ip route vrf all | json", 120});
        PROPOSAL.put("n7", new Object[] {"show hsrp brief", 30});
        PROPOSAL.put("n8", new Object[] {"show vrrp | json", 30});
        PROPOSAL.put("n9", new Object[] {"show vrrpv3 | json", 30});
        PROPOSAL.put("n10", new Object[] {"show feature | json", 30});
        PROPOSAL.put("n11", new Object[] {"show vpc | json", 30});
        PROPOSAL.put("n12", new Object[] {"show vpc role | json", 30});
        PROPOSAL.put("n13", new Object[] {"show ip access-lists | json", 120});
        PROPOSAL.put("n14", new Object[] {"show ip access-lists summary | json", 60});
        PROPOSAL.put("n15", new Object[] {"show object-group | json", 60});
        PROPOSAL.put("n16", new Object[] {"show ip policy vrf all | json", 30});
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(NexusMeasurementGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static List<GateRow> nexusRows() {
        // The regular read rows (V442, scope cisco_nxos_switch_read) are NxosSwitchReadGateTest's.
        return fixture().stream().filter(row -> row.vendor().equals("cisco_nxos")
                && row.platformRoleScope().equals("cisco_nxos_switch")).toList();
    }

    @Test
    void theFixtureHoldsExactlyTheSixteenProposalLiteralsAsMeasurementOnlyReads() {
        List<GateRow> rows = nexusRows();
        assertEquals(16, rows.size(), "exactly the 16 proposal rows, nothing else in the measurement scope");
        for (GateRow row : rows) {
            assertTrue(row.gateId().startsWith("nxos_measure_"), row.gateId());
            Object[] expected = PROPOSAL.get(row.gateId().substring("nxos_measure_".length()));
            assertTrue(expected != null, "a row the proposal does not name: " + row.gateId());
            assertEquals(expected[0], row.canonicalCommandKey(), row.gateId());
            assertEquals(expected[1], row.timeoutS(), row.gateId());
            assertEquals(SignOffState.MEASUREMENT_ONLY, row.signOffState(), row.gateId());
            assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            assertEquals("cisco_nxos_switch", row.platformRoleScope());
            assertEquals("exec", row.shellContext());
            assertEquals("SSH_INTERACTIVE", row.transportKind());
            assertEquals("none", row.retryRule(), "no retry");
            assertFalse(row.violatesWriteMarkerDenylist(), row.gateId());
        }
        assertEquals(PROPOSAL.size(), rows.stream().map(GateRow::gateId).distinct().count());
    }

    @Test
    void noRowChangesATerminalSettingOrTheConfiguration() {
        for (GateRow row : nexusRows()) {
            String literal = row.canonicalCommandKey().toLowerCase(Locale.ROOT);
            assertTrue(literal.startsWith("show "), row.gateId());
            for (String forbidden : List.of("terminal", "configure", "conf t", "copy", "switchto", "run ", "enable", ";",
                    "running-config", "\n")) {
                assertFalse(literal.contains(forbidden), row.gateId() + " contains " + forbidden);
            }
        }
    }

    @Test
    void theGeneralResolverNeverResolvesAMeasurementOnlyRow() {
        List<GateRow> rows = fixture();
        GateRegistryPort registry = key -> rows.stream().filter(row -> row.key().equals(key)).toList();
        for (GateRow row : nexusRows()) {
            GateResolution resolution = GateResolver.resolve(row.key(), Optional.of(ActionClass.CLASS_0_READ), registry);
            GateResolution.Unknown unknown = assertInstanceOf(GateResolution.Unknown.class, resolution, row.gateId());
            assertTrue(unknown.reason().contains("MEASUREMENT_ONLY"), unknown.reason());
            assertFalse(resolution.executionEligible(), row.gateId());
        }
    }

    @Test
    void theMigrationInsertsTheSameSixteenRowsAndAcceptsTheState() throws Exception {
        Path migrations = Paths.get(System.getProperty("user.dir")).getParent()
                .resolve("service/src/main/resources/db/migration");
        String sql;
        try (Stream<Path> files = Files.list(migrations)) {
            Path file = files.filter(p -> p.getFileName().toString().endsWith("__nexus_command_measurement.sql")).findFirst()
                    .orElseThrow();
            sql = Files.readString(file);
        }
        assertTrue(sql.contains("'MEASUREMENT_ONLY'"), "the sign-off check accepts the new state");
        for (GateRow row : nexusRows()) {
            String tuple = "('" + row.gateId() + "', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',\n     '"
                    + row.canonicalCommandKey() + "', 'read', 'MEASUREMENT_ONLY', " + row.timeoutS() + ", 'none',";
            assertTrue(sql.contains(tuple), "V396 row equals the fixture row: " + row.gateId());
        }
        assertEquals(16, sql.split("'MEASUREMENT_ONLY', ", -1).length - 1, "16 rows inserted");
    }
}
