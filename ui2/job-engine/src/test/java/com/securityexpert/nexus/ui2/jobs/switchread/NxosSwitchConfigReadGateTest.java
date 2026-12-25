package com.securityexpert.nexus.ui2.jobs.switchread;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The configuration text read's one row (PO_DECISION_RECORD_2026_12_24_SWITCH_CONFIGURATION_TEXT): the approved literal byte
 * for byte, class 0, signed off, no retry, its own scope, in the fixture and in the migration.
 */
class NxosSwitchConfigReadGateTest {

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(NxosSwitchConfigReadGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    @Test
    void theOneLiteralIsTheApprovedOneByteForByte() {
        assertEquals("73686f772072756e6e696e672d636f6e666967",
                java.util.HexFormat.of().formatHex(NxosSwitchConfigRead.LITERAL.getBytes(StandardCharsets.UTF_8)));
        List<GateRow> rows = fixture().stream()
                .filter(r -> r.platformRoleScope().equals(NxosSwitchConfigRead.PLATFORM_ROLE_SCOPE)).toList();
        assertEquals(1, rows.size(), "one row under this scope");
        GateRow row = rows.get(0);
        assertEquals(NxosSwitchConfigRead.LITERAL, row.canonicalCommandKey());
        assertEquals(SignOffState.SIGNED_OFF, row.signOffState());
        assertEquals(ActionClass.CLASS_0_READ, row.actionClass());
        assertEquals("none", row.retryRule());
        GateRegistryPort registry = key -> fixture().stream().filter(r -> r.key().equals(key)).toList();
        assertTrue(NxosSwitchConfigRead.gate(registry).isPresent());
        assertFalse(NxosSwitchConfigRead.gate(key -> List.of()).isPresent(), "no row, no command");
    }

    @Test
    void theMigrationInsertsTheSameRowAndNoOther() throws Exception {
        Path migrations = Paths.get(System.getProperty("user.dir")).getParent()
                .resolve("service/src/main/resources/db/migration");
        String sql;
        try (Stream<Path> files = Files.list(migrations)) {
            sql = Files.readString(files.filter(p -> p.getFileName().toString().endsWith("__nxos_configuration_read.sql"))
                    .findFirst().orElseThrow());
        }
        String tuple = "('" + NxosSwitchConfigRead.GATE_ID + "', 'cisco_nxos', '" + NxosSwitchConfigRead.PLATFORM_ROLE_SCOPE
                + "', 'exec', 'SSH_INTERACTIVE',\n     '" + NxosSwitchConfigRead.LITERAL + "', 'read', 'SIGNED_OFF', "
                + NxosSwitchConfigRead.TIMEOUT_S + ", 'none',";
        assertTrue(sql.contains(tuple));
        assertEquals(1, sql.split("'SIGNED_OFF', ", -1).length - 1, "one row inserted");
    }

    @Test
    void onlyTheHeadersWrittenAnewOnEveryReadArePerRead() {
        assertTrue(NxosSwitchConfigRead.isPerReadHeader("!Time: Thu Dec 24 10:00:00 2026"));
        assertFalse(NxosSwitchConfigRead.isPerReadHeader("!Command: show running-config"));
        assertFalse(NxosSwitchConfigRead.isPerReadHeader("interface Ethernet1/1"));
    }
}
