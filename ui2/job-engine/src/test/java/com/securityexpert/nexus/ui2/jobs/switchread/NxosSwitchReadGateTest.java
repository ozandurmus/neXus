package com.securityexpert.nexus.ui2.jobs.switchread;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
 * The regular switch read's rows: the fixture and the migration hold exactly the eight literals of
 * SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1, byte for byte, in issue order, class 0, signed off.
 */
class NxosSwitchReadGateTest {

    /** The contract's table, copied by hand: literal and timeout in issue order. */
    private static final List<String> CONTRACT = List.of("show version | json@30", "show inventory | json@30",
            "show feature | json@30", "show vdc | json@30", "show vrf | json@30", "show ip interface vrf all | json@60",
            "show ip route vrf all | json@120", "show hsrp brief@30");

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(NxosSwitchReadGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    @Test
    void theEnumAndTheFixtureHoldExactlyTheContractLiterals() {
        assertEquals(CONTRACT, Stream.of(NxosSwitchRead.Row.values()).map(r -> r.literal() + "@" + r.timeoutS()).toList());
        List<GateRow> rows = fixture().stream()
                .filter(r -> r.platformRoleScope().equals(NxosSwitchRead.PLATFORM_ROLE_SCOPE)).toList();
        assertEquals(CONTRACT, rows.stream().map(r -> r.canonicalCommandKey() + "@" + r.timeoutS()).toList());
        for (GateRow row : rows) {
            assertEquals(SignOffState.SIGNED_OFF, row.signOffState(), row.gateId());
            assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            assertEquals("none", row.retryRule(), row.gateId());
        }
        GateRegistryPort registry = key -> fixture().stream().filter(r -> r.key().equals(key)).toList();
        for (NxosSwitchRead.Row row : NxosSwitchRead.Row.values()) {
            assertTrue(NxosSwitchRead.gate(row, registry).isPresent(), row.name());
        }
    }

    @Test
    void theMigrationInsertsTheSameEightRows() throws Exception {
        Path migrations = Paths.get(System.getProperty("user.dir")).getParent()
                .resolve("service/src/main/resources/db/migration");
        String sql;
        try (Stream<Path> files = Files.list(migrations)) {
            sql = Files.readString(files.filter(p -> p.getFileName().toString().endsWith("__nxos_switch_regular_read.sql"))
                    .findFirst().orElseThrow());
        }
        for (NxosSwitchRead.Row row : NxosSwitchRead.Row.values()) {
            String tuple = "('" + row.gateId() + "', 'cisco_nxos', 'cisco_nxos_switch_read', 'exec', 'SSH_INTERACTIVE',\n     '"
                    + row.literal() + "', 'read', 'SIGNED_OFF', " + row.timeoutS() + ", 'none',";
            assertTrue(sql.contains(tuple), row.gateId());
        }
        assertEquals(8, sql.split("'SIGNED_OFF', ", -1).length - 1, "eight rows inserted");
    }
}
