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
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The gate rows of the Cisco router regular read (PO 2026-12-26, PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md): the
 * twenty literals of the record under their own scopes, signed off, class 0, no retry, and the same in the migration. The
 * trial's rows are proven by {@link RouterReadGateTest}.
 */
class RouterRegularReadGateTest {

    private static final Pattern RECORD_ROW = Pattern.compile(
            "^\\| *\\d+ *\\| *((?:XR|IO)\\d+) *\\| *`([^`]+)` *\\| *(\\d+) s *\\|$");

    private static Path ui2() {
        return Paths.get(System.getProperty("user.dir")).getParent();
    }

    private static List<String> approved() throws Exception {
        List<String> rows = new ArrayList<>();
        for (String line : Files.readAllLines(ui2().getParent()
                .resolve("docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md"))) {
            Matcher row = RECORD_ROW.matcher(line.strip());
            if (!row.matches()) continue;
            String id = row.group(1);
            String gate = (id.startsWith("XR") ? "iosxr_router_" : "ios_router_") + id.toLowerCase(Locale.ROOT);
            rows.add(gate + " | " + row.group(2) + " | " + row.group(3));
        }
        return rows;
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(RouterRegularReadGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static List<GateRow> regularRows() {
        return fixture().stream()
                .filter(row -> row.gateId().startsWith("iosxr_router_") || row.gateId().startsWith("ios_router_")).toList();
    }

    @Test
    void theFixtureHoldsTheTwentyLiteralsSignedOffUnderTheirOwnScopes() throws Exception {
        List<String> approved = approved();
        assertEquals(20, approved.size());
        List<GateRow> rows = regularRows();
        assertEquals(approved,
                rows.stream().map(r -> r.gateId() + " | " + r.canonicalCommandKey() + " | " + r.timeoutS()).toList());
        GateRegistryPort registry = key -> fixture().stream().filter(row -> row.key().equals(key)).toList();
        for (GateRow row : rows) {
            String vendor = row.gateId().startsWith("iosxr_") ? "cisco_iosxr" : "cisco_ios";
            assertEquals(vendor, row.vendor());
            assertEquals(vendor + "_router_read", row.platformRoleScope());
            assertEquals("exec", row.shellContext());
            assertEquals("SSH_INTERACTIVE", row.transportKind());
            assertEquals(SignOffState.SIGNED_OFF, row.signOffState(), row.gateId());
            assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            assertEquals("none", row.retryRule());
            assertFalse(row.violatesWriteMarkerDenylist(), row.gateId());
            assertTrue(row.maxFrequency().contains("06:00"), row.gateId());
            assertInstanceOf(GateResolution.Known.class,
                    GateResolver.resolve(row.key(), Optional.of(ActionClass.CLASS_0_READ), registry), row.gateId());
        }
    }

    @Test
    void theMigrationInsertsTheSameRows() throws Exception {
        String sql = Files.readString(ui2().resolve("service/src/main/resources/db/migration/V459__cisco_router_regular_read.sql"));
        for (GateRow row : regularRows()) {
            String tuple = "('" + row.gateId() + "', '" + row.vendor() + "', '" + row.platformRoleScope()
                    + "', 'exec', 'SSH_INTERACTIVE',\n     '" + row.canonicalCommandKey() + "', 'read', 'SIGNED_OFF', "
                    + row.timeoutS() + ", 'none',";
            assertTrue(sql.contains(tuple), "the migration row equals the fixture row: " + row.gateId());
        }
        assertEquals(20, sql.split("'SIGNED_OFF', ", -1).length - 1, "twenty rows inserted");
    }
}
