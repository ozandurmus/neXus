package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;

/** V489: the Palo Alto rule hit-count row changes its session reuse text only and matches the committed fixture. */
class PanHitCountFourFirewallsSchemaTest {
    private static final String GATE = "pan_policy_rule_hit_count";

    @Test
    void theRowMatchesTheFixtureAndTheMigrationIsRepeatable() throws Exception {
        GateRow row;
        try (var stream = getClass().getClassLoader().getResourceAsStream("capabilities/gate_registry_fixture.yaml")) {
            row = GateRegistryFixtureLoader.loadFromStream(stream).stream().filter(r -> r.gateId().equals(GATE)).findFirst().orElseThrow();
        }
        assertEquals("existing authenticated transport and member credential; serial per firewall; at most 4 firewalls at a time (PO 2026-12-29)",
                row.sessionReuseRule());
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pan_hit_count_four_firewalls")) {
            try (var resource = getClass().getResourceAsStream("/db/migration/V489__pan_hit_count_four_firewalls.sql")) {
                assertNotNull(resource);
                String sql = new String(resource.readAllBytes(), StandardCharsets.UTF_8);
                try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                    db.setAutoCommit(false); statement.execute(sql); statement.execute(sql); db.rollback();
                }
            }
            try (var db = fixture.migrateConnection()) {
                for (String[] column : new String[][] {
                        {"session_reuse_rule", row.sessionReuseRule()}, {"canonical_command_key", row.canonicalCommandKey()},
                        {"action_class", "read"}, {"sign_off_state", "SIGNED_OFF"}, {"timeout_s", "60"},
                        {"retry_rule", row.retryRule()}, {"max_frequency", row.maxFrequency()},
                        {"source_document_pointer", row.sourceDocumentPointer()}})
                    assertEquals(column[1], scalar(db, "select " + column[0] + "::text from gate_registry where gate_id='" + GATE + "'"), column[0]);
            }
        }
    }

    private static String scalar(Connection db, String sql) throws SQLException {
        try (var statement = db.createStatement(); var result = statement.executeQuery(sql)) {
            assertTrue(result.next());
            return result.getString(1);
        }
    }
}
