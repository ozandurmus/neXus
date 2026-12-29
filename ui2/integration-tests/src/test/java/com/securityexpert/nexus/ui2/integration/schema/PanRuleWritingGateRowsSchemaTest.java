package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * V492: the Panorama lines of RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27 (FROZEN 2026-12-29). The new rows and the rows whose text
 * names the new use equal the committed fixture, and the migration is repeatable. P5 and P8 are not part of the new use.
 */
class PanRuleWritingGateRowsSchemaTest {

    static final List<String> NEW_READS = List.of("rule_change_q1", "rule_change_q2", "rule_change_q3", "rule_change_q4",
            "rule_change_q5");
    static final List<String> NEW_ROWS = List.of("rule_change_q1", "rule_change_q2", "rule_change_q3", "rule_change_q4",
            "rule_change_q5", "rule_change_a1", "rule_change_a2", "rule_change_a3", "rule_change_a4", "rule_change_a5",
            "rule_change_a6", "rule_change_a7", "rule_change_v1", "rule_change_v2");
    private static final List<String> NEW_USE = List.of("rule_change_p1", "rule_change_p2", "rule_change_p3", "rule_change_p4",
            "rule_change_p6", "rule_change_p7", "rule_change_p9");
    private static final String CONTRACT = "docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line ";

    @Test
    void theRowsMatchTheFixtureAndTheMigrationIsRepeatable() throws Exception {
        Map<String, GateRow> shipped;
        try (var stream = getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml")) {
            shipped = GateRegistryFixtureLoader.loadFromStream(stream).stream()
                    .filter(row -> row.gateId().startsWith("rule_change_"))
                    .collect(Collectors.toMap(GateRow::gateId, Function.identity()));
        }
        for (String id : NEW_ROWS) {
            GateRow row = shipped.get(id);
            assertNotNull(row, id);
            assertEquals(SignOffState.SIGNED_OFF, row.signOffState(), id);
            assertEquals(NEW_READS.contains(id) ? ActionClass.CLASS_0_READ : ActionClass.CLASS_3_CONFIGURATION_WRITE,
                    row.actionClass(), id);
            assertEquals(NEW_READS.contains(id) ? 120 : 60, row.timeoutS(), id);
            assertEquals("none", row.retryRule(), id);
            assertTrue(row.maxFrequency().contains("install and push stay prohibited"), id);
            assertTrue(row.sourceDocumentPointer().startsWith(CONTRACT), id);
        }
        for (GateRow row : shipped.values()) {
            assertEquals(NEW_USE.contains(row.gateId()), row.maxFrequency().contains("new use 2026-12-29"), row.gateId());
        }
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pan_rule_writing_gate_rows")) {
            try (var db = fixture.migrateConnection()) {
                for (String id : NEW_ROWS) assertRow(db, shipped.get(id));
                for (String id : NEW_USE) assertRow(db, shipped.get(id));
            }
            try (var resource = getClass().getResourceAsStream("/db/migration/V492__pan_rule_writing_gate_rows.sql")) {
                assertNotNull(resource);
                String sql = new String(resource.readAllBytes(), StandardCharsets.UTF_8);
                try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                    db.setAutoCommit(false);
                    statement.execute(sql);
                    for (String id : NEW_ROWS) assertRow(db, shipped.get(id));
                    for (String id : NEW_USE) assertRow(db, shipped.get(id));
                    db.rollback();
                }
            }
        }
    }

    private static void assertRow(Connection db, GateRow row) throws SQLException {
        for (String[] column : new String[][] {
                {"vendor", "palo_alto"}, {"platform_role_scope", "panorama"}, {"shell_context", "not_applicable"},
                {"transport_kind", "PAN_XML_API"}, {"canonical_command_key", row.gateId()},
                {"action_class", row.actionClass().id()}, {"sign_off_state", "SIGNED_OFF"},
                {"timeout_s", String.valueOf(row.timeoutS())}, {"retry_rule", row.retryRule()},
                {"max_frequency", row.maxFrequency()}, {"session_reuse_rule", row.sessionReuseRule()},
                {"unsupported_behavior_ref", row.unsupportedBehaviorRef()}, {"secret_output_risk", row.secretOutputRisk()},
                {"source_document_pointer", row.sourceDocumentPointer()}}) {
            assertEquals(column[1], scalar(db, "select " + column[0] + "::text from gate_registry where gate_id='"
                    + row.gateId() + "'"), row.gateId() + " " + column[0]);
        }
    }

    private static String scalar(Connection db, String sql) throws SQLException {
        try (var statement = db.createStatement(); var result = statement.executeQuery(sql)) {
            assertTrue(result.next());
            return result.getString(1);
        }
    }
}
