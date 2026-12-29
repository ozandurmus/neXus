package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.jobs.capability.PersistenceGateRegistryPort;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.gates.JooqGateRegistryDao;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;

/**
 * V469 on a migrated database, read by the real gate repository; this test inserts no row. {@code RuleChangeRequestGate}
 * itself lives in {@code worker-change}, which this module may not depend on: {@code RuleChangeRequestGateTest} runs it over
 * the committed fixture, and here the migrated rows are held equal to that fixture, field by field.
 */
class RuleChangeGateRowsPostgresTest {

    @Test
    void theMigratedRowsAreTheShippedRowsAndARemovedRowLeavesItsLineWithoutOne() throws Exception {
        Map<String, GateRow> shipped;
        try (var stream = getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml")) {
            shipped = GateRegistryFixtureLoader.loadFromStream(stream).stream()
                    .filter(row -> row.gateId().startsWith("rule_change_"))
                    .collect(Collectors.toMap(GateRow::gateId, row -> row));
        }
        // Every line of the program has a row; the rows of V492 have no line yet (PanRuleWritingGateRowsSchemaTest).
        assertEquals(Stream.concat(Arrays.stream(RuleChangeRequestLine.values()).map(RuleChangeRequestLine::gateId),
                PanRuleWritingGateRowsSchemaTest.NEW_ROWS.stream()).collect(Collectors.toSet()), shipped.keySet());
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_gate_rows")) {
            var gates = new PersistenceGateRegistryPort(new JooqGateRegistryDao(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES))));
            for (RuleChangeRequestLine line : RuleChangeRequestLine.values()) {
                assertEquals(List.of(withoutTelemetry(shipped.get(line.gateId()))), gates.findByCanonicalKey(key(line)),
                        line.name());
                assertEquals(SignOffState.SIGNED_OFF, shipped.get(line.gateId()).signOffState(), line.name());
                assertEquals(line.actionClass(), shipped.get(line.gateId()).actionClass(), line.name());
            }
            try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                // The repository does not read this column, so it is compared in the database.
                try (var same = statement.executeQuery("select count(*) from gate_registry where gate_id like "
                        + "'rule\\_change\\_%' and safe_telemetry_fields = '[\"outcome\", \"reason\"]'::jsonb")) {
                    assertTrue(same.next());
                    assertEquals(shipped.size(), same.getInt(1));
                }
                shipped.values().forEach(row -> assertEquals(List.of("outcome", "reason"), row.safeTelemetryFields()));
                statement.execute("select set_config('app.actor_fingerprint', 'synthetic-actor', false), "
                        + "set_config('app.action_id', 'synthetic_row_removal', false)");
                assertEquals(1, statement.executeUpdate("delete from gate_registry where gate_id = 'rule_change_p5'"));
            }
            for (RuleChangeRequestLine line : RuleChangeRequestLine.values()) {
                assertEquals(line == RuleChangeRequestLine.P5 ? 0 : 1, gates.findByCanonicalKey(key(line)).size(),
                        line.name());
            }
        }
    }

    private static GateRow withoutTelemetry(GateRow row) {
        return new GateRow(row.gateId(), row.vendor(), row.platformRoleScope(), row.shellContext(), row.transportKind(),
                row.canonicalCommandKey(), row.actionClass(), row.signOffState(), row.timeoutS(), row.retryRule(),
                row.maxFrequency(), row.sessionReuseRule(), row.unsupportedBehaviorRef(), row.secretOutputRisk(),
                List.of(), row.sourceDocumentPointer());
    }

    private static CanonicalCommandKey key(RuleChangeRequestLine line) {
        return new CanonicalCommandKey(line.vendor().value(), line.platformRoleScope(),
                RuleChangeRequestLine.SHELL_CONTEXT, line.transportKind(), line.gateId());
    }
}
