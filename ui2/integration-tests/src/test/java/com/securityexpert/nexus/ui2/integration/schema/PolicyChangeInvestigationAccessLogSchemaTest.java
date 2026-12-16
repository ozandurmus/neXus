package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeInvestigationAccessRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeInvestigationAccessRepository.Access;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * V395 (PO decision PCI-2; POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md sections 4.3 and 9, FROZEN) on a real
 * PostgreSQL 16: the access table is append-only for the application role, every insert writes exactly one audit_log row under
 * the action id of its kind with sanitized columns only, and the CHECKs refuse free text and the wrong shape for each kind.
 */
class PolicyChangeInvestigationAccessLogSchemaTest {
    private static Ui2PostgresFixture fixture;
    private static final String HMAC = "ab".repeat(32);

    @BeforeAll static void migrate() { fixture = Ui2PostgresFixture.createAndMigrate("policy_change_investigation_access"); }
    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    private static PolicyChangeInvestigationAccessRepository repository(Connection db) {
        return new PolicyChangeInvestigationAccessRepository(new JooqTransactionBoundary(DSL.using(db, SQLDialect.POSTGRES)));
    }

    private static int count(Connection db, String sql) throws SQLException {
        try (var s = db.createStatement(); var r = s.executeQuery(sql)) { assertTrue(r.next()); return r.getInt(1); }
    }

    @Test void eachKindWritesOneAuditRowUnderItsOwnActionWithSanitizedColumns() throws Exception {
        try (Connection db = fixture.appConnection()) {
            var repo = repository(db);
            Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
            long run = repo.record(new Access("synthetic-actor-fp", "RUN", true, start, end, "Europe/Berlin", List.of("p-synthetic-1", "p-synthetic-2"),
                1, HMAC, null, "{\"grade\":\"UNKNOWN\",\"includeInitial\":false}", 3));
            long export = repo.record(new Access("synthetic-actor-fp", "EXPORT_CSV", false, start, end, "UTC", List.of("p-synthetic-1"),
                0, null, null, "{\"includeInitial\":false}", 0));
            long candidates = repo.record(new Access("synthetic-actor-fp", "ACTOR_CANDIDATES", false, null, null, null, null, null, null, 42L, "{}", null));
            assertTrue(run < export && export < candidates);
            assertEquals(1, count(db, "select count(*) from audit_log where table_name = 'policy_change_investigation_access_log' and row_pk = '" + run
                + "' and action_id = 'policy_change_investigation_read' and actor_fingerprint = 'synthetic-actor-fp' and operation = 'INSERT'"));
            assertEquals(1, count(db, "select count(*) from audit_log where table_name = 'policy_change_investigation_access_log' and row_pk = '" + export
                + "' and action_id = 'policy_change_investigation_export'"));
            assertEquals(1, count(db, "select count(*) from audit_log where table_name = 'policy_change_investigation_access_log' and row_pk = '" + candidates
                + "' and action_id = 'policy_change_investigation_actor_candidates' and (after_state->>'revision_id')::bigint = 42"));
            assertEquals(1, count(db, "select count(*) from audit_log where row_pk = '" + run + "' and table_name = 'policy_change_investigation_access_log' "
                + "and after_state->>'projection_mode' = 'MASKED' and after_state->'policy_ids' = '[\"p-synthetic-1\", \"p-synthetic-2\"]'::jsonb "
                + "and (after_state->>'row_count')::int = 3 and after_state->>'actor_selection_hmac' = '" + HMAC + "'"));
            assertEquals(1, count(db, "select count(*) from policy_change_investigation_access_log where access_id = " + run
                + " and policy_count = 2 and zone_id = 'Europe/Berlin'"));
        }
    }

    @Test void theTableIsAppendOnly() throws Exception {
        try (Connection db = fixture.appConnection()) {
            long id = repository(db).record(new Access("synthetic-actor-fp", "ACTOR_CANDIDATES", false, null, null, null, null, null, null, 7L, "{}", null));
            for (String sql : List.of("update policy_change_investigation_access_log set row_count = 1 where access_id = " + id,
                    "delete from policy_change_investigation_access_log where access_id = " + id)) {
                try (var s = db.createStatement()) {
                    assertThrows(SQLException.class, () -> s.execute(sql), sql);
                }
            }
        }
    }

    @Test void freeTextAndWrongShapesAreRefused() throws Exception {
        try (Connection db = fixture.appConnection()) {
            var repo = repository(db);
            Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
            List<Access> refused = List.of(
                // a filter key outside the closed set (could carry a name or an address)
                new Access("synthetic-actor-fp", "RUN", false, start, end, "UTC", List.of("p"), 0, null, null, "{\"q\":\"edge-syn-host-01\"}", 0),
                // the selection as text instead of a keyed HMAC
                new Access("synthetic-actor-fp", "RUN", false, start, end, "UTC", List.of("p"), 1, "ADMIN-X", null, "{}", 0),
                // a zone that is not a region id
                new Access("synthetic-actor-fp", "RUN", false, start, end, "+03:00", List.of("p"), 0, null, null, "{}", 0),
                // an inverted range, and a run without one
                new Access("synthetic-actor-fp", "RUN", false, end, start, "UTC", List.of("p"), 0, null, null, "{}", 0),
                new Access("synthetic-actor-fp", "RUN", false, null, null, "UTC", List.of("p"), 0, null, null, "{}", 0),
                // a candidate read with a range or without a revision, or masked
                new Access("synthetic-actor-fp", "ACTOR_CANDIDATES", false, start, end, null, null, null, null, 1L, "{}", null),
                new Access("synthetic-actor-fp", "ACTOR_CANDIDATES", false, null, null, null, null, null, null, null, "{}", null),
                new Access("synthetic-actor-fp", "ACTOR_CANDIDATES", true, null, null, null, null, null, null, 1L, "{}", null),
                // an export is never masked (security_admin only, raw)
                new Access("synthetic-actor-fp", "EXPORT_CSV", true, start, end, "UTC", List.of("p"), 0, null, null, "{}", 0),
                // an unknown kind and an empty actor
                new Access("synthetic-actor-fp", "BROWSE", false, start, end, "UTC", List.of("p"), 0, null, null, "{}", 0),
                new Access("", "RUN", false, start, end, "UTC", List.of("p"), 0, null, null, "{}", 0));
            for (Access access : refused) {
                assertThrows(RuntimeException.class, () -> repo.record(access), access.toString());
            }
            assertEquals(0, count(db, "select count(*) from policy_change_investigation_access_log where filters ? 'q'"));
        }
    }
}
