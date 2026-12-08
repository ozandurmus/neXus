package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportRunStore;
import com.securityexpert.nexus.ui2.persistence.report.ReportRunStore.RunQuery;
import com.securityexpert.nexus.ui2.persistence.report.ReportRunStore.RunRow;

/**
 * The report history query (reports_r1__history_filters) on PostgreSQL: the template and state filters, the visibility
 * rule inside the query, the (requested_at, run_id) keyset cursor across timestamp ties, and the count that ignores the
 * cursor. Synthetic rows only.
 */
class ReportsHistoryQuerySchemaTest {

    private static final List<String> TEMPLATES = List.of("RPT-01", "RPT-03", "ZM-01");
    private static final List<String> STATES = List.of("QUEUED", "RUNNING", "FAILED"); // SUCCEEDED needs a stored artefact (check constraint)

    @Test
    void filtersVisibilityAndTheCursorAgreeWithTheRowsOnPostgres() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("reports_history_query")) {
            var store = new JooqReportRunStore(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            Instant base = Instant.parse("2026-11-01T00:00:00Z");
            int masked = 0;
            try (var connection = fixture.adminDatabaseConnection();
                    var insert = connection.prepareStatement("insert into report_run(run_id, template_id, state, projection_mode, format, "
                            + "parameters_json, data_as_of_json, error_code, requested_by, requested_at, expires_at) "
                            + "values (?::uuid, ?, ?, ?, 'CSV', '{}'::jsonb, '{}'::jsonb, ?, 'synthetic-actor', ?, ?)")) {
                for (int i = 0; i < 90; i++) {
                    String state = STATES.get(i % STATES.size());
                    Instant at = base.plus(Duration.ofMinutes(i / 4)).plusNanos(123_000);
                    insert.setString(1, UUID.randomUUID().toString());
                    insert.setString(2, TEMPLATES.get(i % TEMPLATES.size()));
                    insert.setString(3, state);
                    insert.setString(4, i % 5 == 0 ? "RAW" : "MASKED");
                    insert.setString(5, state.equals("FAILED") ? "BUILD_FAILED" : null);
                    insert.setTimestamp(6, Timestamp.from(at));
                    insert.setTimestamp(7, Timestamp.from(at.plus(Duration.ofDays(30))));
                    insert.executeUpdate();
                    if (i % 5 != 0) masked++;
                }
                if (!connection.getAutoCommit()) connection.commit();
            }
            assertEquals(90, store.count(new RunQuery(null, null, false, null, null)));
            assertEquals(masked, store.count(new RunQuery(null, null, true, null, null)));
            assertEquals(30, store.count(new RunQuery("ZM-01", null, false, null, null)));
            // Module structure step 2: the history is kept to the templates of the caller's modules (null = every template).
            assertEquals(30, store.count(new RunQuery(null, null, false, null, null, Set.of("ZM-01"))));
            assertEquals(0, store.count(new RunQuery(null, null, false, null, null, Set.of())));
            assertEquals(0, store.count(new RunQuery("ZM-01", null, false, null, null, Set.of("RPT-03"))));
            assertTrue(store.search(new RunQuery(null, null, false, null, null, Set.of("ZM-01")), 200).stream()
                    .allMatch(r -> r.templateId().equals("ZM-01")));
            long failedZm = store.count(new RunQuery("ZM-01", "FAILED", false, null, null));
            assertTrue(failedZm > 0);
            assertTrue(store.search(new RunQuery("ZM-01", "FAILED", true, null, null), 200).stream()
                    .allMatch(r -> r.templateId().equals("ZM-01") && r.state().equals("FAILED") && r.projectionMode().equals("MASKED")));

            for (boolean maskedOnly : List.of(false, true)) {
                RunQuery first = new RunQuery(null, null, maskedOnly, null, null);
                long expected = store.count(first);
                List<RunRow> walked = new ArrayList<>();
                Set<UUID> unique = new HashSet<>();
                RunQuery next = first;
                while (true) {
                    List<RunRow> page = store.search(next, 7);
                    if (page.isEmpty()) break;
                    for (RunRow r : page) assertTrue(unique.add(r.runId()), "repeated " + r.runId());
                    walked.addAll(page);
                    RunRow last = page.get(page.size() - 1);
                    assertEquals(expected, store.count(new RunQuery(null, null, maskedOnly, last.requestedAt(), last.runId())),
                            "the count ignores the cursor");
                    next = new RunQuery(null, null, maskedOnly, last.requestedAt(), last.runId());
                    if (page.size() < 7) break;
                }
                assertEquals(expected, walked.size(), "no gap");
                for (int i = 1; i < walked.size(); i++) {
                    RunRow a = walked.get(i - 1);
                    RunRow b = walked.get(i);
                    int c = b.requestedAt().compareTo(a.requestedAt());
                    assertTrue(c < 0 || (c == 0 && a.runId().toString().compareTo(b.runId().toString()) < 0), "order at " + i);
                }
            }
        }
    }
}
