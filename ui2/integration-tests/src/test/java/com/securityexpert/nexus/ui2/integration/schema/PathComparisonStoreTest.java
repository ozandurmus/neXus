package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqAccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqPathComparisonStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.PathComparisonStore;

/**
 * The path check (V440) on PostgreSQL with the application role: finished runs, stored outcomes read back with the flow of
 * their pair, the comparison before, the kept count and the removal with the Tufin run. Synthetic values only.
 */
class PathComparisonStoreTest {

    private static final String ACTOR = "actor-synthetic";

    private static int count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private static PathComparisonStore.PairOutcome outcome(String value) {
        return new PathComparisonStore.PairOutcome(1, value, "SYNTHETIC_REASON", "NOT_EVALUABLE", "PAIR_NOT_COMPARED",
                "NOT_EVALUABLE", null, "NOT_EVALUABLE", "UNKNOWN", "OPEN_ROUTE", false, true, "dev-synthetic", "physical",
                "YES", true, false, "SWITCH",
                "[{\"nodeId\":\"tn-synthetic\"}]");
    }

    @Test
    void outcomesAreStoredPerFinishedRunAndComparedWithTheOneBefore() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("path_comparison")) {
            fixture.runFlyway();
            var transactions = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            AccessPathStore runs = new JooqAccessPathStore(transactions);
            PathComparisonStore store = new JooqPathComparisonStore(transactions);

            String query = runs.create(ACTOR, "synthetic", List.of("192.0.2.1"), List.of("198.51.100.20"), "tcp:443", null,
                    List.of());
            String run = runs.queueRun(ACTOR, query, "TUFIN").orElseThrow();
            assertTrue(store.finishedRuns(10).isEmpty(), "a waiting run is not finished");
            var claim = runs.claim(Duration.ofMinutes(10)).orElseThrow();
            assertTrue(runs.savePair(claim, new AccessPathStore.Pair(1, "192.0.2.1", "198.51.100.20", "tcp:443", "DONE",
                    null, "OPEN_ROUTE", Instant.parse("2026-12-23T10:00:00Z"), "{\"routes\":[]}", 0, 0, 0, List.of())));
            runs.finish(claim, "DONE", null);
            assertTrue(runs.retire(ACTOR, query));
            var finished = store.finishedRuns(10);
            assertEquals(1, finished.size(), "a retired query's run can still be compared");
            assertEquals(1, finished.get(0).pairsAnswered());

            String first = store.save(ACTOR, run, List.of(outcome("OVERWATCH_UNDECIDED")));
            String second = store.save(ACTOR, run, List.of(outcome("MATCH")));
            assertEquals(second, store.comparisons(10).get(0).comparisonId());
            assertEquals(first, store.previous(second).orElseThrow().comparisonId());
            assertTrue(store.previous(first).isEmpty());
            var stored = store.pairs(first).get(0);
            assertEquals(outcome("OVERWATCH_UNDECIDED"), stored.outcome());
            assertEquals("192.0.2.1", stored.sourceIp());
            assertEquals("tcp:443", stored.service());

            for (int i = 0; i < PathComparisonStore.KEPT_PER_QUERY; i++) store.save(ACTOR, run, List.of(outcome("MATCH")));
            try (var db = fixture.migrateConnection()) {
                assertEquals(20, count(db, "select count(*) from access_path_comparison"));
                assertEquals(20, count(db, "select count(*) from access_path_comparison_pair"));
                assertTrue(count(db, "select count(*) from audit_log where table_name = 'access_path_comparison'") >= 22);
                try (var st = db.createStatement()) {
                    st.execute("select set_config('app.actor_fingerprint', 'test', false), "
                            + "set_config('app.action_id', 'test', false)");
                    st.execute("delete from access_path_run");
                }
                assertEquals(0, count(db, "select count(*) from access_path_comparison"), "goes with its Tufin run");
                assertEquals(0, count(db, "select count(*) from access_path_comparison_pair"));
            }
        }
    }
}
