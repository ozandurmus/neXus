package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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

/**
 * The access path report (V422) on PostgreSQL: one run at a time, progress, cancel and a resume that keeps answered pairs,
 * the kept run count, and audit rows. Synthetic values only.
 */
class AccessPathStoreTest {

    private static final String ACTOR = "actor-synthetic";
    private static final Duration LEASE = Duration.ofMinutes(10);

    private static AccessPathStore store(Ui2PostgresFixture fixture) {
        return new JooqAccessPathStore(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    private static int count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private static AccessPathStore.Pair answered(int pairNo, String verdict) {
        var rule = new AccessPathStore.RuleRow("FW-TANGO-04", "Checkpoint", "BLOCKING", "1", "synthetic", "uid-1",
                "[{\"name\":\"Any\",\"type\":null}]", false, "[]", false, "[]", false, "[]", "Drop", "Network",
                "BLOCKS_REMAINING", false);
        return new AccessPathStore.Pair(pairNo, "192.0.2.1", "198.51.100.20", "DONE", null, verdict,
                Instant.parse("2026-12-23T10:00:00Z"), "{\"routes\":[]}", 1, 2, 0, List.of(rule));
    }

    @Test
    void aRunIsClaimedOnceCancelledAndResumedWithItsAnsweredPairs() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("access_path_run")) {
            fixture.runFlyway();
            var store = store(fixture);
            assertTrue(store.settings().isEmpty());
            store.saveSettings(ACTOR, "tufin.example", 443, false, null);
            assertFalse(store.settings().orElseThrow().enabled());

            String query = store.create(ACTOR, "synthetic", List.of("192.0.2.1", "192.0.2.2"), List.of("198.51.100.20"), "any");
            assertEquals(List.of("192.0.2.1", "192.0.2.2"), store.query(query).orElseThrow().sources());
            String run = store.queueRun(ACTOR, query, "TUFIN").orElseThrow();
            String second = store.queueRun(ACTOR, query, "TUFIN").orElseThrow();
            assertEquals(2, store.run(run).orElseThrow().pairsTotal());

            var claim = store.claim(LEASE).orElseThrow();
            assertEquals(run, claim.runId());
            assertTrue(store.claim(LEASE).isEmpty(), "a second run waits while one is running");
            assertTrue(store.proceed(claim, LEASE));
            assertTrue(store.savePair(claim, answered(1, "BLOCKED")));
            assertTrue(store.cancel(ACTOR, run));
            assertFalse(store.proceed(claim, LEASE));
            store.finish(claim, "CANCELLED", null);

            var cancelled = store.run(run).orElseThrow();
            assertEquals("CANCELLED", cancelled.state());
            assertEquals(1, cancelled.pairsDone());
            assertEquals(1, cancelled.verdicts().get("BLOCKED"));
            assertEquals(2, cancelled.ciscoListsIgnored());
            assertEquals("Drop", store.pairs(run, 0, 10).get(0).rules().get(0).action());

            assertTrue(store.resumeRun(ACTOR, query, run));
            assertEquals(List.of(2), store.pendingPairs(run).stream().map(AccessPathStore.PendingPair::pairNo).toList());
            assertTrue(store.cancel(ACTOR, second));
            assertEquals("CANCELLED", store.run(second).orElseThrow().state());

            try (var db = fixture.migrateConnection()) {
                assertTrue(count(db, "select count(*) from audit_log where table_name = 'access_path_query'") >= 1);
                assertTrue(count(db, "select count(*) from audit_log where table_name = 'access_path_run'") >= 4);
                assertEquals(0, count(db, "select count(*) from audit_log where table_name = 'access_path_query' "
                        + "and after_state::text like '%192.0.2.1%'"), "addresses are redacted in the audit log");
            }
        }
    }

    @Test
    void twentyRunsAreKeptAndARetiredQueryStays() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("access_path_keep")) {
            fixture.runFlyway();
            var store = store(fixture);
            String query = store.create(ACTOR, "synthetic", List.of("192.0.2.1"), List.of("198.51.100.20"), "any");
            for (int i = 0; i < 23; i++) {
                String run = store.queueRun(ACTOR, query, "TUFIN").orElseThrow();
                assertTrue(store.cancel(ACTOR, run));
            }
            try (var db = fixture.migrateConnection()) {
                assertEquals(20, count(db, "select count(*) from access_path_run"));
                assertEquals(20, count(db, "select count(*) from access_path_pair"));
            }
            assertTrue(store.retire(ACTOR, query));
            assertTrue(store.queries().isEmpty());
            assertTrue(store.queueRun(ACTOR, query, "TUFIN").isEmpty());
            assertTrue(store.query(query).orElseThrow().retiredAt() != null);
        }
    }
}
