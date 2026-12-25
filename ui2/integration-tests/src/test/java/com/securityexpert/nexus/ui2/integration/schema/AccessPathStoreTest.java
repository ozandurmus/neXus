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
                "BLOCKS_REMAINING", false, "4711", null, "{\"sources\":{\"total\":0,\"members\":[]}}");
        return new AccessPathStore.Pair(pairNo, "192.0.2.1", "198.51.100.20", "any", "DONE", null, verdict,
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

            String query = store.create(ACTOR, "synthetic", List.of("192.0.2.1", "192.0.2.2"), List.of("198.51.100.20"), "any", null, List.of());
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
            assertEquals("4711", store.pairs(run, 0, 10).get(0).rules().get(0).tufinRuleId());
            assertTrue(store.pairs(run, 0, 10).get(0).rules().get(0).membersJson().contains("total"));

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
    void thePathRecordsAreTheNewestAnsweredTufinPairPerFlow() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("access_path_records")) {
            fixture.runFlyway();
            var store = store(fixture);
            assertEquals(new AccessPathStore.PathRecordStamp(0, null), store.pathRecordStamp());
            String query = store.create(ACTOR, "synthetic", List.of("192.0.2.1"),
                    List.of("198.51.100.20", "198.51.100.21"), "any", null, List.of());
            Instant first = Instant.parse("2026-12-23T10:00:00Z");
            Instant later = first.plusSeconds(60);
            for (Instant readAt : List.of(first, later)) {
                store.queueRun(ACTOR, query, "TUFIN").orElseThrow();
                var claim = store.claim(LEASE).orElseThrow();
                assertTrue(store.savePair(claim, pathPair(1, "198.51.100.20", readAt)));
                if (readAt.equals(first)) assertTrue(store.savePair(claim, pathPair(2, "198.51.100.21", readAt)));
                store.finish(claim, "DONE", null);
            }

            var records = store.newestPathRecords(10);
            assertEquals(List.of("198.51.100.20", "198.51.100.21"),
                    records.stream().map(AccessPathStore.PathRecord::destinationIp).toList(), "one per flow, newest first");
            assertEquals(later, records.get(0).readAt());
            assertEquals(List.of(new AccessPathStore.HopRule("FW-TANGO-04", "Checkpoint", "synthetic", "uid-1")),
                    records.get(0).rules());
            assertTrue(records.get(0).detailJson().contains("routes"));
            assertEquals(1, store.newestPathRecords(1).size());
            assertEquals(new AccessPathStore.PathRecordStamp(3, later), store.pathRecordStamp());
        }
    }

    private static AccessPathStore.Pair pathPair(int pairNo, String destination, Instant readAt) {
        var pair = answered(pairNo, "BLOCKED");
        return new AccessPathStore.Pair(pairNo, pair.sourceIp(), destination, pair.service(), pair.state(), null,
                pair.verdict(), readAt, pair.detailJson(), 0, 0, 0, pair.rules());
    }

    @Test
    void twentyRunsAreKeptAndARetiredQueryStays() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("access_path_keep")) {
            fixture.runFlyway();
            var store = store(fixture);
            String query = store.create(ACTOR, "synthetic", List.of("192.0.2.1"), List.of("198.51.100.20"), "any", null, List.of());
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

    @Test
    void anUnnamedCheckIsMarkedUnsavedOnlyTheLatestAreKeptAndSavingItAgainNamesIt() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("access_path_unsaved")) {
            fixture.runFlyway();
            var store = store(fixture);
            String named = store.create(ACTOR, "synthetic named", List.of("192.0.2.1"), List.of("198.51.100.20"), "any", null, List.of());
            String first = null;
            for (int i = 0; i <= AccessPathStore.KEPT_UNSAVED_QUERIES; i++) {
                String id = store.create(ACTOR, "Check " + i, List.of("192.0.2.1"), List.of("198.51.100.20"), "any", null, List.of());
                store.markUnsaved(ACTOR, id);
                if (first == null) first = id;
            }
            assertTrue(store.query(named).orElseThrow().saved());
            assertEquals(AccessPathStore.KEPT_UNSAVED_QUERIES, store.queries().stream().filter(q -> !q.saved()).count());
            assertTrue(store.query(first).orElseThrow().retiredAt() != null, "the oldest unnamed check is retired");

            String kept = store.queries().stream().filter(q -> !q.saved()).findFirst().orElseThrow().queryId();
            assertTrue(store.update(ACTOR, kept, "synthetic kept", List.of("192.0.2.1"), List.of("198.51.100.20"), "any", null,
                    List.of()));
            assertTrue(store.query(kept).orElseThrow().saved());
        }
    }

    @Test
    void aLineQueryKeepsItsAccessesServicesAndUnreadableLines() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("access_path_lines")) {
            fixture.runFlyway();
            var store = store(fixture);
            // More distinct sources than a list query takes: the list columns hold the first access only.
            String accesses = java.util.stream.IntStream.rangeClosed(1, 60)
                    .mapToObj(i -> "[\"192.0.2." + i + "\",\"198.51.100.20\",\"tcp:443\"]")
                    .collect(java.util.stream.Collectors.joining(",", "[", ",[\"192.0.2.1\",\"203.0.113.5\",\"udp:53\"]]"));
            String query = store.create(ACTOR, "synthetic lines", List.of("192.0.2.1"), List.of("198.51.100.20"), "tcp:443",
                    accesses, List.of(3, 9));
            assertEquals(List.of(3, 9), store.query(query).orElseThrow().unreadableLines());
            assertTrue(store.query(query).orElseThrow().accessesJson().contains("udp:53"));
            String run = store.queueRun(ACTOR, query, "TUFIN").orElseThrow();
            var pending = store.pendingPairs(run);
            assertEquals("lines", store.run(run).orElseThrow().service());
            assertEquals(61, pending.size());
            assertEquals("tcp:443", pending.get(0).service());
            assertEquals(new AccessPathStore.PendingPair(61, "192.0.2.1", "203.0.113.5", "udp:53"), pending.get(60));
            assertEquals("udp:53", store.pairs(run, 60, 1).get(0).service());
            try (var db = fixture.migrateConnection()) {
                assertEquals(0, count(db, "select count(*) from audit_log where table_name = 'access_path_query' "
                        + "and after_state::text like '%203.0.113.5%'"), "addresses are redacted in the audit log");
            }
        }
    }
}
