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
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqTufinRuleQueryStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinRuleQueryStore;

/**
 * The Tufin rule queries (V427) on PostgreSQL: one Tufin run at a time across both kinds, the result of each firewall, cancel,
 * the kept run count, and audit rows without the input or result. Synthetic values only.
 */
class TufinRuleQueryStoreTest {

    private static final String ACTOR = "actor-synthetic";
    private static final Duration LEASE = Duration.ofMinutes(10);
    private static final String INPUT = "{\"type\":\"BY_ADDRESS\",\"sourceAddresses\":[\"192.0.2.10\"]}";

    private static JooqTransactionBoundary boundary(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    private static int count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private static TufinRuleQueryStore.Firewall pending(int number) {
        return new TufinRuleQueryStore.Firewall(number, "2" + number, "FW-TANGO-0" + number, "Checkpoint", "DOM-SYNTHETIC",
                "PENDING", null, null, null);
    }

    @Test
    void aRunKeepsEachFirewallsResultAndWaitsForAnAccessPathRun() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("tufin_rule_query")) {
            fixture.runFlyway();
            TufinRuleQueryStore store = new JooqTufinRuleQueryStore(boundary(fixture));
            AccessPathStore paths = new JooqAccessPathStore(boundary(fixture));
            String query = paths.create(ACTOR, "synthetic", List.of("192.0.2.1"), List.of("198.51.100.20"), "any", null,
                    List.of());
            String path = paths.queueRun(ACTOR, query, "TUFIN").orElseThrow();
            var pathClaim = paths.claim(LEASE).orElseThrow();

            String run = store.queue(ACTOR, "BY_ADDRESS", INPUT);
            assertTrue(store.claim(LEASE).isEmpty(), "Tufin is asked by one run at a time");
            paths.finish(pathClaim, "DONE", null);
            assertEquals("DONE", paths.run(path).orElseThrow().state());

            var claim = store.claim(LEASE).orElseThrow();
            assertEquals(run, claim.runId());
            paths.queueRun(ACTOR, query, "TUFIN").orElseThrow();
            assertTrue(paths.claim(LEASE).isEmpty(), "an access path run waits for a running rule query");

            assertTrue(store.plan(claim, List.of(pending(1), pending(2)), "{\"unknownTargets\":[\"FW-NOWHERE-09\"]}"));
            assertTrue(store.save(claim, new TufinRuleQueryStore.Firewall(1, "21", "FW-TANGO-01", "Checkpoint",
                    "DOM-SYNTHETIC", "DONE", null, "{\"kind\":\"FIREWALL\"}", Instant.parse("2026-12-24T08:00:00Z")),
                    List.of(new TufinRuleQueryStore.ResultRow("HIT", "MATCH", "{\"ruleName\":\"synthetic-1\"}"),
                            new TufinRuleQueryStore.ResultRow("HIT", "MATCH", "{\"ruleName\":\"synthetic-2\"}"),
                            new TufinRuleQueryStore.ResultRow("NOT_EVALUATED", "NOT_EVALUATED", "{}"))));
            assertTrue(store.save(claim, new TufinRuleQueryStore.Firewall(2, "22", "FW-TANGO-02", "Checkpoint",
                    "DOM-SYNTHETIC", "NOT_READ", "HTTP_500", null, Instant.parse("2026-12-24T08:01:00Z")), List.of()));
            store.finish(claim, "DONE", null);

            var done = store.run(run).orElseThrow();
            assertEquals("DONE", done.state());
            assertEquals(2, done.firewalls());
            assertEquals(1, done.done());
            assertEquals(1, done.notRead());
            assertEquals(Instant.parse("2026-12-24T08:01:00Z"), done.lastReadAt());
            assertTrue(done.resultJson().contains("FW-NOWHERE-09"));
            assertEquals("HTTP_500", store.firewalls(run).get(1).notReadReason());
            assertEquals(2, store.rows(run, 1, "HIT", 0, 10).size());
            assertTrue(store.rows(run, 1, "HIT", 1, 10).get(0).ruleJson().contains("synthetic-2"));
            assertEquals(1, store.rows(run, 1, "NOT_EVALUATED", 0, 10).size());
            assertFalse(store.cancel(ACTOR, run), "an ended run is not cancelled");
            assertFalse(store.save(claim, pending(1), List.of()), "a finished run is not written again");

            try (var db = fixture.migrateConnection()) {
                assertTrue(count(db, "select count(*) from audit_log where table_name = 'tufin_rule_query_run'") >= 3);
                assertEquals(0, count(db, "select count(*) from audit_log where table_name = 'tufin_rule_query_run' "
                        + "and (after_state::text like '%192.0.2.10%' or after_state::text like '%FW-NOWHERE-09%')"),
                        "the input and the result are redacted in the audit log");
            }
        }
    }

    @Test
    void aCancelledRunStopsAndOnlyTheNewestRunsAreKept() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("tufin_rule_query_keep")) {
            fixture.runFlyway();
            TufinRuleQueryStore store = new JooqTufinRuleQueryStore(boundary(fixture));
            String running = store.queue(ACTOR, "ANY_ANY", "{}");
            var claim = store.claim(LEASE).orElseThrow();
            assertTrue(store.cancel(ACTOR, running));
            assertFalse(store.proceed(claim, LEASE));
            store.finish(claim, "CANCELLED", null);
            assertEquals("CANCELLED", store.run(running).orElseThrow().state());

            String released = store.queue(ACTOR, "ANY_ANY", "{}");
            store.release(store.claim(LEASE).orElseThrow());
            assertEquals("QUEUED", store.run(released).orElseThrow().state());
            assertTrue(store.cancel(ACTOR, released));
            assertEquals("CANCELLED", store.run(released).orElseThrow().state());

            // V457: the list of every rule is a kind of its own.
            assertTrue(store.cancel(ACTOR, store.queue(ACTOR, "ALL_RULES", "{}")));

            for (int i = 0; i < TufinRuleQueryStore.KEPT_RUNS + 3; i++) {
                assertTrue(store.cancel(ACTOR, store.queue(ACTOR, "ANY_ANY", "{}")));
            }
            assertEquals(TufinRuleQueryStore.KEPT_RUNS, store.runs(1000).size());
        }
    }
}
