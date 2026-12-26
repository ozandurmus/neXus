package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.jooq.ExecuteContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.impl.DefaultConfiguration;
import org.jooq.impl.DefaultExecuteListener;
import org.jooq.impl.DefaultExecuteListenerProvider;
import org.junit.jupiter.api.*;

/**
 * The gateway timezone lookup can never slow or fail a policy view (the preview e2e of the policy screen failed three times
 * with the lookup on the request path). On PostgreSQL 16 as the application role: (1) the lookup runs on a connection and
 * transaction of its own, so a statement that times out cannot abort the transaction of a request that is in progress;
 * (2) a policy snapshot read goes on and succeeds while the lookup statement times out; (3) a cold-cache read of a policy
 * with 200 gateways issues no zone statement at all, and the background pass reads the same 200 gateways (synthetic stored
 * configurations of about 5 MB each) in a counted number of bounded statements.
 */
class DeviceTimezonesIsolationDatabaseTest {
    private static final byte[] KEY = "x".repeat(32).getBytes(StandardCharsets.UTF_8);
    private static final ObjectMapper MAPPER = new ObjectMapper().findAndRegisterModules();
    private static Ui2PostgresFixture fixture;
    /** Counts every statement that touches the stored configuration table, and may force it to time out. */
    private static final AtomicInteger zoneStatements = new AtomicInteger();
    private static final AtomicLong zoneStatementNanos = new AtomicLong();
    private static final AtomicBoolean forceTimeout = new AtomicBoolean();
    /**
     * Lets the lookup statements run longer than the product's limit, for the test that counts passes and statements: on a slow
     * shared runner 8 configurations of 5 MB can pass it, and the timed-out devices then wait 30 s before they are asked again.
     */
    private static final AtomicBoolean slowRunnerAllowance = new AtomicBoolean();
    private static final ThreadLocal<Long> startedAt = new ThreadLocal<>();
    private static TransactionBoundary tx;
    private static PolicyQueryService service;

    @BeforeAll static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("device_timezones_isolation");
        var listener = new DefaultExecuteListener() {
            @Override public void renderEnd(ExecuteContext ctx) {
                String sql = ctx.sql();
                if (forceTimeout.get() && sql.contains("set_config('statement_timeout'"))
                    ctx.sql(sql.replace("'1000'", "'1'"));
                else if (slowRunnerAllowance.get() && sql.contains("set_config('statement_timeout'"))
                    ctx.sql(sql.replace("'1000'", "'" + TestTimeouts.scaled(Duration.ofSeconds(10)).toMillis() + "'"));
                if (forceTimeout.get() && sql.contains("device_configuration_run") && sql.contains("substring"))
                    ctx.sql(sql.replace("select n.device_id,", "select pg_sleep(0.3), n.device_id,"));
            }
            @Override public void executeStart(ExecuteContext ctx) {
                if (ctx.sql() != null && ctx.sql().contains("device_configuration_run")) { zoneStatements.incrementAndGet(); startedAt.set(System.nanoTime()); }
            }
            @Override public void executeEnd(ExecuteContext ctx) {
                var started = startedAt.get();
                if (started != null) { zoneStatementNanos.addAndGet(System.nanoTime() - started); startedAt.remove(); }
            }
            @Override public void exception(ExecuteContext ctx) { startedAt.remove(); }
        };
        var configuration = new DefaultConfiguration().set(fixture.appDataSource()).set(SQLDialect.POSTGRES)
            .set(new DefaultExecuteListenerProvider(listener));
        tx = new JooqTransactionBoundary(DSL.using(configuration));
        service = new PolicyQueryService(tx, MAPPER, new TopologyNamePseudonymizer(KEY));
    }
    @AfterAll static void close() { if (fixture != null) fixture.close(); }
    @BeforeEach void reset() { forceTimeout.set(false); slowRunnerAllowance.set(false); zoneStatements.set(0); zoneStatementNanos.set(0); }

    private static void admin(String... statements) throws SQLException {
        try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement()) {
            st.execute("set session_replication_role = replica");
            for (String sql : statements) st.execute(sql);
        }
    }
    /** {@code count} gateways, each with one stored configuration of about {@code megabytes} MB (generated inside the database) and a Gaia timezone line. */
    private static void storeGateways(String prefix, int count, int megabytes) throws SQLException {
        int lines = megabytes * 22_000; // about 45 bytes a line
        admin("create temp table zone_text as select (select string_agg('set interface eth' || (g % 64) || ' comments FW-TANGO-04-line-' || g, E'\\n') "
            + "from generate_series(1, " + lines + ") g) || E'\\nset timezone Europe/Istanbul\\n' as t",
            "insert into device_configuration_run(run_id, device_id, job_id, collected_at, vendor, read_kind, is_primary, canonical_hash, raw_hash, "
            + "raw_bytes, artefact_ref, sanitized_text, change_state) select '" + prefix + "-run-' || n, '" + prefix + "-' || n, 'job-' || n, now(), 'check_point', "
            + "'show_configuration', true, 'h', 'h', 1, 'artefact-' || n, (select t from zone_text), 'first_run' from generate_series(1, " + count + ") n");
    }
    private static PolicySnapshot snapshot(String prefix, int gateways) {
        var targets = new ArrayList<Target>();
        for (int n = 1; n <= gateways; n++) targets.add(new Target(prefix + "-" + n, "FW-TANGO-04", "", "UNKNOWN"));
        var meta = new Metadata("policy-" + prefix, "source-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01", "POL-ALPHA-01",
            "2026-11-28T00:00:00Z", "artifact-1", targets);
        var time = new PolicyObject("time-1", "TIME-ALPHA-01", "time", List.of(), List.of(), "RESOLVED",
            new PolicySchedule("one-time", "2026-11-01T08:00:00", "2026-11-02T18:00:00", List.of(), PolicySchedule.UNKNOWN_ZONE, false));
        return new PolicySnapshot(meta, List.of(), Map.of(time.id(), time));
    }
    private static void storePolicy(PolicySnapshot snapshot) throws Exception {
        tx.inTransaction(db -> db.execute("insert into policy_snapshot values ({0}, now(), {1}::jsonb, {2}::jsonb)", snapshot.metadata().id(),
            json(snapshot.metadata()), json(snapshot)));
    }
    private static String json(Object value) {
        try { return MAPPER.writeValueAsString(value); } catch (Exception failed) { throw new IllegalStateException(failed); }
    }

    @Test void aTimedOutLookupCannotAbortTheTransactionOfARequestInProgress() throws Exception {
        storeGateways("iso", 3, 1);
        var snapshot = snapshot("iso", 3);
        storePolicy(snapshot);
        assertNull(service.scheduleZone(snapshot), "the request notes the devices and goes on");
        forceTimeout.set(true);
        var passRan = new AtomicBoolean();
        // A request's own transaction is open (and used before and after) while the background pass runs and its statement times out.
        int answer = tx.inTransaction(request -> {
            assertEquals(1, request.fetchOne("select 1").get(0, Integer.class));
            request.execute("select 1");
            passRan.set(service.refreshScheduleZones());
            assertTrue(zoneStatements.get() > 0, "the lookup statement ran (and timed out)");
            return request.fetchOne("select 2").get(0, Integer.class);
        });
        assertEquals(2, answer, "the request's transaction stays usable: the lookup is not in it");
        assertTrue(passRan.get());
        assertNull(service.scheduleZone(snapshot), "a timed-out pass leaves the zone UNKNOWN");
        // The policy view itself is read and succeeds while lookups time out.
        var found = service.find(snapshot.metadata().id()).orElseThrow();
        assertFalse(found.objects().get("time-1").schedule().timezoneKnown());
        assertEquals("unknown", found.objects().get("time-1").schedule().status(java.time.Instant.parse("2026-11-02T20:00:00Z")));
    }
    @Test void aPolicySnapshotReadSucceedsWhileTheLookupStatementIsTimingOut() throws Exception {
        storeGateways("conc", 2, 1);
        var snapshot = snapshot("conc", 2);
        storePolicy(snapshot);
        service.find(snapshot.metadata().id());
        forceTimeout.set(true);
        var pass = java.util.concurrent.CompletableFuture.supplyAsync(service::refreshScheduleZones);
        for (int n = 0; n < 20; n++) {
            var found = service.find(snapshot.metadata().id()).orElseThrow();
            assertEquals(snapshot.metadata().id(), found.metadata().id());
            assertFalse(found.objects().get("time-1").schedule().timezoneKnown());
        }
        pass.get(30, java.util.concurrent.TimeUnit.SECONDS);
        forceTimeout.set(false);
        // After the failure the retry waits; once nothing is forced the next pass (after the failure delay) loads the zone.
        assertNull(service.scheduleZone(snapshot));
    }
    @Test void aColdReadOf200GatewaysRunsNoZoneStatementAndThePassReadsThemInBoundedStatements() throws Exception {
        storeGateways("est", 200, 5);
        var snapshot = snapshot("est", 200);
        storePolicy(snapshot);
        zoneStatements.set(0);
        long start = System.nanoTime();
        for (int n = 0; n < 10; n++) service.find(snapshot.metadata().id()).orElseThrow();
        long coldReadMillis = (System.nanoTime() - start) / 1_000_000;
        assertEquals(0, zoneStatements.get(), "the request path issues no zone statement");
        int passes = 0;
        zoneStatements.set(0); zoneStatementNanos.set(0);
        slowRunnerAllowance.set(true);
        long passStart = System.nanoTime();
        while (service.scheduleZone(snapshot) == null && passes < 10) { service.refreshScheduleZones(); passes++; }
        long passMillis = (System.nanoTime() - passStart) / 1_000_000;
        String counters = "passes=" + passes + " zoneStatements=" + zoneStatements.get() + " allPassesMs=" + passMillis
            + " statementMsTotal=" + zoneStatementNanos.get() / 1_000_000;
        assertEquals(ZoneId.of("Europe/Istanbul"), service.scheduleZone(snapshot), counters);
        assertEquals(4, passes, "200 gateways at 64 per pass");
        assertEquals(25, zoneStatements.get(), "200 gateways in statements of 8");
        System.out.println("ZONE_LOOKUP_MEASURE gateways=200 configMB=5 coldReadOfSnapshot10xMs=" + coldReadMillis + " zoneStatements=" + zoneStatements.get()
            + " passes=" + passes + " allPassesMs=" + passMillis + " statementMsTotal=" + zoneStatementNanos.get() / 1_000_000
            + " statementMsAvg=" + zoneStatementNanos.get() / 1_000_000 / Math.max(1, zoneStatements.get()));
    }
}
