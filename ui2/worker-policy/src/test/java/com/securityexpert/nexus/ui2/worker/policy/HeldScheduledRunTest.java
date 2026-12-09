package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import org.jooq.*;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.*;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.capability.*;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.*;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;

/**
 * The scheduled policy run held when its source is busy (V377): what afterDiscovery records through the real repository
 * (statements observed on a mock connection; the database behaviour is PolicyScheduledRunHoldTest), and the drainer's rules.
 */
class HeldScheduledRunTest {
    private static final Instant NOW = Instant.parse("2026-12-10T21:05:00Z");
    private static final GateRegistryPort GATES = key -> GateRegistryFixtureLoader
        .loadFromStream(HeldScheduledRunTest.class.getResourceAsStream("/capabilities/gate_registry_fixture.yaml"))
        .stream().filter(row -> row.key().equals(key)).toList();

    private static DiscoveryRun scheduled(String vendor) {
        return new DiscoveryRun("run-1", vendor, "192.0.2.10", "synthetic-ref", PolicyCollectionRepository.SCHEDULED_REFRESH_ACTOR,
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.of(Instant.parse("2026-12-10T21:02:00Z")), Optional.empty(), Optional.empty());
    }

    /** A repository over a mock connection: one management source, with or without an active job; records every statement. */
    private static PolicyCollectionRepository repository(boolean busy, String vendor, List<String> sql, List<Object[]> bindings) {
        var create = DSL.using(SQLDialect.POSTGRES);
        return new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql()); bindings.add(context.bindings());
            if (context.sql().contains("from devices d join endpoints e")) {
                var fields = new Field<?>[]{DSL.field("device_id", String.class), DSL.field("run_id", String.class), DSL.field("vendor_hint", String.class)};
                var rows = create.newResult(fields);
                var row = create.newRecord(fields);
                row.set(DSL.field("device_id", String.class), "mds-1"); row.set(DSL.field("run_id", String.class), "run-1");
                row.set(DSL.field("vendor_hint", String.class), vendor);
                rows.add(row);
                return new MockResult[]{new MockResult(1, rows)};
            }
            if (context.sql().contains("from jobs j join policy_collection_request") && busy) {
                var fields = new Field<?>[]{DSL.field("job_id", String.class)};
                var rows = create.newResult(fields);
                var row = create.newRecord(fields);
                row.set(DSL.field("job_id", String.class), "job-busy");
                rows.add(row);
                return new MockResult[]{new MockResult(1, rows)};
            }
            if (context.sql().startsWith("select")) return new MockResult[]{new MockResult(0, create.newResult(DSL.field("x", String.class)))};
            return new MockResult[]{new MockResult(1, null)};
        }), SQLDialect.POSTGRES)), new JobWindowPolicy(Clock.fixed(NOW, ZoneOffset.UTC), 60));
    }

    private static long holds(List<String> sql) { return sql.stream().filter(s -> s.startsWith("insert into policy_scheduled_run_hold")).count(); }
    private static long jobs(List<String> sql) { return sql.stream().filter(s -> s.startsWith("insert into jobs")).count(); }

    @Test void afterDiscoveryOnABusySourceRecordsTheHoldWithTheScheduledModeAndQueuesNoJob() {
        List<String> sql = new ArrayList<>(); List<Object[]> bindings = new ArrayList<>();
        var executor = new PolicyCollectionJobExecutor(null, null, null, repository(true, "check_point", sql, bindings), null, GATES);
        executor.afterDiscovery(scheduled("check_point"));
        assertEquals(1, holds(sql), sql.toString());
        assertEquals(0, jobs(sql), "the busy source gets no second job");
        int at = sql.indexOf(sql.stream().filter(s -> s.startsWith("insert into policy_scheduled_run_hold")).findFirst().orElseThrow());
        var bound = Arrays.asList(bindings.get(at));
        assertTrue(bound.contains("mds-1")); assertTrue(bound.contains("FULL"), "00:02 Istanbul is the daily FULL window: " + bound);
    }

    @Test void afterDiscoveryOnAFreeSourceQueuesTheJobAndHoldsNothing() {
        List<String> sql = new ArrayList<>(); List<Object[]> bindings = new ArrayList<>();
        var executor = new PolicyCollectionJobExecutor(null, null, null, repository(false, "check_point", sql, bindings), null, GATES);
        executor.afterDiscovery(scheduled("check_point"));
        assertEquals(0, holds(sql)); assertEquals(1, jobs(sql));
    }

    @Test void aMissingGateQueuesNothingAndHoldsNothing() {
        List<String> sql = new ArrayList<>(); List<Object[]> bindings = new ArrayList<>();
        new PolicyCollectionJobExecutor(null, null, null, repository(true, "check_point", sql, bindings), null, key -> List.of())
            .afterDiscovery(scheduled("check_point"));
        assertEquals(0, holds(sql)); assertEquals(0, jobs(sql)); assertTrue(sql.isEmpty(), "no statement at all: " + sql);
    }

    // ------------------------------------------------------------------ the drainer

    @Test void aDrainThatThrowsDoesNotStopTheNextPass() {
        var repository = mock(PolicyCollectionRepository.class);
        var counts = new PolicyCollectionRepository.DrainCounts(1, 0, 0, 0);
        when(repository.drainHeldScheduledRuns(any(), any())).thenThrow(new IllegalStateException("synthetic")).thenReturn(counts);
        var drainer = new HeldScheduledRunDrainer(repository, GATES);
        assertNull(drainer.drainOnce(NOW), "a failed pass is reported as no counts, never thrown");
        assertSame(counts, drainer.drainOnce(NOW.plusSeconds(30)));
        verify(repository, times(2)).drainHeldScheduledRuns(any(), any());
    }

    @Test void aVendorWhoseGatesAreMissingIsNotStartableButTheOthersAre() {
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.drainHeldScheduledRuns(any(), any())).thenReturn(new PolicyCollectionRepository.DrainCounts(0, 0, 0, 0));
        GateRegistryPort onlyCheckPoint = key -> "palo_alto".equals(key.vendor()) ? List.of() : GATES.findByCanonicalKey(key);
        new HeldScheduledRunDrainer(repository, onlyCheckPoint).drainOnce(NOW);
        verify(repository).drainHeldScheduledRuns(NOW, Set.of("check_point"));
        new HeldScheduledRunDrainer(repository, key -> List.of()).drainOnce(NOW);
        verify(repository).drainHeldScheduledRuns(NOW, Set.of());
    }

    @Test void theDrainPassUsesTheGivenInstantOnly() {
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.drainHeldScheduledRuns(any(), any())).thenReturn(new PolicyCollectionRepository.DrainCounts(0, 0, 0, 0));
        new HeldScheduledRunDrainer(repository, GATES).drainOnce(NOW);
        verify(repository).drainHeldScheduledRuns(eq(NOW), any());
        assertEquals(30, HeldScheduledRunDrainer.PERIOD_SECONDS);
    }
}
