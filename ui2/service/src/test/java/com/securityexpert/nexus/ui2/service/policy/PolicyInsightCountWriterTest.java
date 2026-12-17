package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.PackageRef;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Written;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;

/**
 * The S4 writer tick (count storage contract sections 3, 5, 6 and 9, FROZEN 2026-12-17) against an in-memory store: completeness
 * (S4-7), idempotency at the writer (S4-8, the database half is PolicyInsightCountsPostgresTest), the threshold break (S4-9), the
 * collection instant and ledger day (S4-10), three failures to ENGINE_FAILED (S4-11) and the shared background lock (S4-12).
 */
class PolicyInsightCountWriterTest {
    static final Instant AT = Instant.parse("2026-12-01T23:30:00Z");

    /** An in-memory store with the database's unique key and snapshot-currency check. */
    static final class FakeStore implements PolicyInsightCountWriter.Store {
        final Map<String, Instant> current = new LinkedHashMap<>();
        final Map<String, String> vendors = new HashMap<>();
        final List<Header> headers = new ArrayList<>();
        final Map<Header, List<CountRow>> rows = new HashMap<>();
        int writes;
        RuntimeException writeFault;
        String key(Header h) { return h.policyId() + "|" + h.snapshotCollectedAt() + "|" + h.unusedDays() + "|" + h.expiringHorizonDays() + "|" + h.definitionVersion(); }
        @Override public List<PackageRef> due(int unusedDays, int horizonDays, int version) {
            List<PackageRef> out = new ArrayList<>();
            current.forEach((id, at) -> {
                boolean has = headers.stream().anyMatch(h -> h.policyId().equals(id) && h.snapshotCollectedAt().equals(at) && h.unusedDays() == unusedDays
                    && h.expiringHorizonDays() == horizonDays && h.definitionVersion() == version);
                if (!has) out.add(new PackageRef(id, at, vendors.getOrDefault(id, "CP"), "src-1", "dom-1"));
            });
            out.sort(Comparator.comparing(PackageRef::collectedAt).thenComparing(PackageRef::policyId));
            return out;
        }
        @Override public Written write(Header header, List<CountRow> r) {
            writes++;
            if (writeFault != null) throw writeFault;
            if (!header.snapshotCollectedAt().equals(current.get(header.policyId()))) return Written.SNAPSHOT_CHANGED;
            if (headers.stream().anyMatch(h -> key(h).equals(key(header)))) return Written.ALREADY_COUNTED;
            headers.add(header); rows.put(header, r);
            return Written.WRITTEN;
        }
    }

    /** An engine over in-memory snapshots; records the evaluation instant and ledger day of every report. */
    static final class FakeEngine implements PolicyInsightCountWriter.Engine {
        final Map<String, PolicySnapshot> snapshots = new HashMap<>();
        final List<Instant> instants = new ArrayList<>();
        final List<LocalDate> days = new ArrayList<>();
        int unusedDays = 180, horizonDays = 14, faults;
        @Override public int unusedDays() { return unusedDays; }
        @Override public int expiringHorizonDays() { return horizonDays; }
        @Override public Optional<PolicySnapshot> find(String id) { return Optional.ofNullable(snapshots.get(id)); }
        @Override public PolicyInsights.Report report(PolicySnapshot s, int unused, int horizon, Instant at, LocalDate day) {
            instants.add(at); days.add(day);
            if (faults > 0) { faults--; throw new IllegalStateException("synthetic engine fault"); }
            return PolicyInsightsTest.report(s);
        }
    }

    static PolicySnapshot withFailures(PolicySnapshot base, PolicySnapshot.CollectionFailure... failures) {
        return new PolicySnapshot(base.metadata(), base.sections(), base.objects(), List.of(failures));
    }

    final FakeStore store = new FakeStore();
    final FakeEngine engine = new FakeEngine();
    final PolicyBackgroundLock lock = new PolicyBackgroundLock();
    final PolicyInsightCountWriter writer = new PolicyInsightCountWriter(store, engine, lock);

    void stored(String id, PolicySnapshot snapshot, Instant at) { engine.snapshots.put(id, snapshot); store.current.put(id, at); }

    @Test void s4_7_aRuleCompleteCollectionIsCountedAtItsOwnInstantWithItsUtcLedgerDay() {
        stored("pkg-1", PolicyInsightCountsTest.cpFixture(), AT);
        assertEquals(PolicyInsightCountWriter.Outcome.COUNTED, writer.runOnce());
        var h = store.headers.get(0);
        assertEquals("COUNTED", h.countState()); assertNull(h.notCountedReason());
        assertEquals(AT, h.snapshotCollectedAt());
        assertEquals(LocalDate.parse("2026-12-01"), h.ledgerDay(), "the UTC date of the collection");
        assertEquals(List.of(AT), engine.instants, "S4-10: evaluated at the collection instant");
        assertEquals(List.of(LocalDate.parse("2026-12-01")), engine.days);
        assertEquals(180, h.unusedDays()); assertEquals(14, h.expiringHorizonDays()); assertEquals(PolicyInsightCounts.DEFINITION_VERSION, h.definitionVersion());
        assertNotNull(h.facts());
        assertEquals(3, h.facts().securityRulesEnabled());
        assertEquals(14, store.rows.get(h).stream().filter(r -> r.rowKind().equals("TYPE_TOTAL")).count());
        assertEquals(PolicyInsightCountWriter.Outcome.IDLE, writer.runOnce(), "a steady fleet does nothing");
    }

    @Test void s4_7_aLostLayerIsNotCountedWithNoCountsAndAPendingCheckpointWritesNothing() {
        var base = PolicyInsightCountsTest.cpFixture();
        stored("pkg-lost", withFailures(base, new PolicySnapshot.CollectionFailure("layer-9", "TimedOut")), AT);
        stored("pkg-pending", withFailures(base, new PolicySnapshot.CollectionFailure("layer-8", "COLLECTION_PENDING")), AT.minusSeconds(60));
        // Oldest first: the checkpoint is passed over (nothing written), then the lost layer gets its NOT_COUNTED header.
        assertEquals(PolicyInsightCountWriter.Outcome.PENDING_SKIPPED, writer.runOnce());
        assertEquals(0, store.writes, "a checkpoint writes nothing");
        assertEquals(PolicyInsightCountWriter.Outcome.NOT_COUNTED_INCOMPLETE, writer.runOnce());
        var h = store.headers.get(0);
        assertEquals("pkg-lost", h.policyId());
        assertEquals("NOT_COUNTED", h.countState()); assertEquals("COLLECTION_INCOMPLETE", h.notCountedReason());
        assertNull(h.facts(), "no rule counts or denominators: never a zero"); assertNull(h.ledgerDay());
        assertEquals(List.of(), store.rows.get(h));
        assertTrue(engine.instants.isEmpty(), "no analysis of a collection that is not rule-complete");
        assertEquals(PolicyInsightCountWriter.Outcome.IDLE, writer.runOnce(), "the checkpoint stays passed over until its collection changes");
        // The publisher replaces the checkpoint with the final, rule-complete snapshot: counted.
        stored("pkg-pending", base, AT.plusSeconds(60));
        assertEquals(PolicyInsightCountWriter.Outcome.COUNTED, writer.runOnce());
    }

    @Test void s4_8_aSecondWriterOrAReplacedSnapshotWritesNothing() {
        stored("pkg-1", PolicyInsightCountsTest.cpFixture(), AT);
        var other = new PolicyInsightCountWriter(store, engine, new PolicyBackgroundLock());
        assertEquals(PolicyInsightCountWriter.Outcome.COUNTED, writer.runOnce());
        // A replica whose due list is stale writes the same key: the store refuses it.
        var stale = new PolicyInsightCountWriter(new PolicyInsightCountWriter.Store() {
            @Override public List<PackageRef> due(int u, int h, int v) { return List.of(new PackageRef("pkg-1", AT, "CP", "src-1", "dom-1")); }
            @Override public Written write(Header header, List<CountRow> rows) { return store.write(header, rows); }
        }, engine, new PolicyBackgroundLock());
        assertEquals(PolicyInsightCountWriter.Outcome.ALREADY_COUNTED, stale.runOnce());
        assertEquals(1, store.headers.size());
        assertEquals(PolicyInsightCountWriter.Outcome.IDLE, other.runOnce());
        // The snapshot is replaced between the due read and the write: nothing written for the old key, the new one is due.
        var racing = new PolicyInsightCountWriter(new PolicyInsightCountWriter.Store() {
            @Override public List<PackageRef> due(int u, int h, int v) { return List.of(new PackageRef("pkg-1", AT.minusSeconds(5), "CP", "src-1", "dom-1")); }
            @Override public Written write(Header header, List<CountRow> rows) { return store.write(header, rows); }
        }, engine, new PolicyBackgroundLock());
        assertEquals(PolicyInsightCountWriter.Outcome.SNAPSHOT_CHANGED, racing.runOnce());
        assertEquals(1, store.headers.size());
    }

    @Test void s4_9_aThresholdChangeAddsASecondHeaderAndLeavesTheFirstUntouched() {
        stored("pkg-1", PolicyInsightCountsTest.cpFixture(), AT);
        assertEquals(PolicyInsightCountWriter.Outcome.COUNTED, writer.runOnce());
        var first = store.headers.get(0);
        engine.unusedDays = 90;
        assertEquals(PolicyInsightCountWriter.Outcome.COUNTED, writer.runOnce());
        assertEquals(2, store.headers.size());
        assertSame(first, store.headers.get(0));
        assertEquals(List.of(180, 90), store.headers.stream().map(Header::unusedDays).toList());
        assertEquals(PolicyInsightCountWriter.Outcome.IDLE, writer.runOnce());
    }

    @Test void s4_11_anEngineFaultIsRetriedAndTheThirdConsecutiveOneIsStoredAsEngineFailed() {
        stored("pkg-1", PolicyInsightCountsTest.cpFixture(), AT);
        engine.faults = 3;
        assertEquals(PolicyInsightCountWriter.Outcome.FAILED, writer.runOnce());
        assertEquals(PolicyInsightCountWriter.Outcome.FAILED, writer.runOnce());
        assertTrue(store.headers.isEmpty(), "a failure rolls back its own work only and stores nothing before the third attempt");
        assertEquals(PolicyInsightCountWriter.Outcome.ENGINE_FAILED, writer.runOnce());
        var h = store.headers.get(0);
        assertEquals("NOT_COUNTED", h.countState()); assertEquals("ENGINE_FAILED", h.notCountedReason()); assertNull(h.facts());
        assertEquals(PolicyInsightCountWriter.Outcome.IDLE, writer.runOnce(), "the writer stops spending CPU on it");
    }

    @Test void s4_11_aWriteFaultCountsAsAnAttemptAndASuccessResetsTheCount() {
        stored("pkg-1", PolicyInsightCountsTest.cpFixture(), AT);
        store.writeFault = new IllegalStateException("synthetic write fault");
        assertEquals(PolicyInsightCountWriter.Outcome.FAILED, writer.runOnce());
        assertEquals(PolicyInsightCountWriter.Outcome.FAILED, writer.runOnce());
        store.writeFault = null;
        assertEquals(PolicyInsightCountWriter.Outcome.COUNTED, writer.runOnce());
        assertEquals("COUNTED", store.headers.get(0).countState());
    }

    @Test void s4_12_theWriterSkipsItsTickWhileTheBackgroundLockIsHeld() {
        stored("pkg-1", PolicyInsightCountsTest.cpFixture(), AT);
        lock.acquire();
        try { assertEquals(PolicyInsightCountWriter.Outcome.LOCKED, writer.runOnce()); }
        finally { lock.release(); }
        assertEquals(0, store.writes);
        assertEquals(PolicyInsightCountWriter.Outcome.COUNTED, writer.runOnce());
        assertFalse(lock.held(), "the lock is released after a tick");
    }

    @Test void s4_12_whileTheWriterAnalysesARequestStillFindsASlotAndTheFleetTickWaitsForTheLock() throws Exception {
        var mapper = new ObjectMapper();
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, new TopologyNamePseudonymizer(new byte[32]), null,
            new SubnetPreservingIpMasker(new byte[32]));
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        query.setHygieneComputer((s, days, now) -> {
            entered.countDown();
            try { assertTrue(release.await(30, TimeUnit.SECONDS)); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            return PolicyHygiene.analyze(s, days, now, 250000);
        });
        var snapshot = PolicyInsightCountsTest.cpFixture();
        var real = new PolicyInsightCountWriter.Engine() {
            @Override public int unusedDays() { return 180; }
            @Override public int expiringHorizonDays() { return 14; }
            @Override public Optional<PolicySnapshot> find(String id) { return Optional.of(snapshot); }
            @Override public PolicyInsights.Report report(PolicySnapshot s, int u, int h, Instant at, LocalDate day) { return query.countReport(s, u, h, at, day); }
        };
        store.current.put("pkg-1", AT);
        var shared = new PolicyBackgroundLock();
        var busy = new PolicyInsightCountWriter(store, real, shared);
        var executor = Executors.newSingleThreadExecutor();
        try {
            Future<PolicyInsightCountWriter.Outcome> running = executor.submit(busy::runOnce);
            assertTrue(entered.await(30, TimeUnit.SECONDS));
            assertEquals(1, query.freeAnalysisSlots(), "the background pass holds one slot; a request finds the other");
            assertTrue(shared.held());
            assertFalse(shared.tryAcquire(), "the fleet hygiene tick (or another writer tick) cannot start beside it");
            release.countDown();
            assertEquals(PolicyInsightCountWriter.Outcome.COUNTED, running.get(30, TimeUnit.SECONDS));
            assertEquals(2, query.freeAnalysisSlots());
            assertFalse(shared.held());
        } finally {
            release.countDown();
            executor.shutdownNow();
        }
    }

    @Test void theFleetHygieneTickTakesTheSharedLockSoTheWriterSkipsMeanwhile() throws Exception {
        var shared = new PolicyBackgroundLock();
        var summary = new PolicyHygieneFleetSummary(mock(PolicyQueryService.class));
        summary.setBackgroundLock(shared);
        stored("pkg-1", PolicyInsightCountsTest.cpFixture(), AT);
        var lockedWriter = new PolicyInsightCountWriter(store, engine, shared);
        shared.acquire();
        try { assertEquals(PolicyInsightCountWriter.Outcome.LOCKED, lockedWriter.runOnce()); }
        finally { shared.release(); }
        summary.keepCurrent();
        assertFalse(shared.held(), "the fleet tick releases the lock even when its pass fails");
        assertEquals(PolicyInsightCountWriter.Outcome.COUNTED, lockedWriter.runOnce());
    }

    @Test void anUnsupportedVendorIsNeverDueBecauseTheStoreListsCpAndPanOnly() {
        assertEquals(List.of("CP", "PAN"), PolicyInsightCountRepository.VENDORS);
        assertEquals(PolicyInsightCountWriter.Outcome.IDLE, writer.runOnce());
    }
}
