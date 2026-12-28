package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import org.jooq.*;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.*;
import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration.ArtefactStoreAccess;

/** catalog() asked the local service for every policy on every call; the decrypt and XML parse now follow the artefact. */
@ScaledTimeout(60) // only so that a waiter that is never released fails the run instead of hanging it
class LocalFirewallPolicyCacheTest {
    static final int CALLERS = 8;
    static final String ASA = "ASA Version 9.18(4)22\n";
    final ExecutorService threads = Executors.newCachedThreadPool();
    @AfterEach void stopThreads() { threads.shutdownNow(); }
    static final String XML = "<config><devices><entry name='localhost.localdomain'><vsys><entry name='vsys1'>"
        + "<rulebase><security><rules><entry name='Synthetic rule'><action>allow</action></entry></rules></security>"
        + "</rulebase></entry></vsys></entry></devices></config>";
    final AtomicLong clock = new AtomicLong(0);
    final List<org.jooq.Record> listed = new ArrayList<>();
    final ArtefactStore store = mock(ArtefactStore.class);
    final LocalFirewallPolicyService service;

    LocalFirewallPolicyCacheTest() throws Exception {
        var db = mock(DSLContext.class);
        @SuppressWarnings("unchecked") Result<org.jooq.Record> rows = mock(Result.class);
        when(rows.iterator()).thenAnswer(call -> listed.iterator());
        when(rows.isEmpty()).thenAnswer(call -> listed.isEmpty());
        when(db.fetch(anyString())).thenReturn(rows);
        TransactionBoundary tx = new TransactionBoundary() {
            @Override public <T> T inTransaction(java.util.function.Function<DSLContext, T> work) { return work.apply(db); }
        };
        when(store.retrieve(any(), any(), eq(false))).thenAnswer(call -> new ByteArrayInputStream(XML.getBytes(StandardCharsets.UTF_8)));
        service = new LocalFirewallPolicyService(tx, new ArtefactStoreAccess(store), 1_000, 60_000_000_000L, clock::get);
    }
    private org.jooq.Record row(String device, String artefact, String collectedAt) {
        var row = mock(org.jooq.Record.class);
        when(row.get("device_id", String.class)).thenReturn(device);
        when(row.get(0, String.class)).thenReturn(device); // the enrolled-id read behind the coverage counts
        when(row.get("collected_at", Timestamp.class)).thenReturn(Timestamp.from(java.time.Instant.parse(collectedAt)));
        when(row.get("artefact_ref", String.class)).thenReturn(artefact);
        when(row.get("wrapped_data_key", byte[].class)).thenReturn(new byte[32]);
        when(row.get("compression", String.class)).thenReturn("none");
        return row;
    }

    @Test void unchangedArtefactIsParsedOnceAndSharedUntilTheTtl() {
        listed.add(row("device-1", "artefact-1", "2026-10-01T12:00:00Z"));
        var first = service.snapshots();
        for (int i = 0; i < 10; i++) assertSame(first.get(0), service.snapshots().get(0));
        assertEquals(1, service.parseCount());
        clock.addAndGet(60_000_000_000L);
        service.snapshots();
        assertEquals(2, service.parseCount(), "the short TTL bounds how long a parse is trusted");
    }

    @Test void newerArtefactReplacesTheParseAndUnlistedDevicesAreDropped() {
        listed.add(row("device-1", "artefact-1", "2026-10-01T12:00:00Z")); listed.add(row("device-2", "artefact-2", "2026-10-01T12:00:00Z"));
        var before = service.snapshots();
        assertEquals(2, before.size()); assertEquals(2, service.parseCount());
        listed.set(0, row("device-1", "artefact-1b", "2026-10-02T12:00:00Z"));
        var after = service.snapshots();
        assertEquals(3, service.parseCount(), "only the replaced device is parsed again");
        assertNotSame(before.get(0), after.get(0)); assertSame(before.get(1), after.get(1));
        listed.remove(1);
        assertEquals(1, service.snapshots().size());
        listed.add(row("device-2", "artefact-2", "2026-10-01T12:00:00Z"));
        service.snapshots();
        assertEquals(4, service.parseCount(), "a device that left the listing does not keep a stale parse");
    }

    /** Every load of the store waits until released, then reads {@code text}; a null text is a read that fails. */
    private CountDownLatch blockedStore(String text) throws Exception {
        var release = new CountDownLatch(1);
        doAnswer(call -> { release.await(); return stored(text); }).when(store).retrieve(any(), any(), eq(false));
        return release;
    }
    private void openStore(String text) throws Exception {
        doAnswer(call -> stored(text)).when(store).retrieve(any(), any(), eq(false));
    }
    private static ByteArrayInputStream stored(String text) {
        if (text == null) throw new IllegalStateException("synthetic unreadable artefact");
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }
    private static void until(LongSupplier value, long expected) throws InterruptedException {
        while (value.getAsLong() < expected) Thread.sleep(1);
    }
    /** CALLERS calls that start together; the load is released only after every one of them has missed the cache. */
    private <T> List<Future<T>> together(CountDownLatch release, Callable<T> call) throws Exception {
        var start = new CyclicBarrier(CALLERS);
        long before = service.missCount();
        List<Future<T>> calls = new ArrayList<>();
        for (int i = 0; i < CALLERS; i++) calls.add(threads.submit(() -> { start.await(); return call.call(); }));
        until(service::missCount, before + CALLERS);
        release.countDown();
        return calls;
    }

    @Test void callersThatMissTogetherShareOneParse() throws Exception {
        listed.add(row("device-1", "artefact-1", "2026-10-01T12:00:00Z"));
        var calls = together(blockedStore(XML), service::snapshots);
        var first = calls.get(0).get().get(0);
        for (var call : calls) assertSame(first, call.get().get(0));
        assertEquals(1, service.parseCount());
    }

    @Test void aFailedSharedPaloAltoParseReachesEveryCallerAndIsNotRemembered() throws Exception {
        listed.add(row("device-1", "artefact-1", "2026-10-01T12:00:00Z"));
        for (var call : together(blockedStore(null), service::snapshots)) {
            var failed = assertThrows(ExecutionException.class, call::get);
            assertEquals("LOCAL_POLICY_CONFIGURATION_UNAVAILABLE", failed.getCause().getMessage());
        }
        verify(store, times(1)).retrieve(any(), any(), eq(false));
        openStore(XML);
        assertEquals(1, service.snapshots().size());
        assertEquals(1, service.parseCount());
    }

    @Test void aFailedSharedAsaParseCountsAsNotReadableForEveryCallerAndIsTriedAgain() throws Exception {
        listed.add(row("device-1", "artefact-1", "2026-10-01T12:00:00Z"));
        for (var call : together(blockedStore("not a configuration"), service::asaSnapshots)) assertEquals(List.of(), call.get());
        assertEquals(1, service.asaParseCount());
        assertEquals(new LocalFirewallPolicyService.GatewayCoverage(1, 0, 0, 1), service.gatewayCoverage().get("cisco_asa"));
        openStore(ASA);
        assertEquals(1, service.asaSnapshots().size());
        assertEquals(2, service.asaParseCount());
        assertEquals(new LocalFirewallPolicyService.GatewayCoverage(1, 1, 0, 0), service.gatewayCoverage().get("cisco_asa"));
        service.asaSnapshots();
        assertEquals(2, service.asaParseCount(), "the successful parse is cached");
    }

    @Test void asaAndFortiGateCallersThatMissTogetherShareOneParse() throws Exception {
        listed.add(row("device-1", "artefact-1", "2026-10-01T12:00:00Z"));
        var asa = together(blockedStore(ASA), service::asaSnapshots);
        var first = asa.get(0).get().get(0);
        for (var call : asa) assertSame(first, call.get().get(0));
        assertEquals(1, service.asaParseCount());
        for (var call : together(blockedStore("not a configuration"), service::fgtSnapshots)) assertEquals(List.of(), call.get());
        assertEquals(1, service.fgtParseCount());
        assertEquals(new LocalFirewallPolicyService.GatewayCoverage(1, 0, 0, 1), service.gatewayCoverage().get("fortinet"));
    }

    private static VersionedWeightedCache<String> cache() { return new VersionedWeightedCache<>(10); }

    @Test void differentDevicesLoadAtTheSameTime() throws Exception {
        var cache = cache();
        var bothInside = new CyclicBarrier(2); // passes only if neither load waits for the other
        var one = threads.submit(() -> cache.getOrLoad("device-1", "v1", () -> { bothInside.await(); return "one"; }, v -> 1));
        var two = threads.submit(() -> cache.getOrLoad("device-2", "v1", () -> { bothInside.await(); return "two"; }, v -> 1));
        assertEquals("one", one.get()); assertEquals("two", two.get());
        assertEquals(0, cache.loading());
    }

    @Test void aValueHeavierThanTheBoundIsStillSharedButNotKept() throws Exception {
        var cache = cache();
        var release = new CountDownLatch(1);
        var one = threads.submit(() -> cache.getOrLoad("device-1", "v1", () -> { release.await(); return "heavy"; }, v -> 11));
        until(cache::misses, 1);
        var two = threads.submit(() -> cache.getOrLoad("device-1", "v1", () -> "second load", v -> 11));
        until(cache::misses, 2);
        release.countDown();
        assertSame(one.get(), two.get());
        assertEquals(0, cache.size());
    }

    @Test void anInterruptedWaiterGetsTheValueAndStaysInterrupted() throws Exception {
        var cache = cache();
        var release = new CountDownLatch(1);
        var first = threads.submit(() -> cache.getOrLoad("device-1", "v1", () -> { release.await(); return "value"; }, v -> 1));
        until(cache::misses, 1);
        var waiter = threads.submit(() -> {
            Thread.currentThread().interrupt();
            String value = cache.getOrLoad("device-1", "v1", () -> "second load", v -> 1);
            return value + " " + Thread.interrupted();
        });
        until(cache::misses, 2);
        release.countDown();
        assertEquals("value", first.get());
        assertEquals("value true", waiter.get());
    }

    @Test void anInterruptedFirstCallerDoesNotPassItsFailureToTheWaiters() throws Exception {
        var cache = cache();
        var release = new CountDownLatch(1);
        var first = threads.submit(() -> cache.getOrLoad("device-1", "v1", () -> {
            release.await();
            Thread.currentThread().interrupt();
            throw new IOException("synthetic interrupted read");
        }, v -> 1));
        until(cache::misses, 1);
        var waiter = threads.submit(() -> cache.getOrLoad("device-1", "v1", () -> "loaded by the waiter", v -> 1));
        until(cache::misses, 2);
        release.countDown();
        assertEquals("loaded by the waiter", waiter.get());
        assertInstanceOf(IOException.class, assertThrows(ExecutionException.class, first::get).getCause());
        assertEquals(0, cache.loading());
    }

    @Test void anErrorInTheLoadReleasesTheWaitersAndIsNotRemembered() throws Exception {
        var cache = cache();
        var release = new CountDownLatch(1);
        var error = new LinkageError("synthetic");
        var first = threads.submit(() -> cache.getOrLoad("device-1", "v1", () -> { release.await(); throw error; }, v -> 1));
        until(cache::misses, 1);
        var waiter = threads.submit(() -> cache.getOrLoad("device-1", "v1", () -> "second load", v -> 1));
        until(cache::misses, 2);
        release.countDown();
        assertSame(error, assertThrows(ExecutionException.class, first::get).getCause());
        assertSame(error, assertThrows(ExecutionException.class, waiter::get).getCause());
        assertEquals(0, cache.loading());
        assertEquals("next", cache.getOrLoad("device-1", "v1", () -> "next", v -> 1));
    }
}
