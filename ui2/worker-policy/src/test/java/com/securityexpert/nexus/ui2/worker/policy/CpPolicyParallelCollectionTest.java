package com.securityexpert.nexus.ui2.worker.policy;

import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.io.ByteArrayOutputStream;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.capability.*;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.*;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.worker.JobCancellationScope;
import com.securityexpert.nexus.ui2.worker.discovery.cp.MgmtCliCommands;
import com.securityexpert.nexus.ui2.worker.transcript.*;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;
import com.securityexpert.nexus.ui2.worker.transport.InstalledAdmission;

@ScaledTimeout(60) // a hang guard; 15 s timed out on the 2-core CI runner (2026-11-04)
class CpPolicyParallelCollectionTest {
    @org.junit.jupiter.api.BeforeEach void isolateRuleCollection() { System.setProperty("ui2.policy.cp.collect-objects", "false"); }
    @org.junit.jupiter.api.AfterEach void restoreObjectCollection() { System.clearProperty("ui2.policy.cp.collect-objects"); }
    private final DeviceTransport transport = mock(DeviceTransport.class);
    private final PolicyCollectionRepository repository = mock(PolicyCollectionRepository.class);
    private final GateRegistryPort gates = key -> GateRegistryFixtureLoader.loadFromStream(
        getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml")).stream().filter(r -> r.key().equals(key) && !r.gateId().equals("cp_policy_access_rulebase_hits")).toList();
    private final DiscoveryRun run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
        DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    private final PolicyCollectionRepository.Request request = new PolicyCollectionRepository.Request("mds-1", "", false, PolicyCollectionRepository.Mode.FULL, "", 0);
    private final Set<TransportSession> opened = ConcurrentHashMap.newKeySet(), closed = ConcurrentHashMap.newKeySet();
    private final Set<String> busy = ConcurrentHashMap.newKeySet();
    private final AtomicInteger sequence = new AtomicInteger(), active = new AtomicInteger(), peak = new AtomicInteger();
    private final List<String> reads = new CopyOnWriteArrayList<>();

    private CheckPointPolicyCollector setup(int maximum, Function<String, ExecResult> answer) {
        doAnswer(call -> {
            String id = "synthetic-session-" + sequence.incrementAndGet();
            TransportSession session = () -> id; opened.add(session);
            assertTrue(opened.size() - closed.size() <= maximum);
            return new ConnectResult.Authenticated(session);
        }).when(transport).connect(any(), any(), any());
        doAnswer(call -> { closed.add(call.getArgument(0)); return null; }).when(transport).disconnect(any());
        doAnswer(call -> {
            TransportSession session = call.getArgument(0);
            assertTrue(busy.add(session.sessionId()), "A session cannot carry concurrent reads");
            int count = active.incrementAndGet(); peak.accumulateAndGet(count, Math::max);
            String command = ((ExecSpec) call.getArgument(1)).command(); reads.add(command);
            try { return answer.apply(command); }
            finally { active.decrementAndGet(); busy.remove(session.sessionId()); }
        }).when(transport).execInteractive(any(), any(), any());
        when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(true);
        when(repository.targets(anyString(), anyString(), anyString())).thenReturn(List.of());
        return new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), maximum);
    }

    private static String layerListing(String... entries) {
        return "{\"from\":1,\"to\":" + entries.length + ",\"total\":" + entries.length + ",\"access-layers\":[" + String.join(",", entries) + "]}";
    }
    private static List<String> ends(PolicySnapshot snapshot) {
        return snapshot.metadata().layerEnds().stream().map(end -> String.valueOf(end.action())).toList();
    }
    private CheckPointPolicyCollector withLayers(int maximum, ExecResult listing) {
        return setup(maximum, c -> c.contains("show-access-layers") ? listing : answer(c));
    }

    @Test void layerEndSettingReachesTheSnapshotAndOnlyTwoWordsAreKnown() {
        for (int maximum : List.of(1, 4)) {
            for (var expected : Map.of("\"implicit-cleanup-action\":\"drop\",", "drop", "\"implicit-cleanup-action\":\"accept\",", "accept",
                    "\"implicit-cleanup-action\":\"Accept\",", "null", "\"implicit-cleanup-action\":\"ask\",", "null", "", "null").entrySet()) {
                var collector = withLayers(maximum, ok(layerListing("{" + expected.getKey() + "\"uid\":\"layer\"}")));
                var snapshot = collector.collect(run, request, () -> true).get(0);
                assertEquals(List.of(expected.getValue()), ends(snapshot), expected.getKey());
                assertEquals("null".equals(expected.getValue()) ? null : expected.getValue(),
                        snapshot.layerEndAction(snapshot.sections().stream()
                                .filter(section -> section.source().equals("CP access layer")).toList()), expected.getKey());
                cleanup();
            }
        }
    }

    @Test void incompleteOrRefusedLayerReadNeverFailsOrShortensThePolicy() {
        for (int maximum : List.of(1, 4)) {
            var whole = setup(maximum, this::answer).collect(run, request, () -> true).get(0);
            var collector = setup(maximum, c -> !c.contains("show-access-layers") ? answer(c)
                    : c.contains("offset '0'") ? ok("{\"from\":1,\"to\":1,\"total\":2,\"access-layers\":[{\"uid\":\"layer\",\"implicit-cleanup-action\":\"accept\"}]}")
                    : new ExecResult.TimedOut());
            var snapshot = collector.collect(run, request, () -> true).get(0);
            assertEquals(List.of("null"), ends(snapshot));
            assertEquals(rules(whole), rules(snapshot));
            assertTrue(snapshot.failures().isEmpty());
            cleanup();
        }
    }

    @Test void missingLayerGateLeavesACompletePolicyWithTheSettingNotRead() {
        for (int maximum : List.of(1, 4)) {
            setup(maximum, this::answer);
            reads.clear();
            GateRegistryPort without = key -> gates.findByCanonicalKey(key).stream()
                    .filter(row -> !row.gateId().equals("cp_policy_access_layers")).toList();
            var snapshot = new CheckPointPolicyCollector(transport, without, repository, Duration.ofHours(2), maximum)
                    .collect(run, request, () -> true).get(0);
            assertTrue(reads.stream().noneMatch(c -> c.contains("show-access-layers")));
            assertEquals(List.of("null"), ends(snapshot));
            assertTrue(snapshot.failures().isEmpty());
            assertEquals(400, rules(snapshot).size());
            cleanup();
        }
    }

    @Test void throttledDomainsAreExplicitInSerialAndParallel() {
        for (int maximum : List.of(1, 4)) {
            var collector = setup(maximum, this::answer);
            when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(false);
            var failures = new ArrayList<PolicySnapshot.CollectionFailure>();
            int before = reads.size();
            assertTrue(collector.collect(run, request, () -> true, s -> fail("Throttled domain published"), failures::add).isEmpty());
            assertEquals(List.of("THROTTLED"), failures.stream().map(PolicySnapshot.CollectionFailure::reason).toList());
            assertEquals(1, reads.size() - before);
            var transcript = new JobTranscript();
            try (var scope = JobTranscriptScope.open(transcript)) {
                assertTrue(collector.collect(run, request, () -> true).isEmpty());
            }
            var bytes = new ByteArrayOutputStream();
            assertDoesNotThrow(() -> transcript.writeTo(bytes));
            assertTrue(bytes.toString(java.nio.charset.StandardCharsets.UTF_8).contains("THROTTLED"));
            assertEquals(2, reads.size() - before);
            cleanup();
        }
    }

    @Test void throttledDomainDoesNotAbortOtherDomainsInSerialAndParallel() {
        for (int maximum : List.of(1, 4)) {
            var collector = setup(maximum, command -> {
                if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
                if (command.contains("show-domains")) return ok("{\"total\":2,\"objects\":["
                    + domain("throttled", "DOM-BRAVO-02") + "," + domain("domain-01", "DOM-TANGO-01") + "]}");
                if (command.contains("show-last-published-session")) return ok("{}");
                return answer(command);
            });
            String throttled = PolicySnapshot.ref("mds-1", "throttled");
            when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), eq(throttled))).thenReturn(false);
            var changed = new PolicyCollectionRepository.Request("mds-1", "", true);
            var failures = new ArrayList<PolicySnapshot.CollectionFailure>();
            var snapshots = collector.collect(run, changed, () -> true, s -> {}, failures::add);
            assertEquals(List.of(new PolicySnapshot.CollectionFailure(throttled, "THROTTLED")), failures);
            assertEquals(1, snapshots.size());
            assertTrue(snapshots.get(0).failures().isEmpty());
            assertEquals(1, collector.collect(run, changed, () -> true).size());
            assertFalse(reads.stream().anyMatch(c -> c.contains("show-packages") && c.contains("DOM-BRAVO-02")));
            cleanup();
        }
    }

    @Test void domainsOutsideRequestedScopeAreNotThrottledInSerialAndParallel() {
        for (int maximum : List.of(1, 4)) {
            var collector = setup(maximum, command -> {
                if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
                if (command.contains("show-domains")) return ok("{\"total\":2,\"objects\":["
                    + domain("outside", "DOM-BRAVO-02") + "," + domain("domain-01", "DOM-TANGO-01") + "]}");
                if (command.contains("show-last-published-session")) return ok("{}");
                return answer(command);
            });
            String outside = PolicySnapshot.ref("mds-1", "outside");
            when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), eq(outside))).thenReturn(false);
            var scoped = new PolicyCollectionRepository.Request("mds-1", PolicySnapshot.ref("mds-1", "domain-01"), true);
            var failures = new ArrayList<PolicySnapshot.CollectionFailure>();
            assertEquals(1, collector.collect(run, scoped, () -> true, s -> {}, failures::add).size());
            assertTrue(failures.isEmpty());
            verify(repository, never()).beginDomain(any(PolicyCollectionRepository.Request.class), eq(outside));
            assertFalse(reads.stream().anyMatch(c -> c.contains("show-packages") && c.contains("DOM-BRAVO-02")));
            cleanup();
        }
    }

    @Test void fiveDomainsReuseFourAndRecollectOnlyTheRuleGapInSerialAndParallel() throws Exception {
        var json = new com.fasterxml.jackson.databind.ObjectMapper();
        for (int maximum : List.of(1, 4)) {
            var saved = new HashMap<String, PolicyCollectionRepository.DomainRun>();
            var collector = setup(maximum, command -> {
                if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
                if (command.contains("show-domains")) return ok("{\"total\":5,\"objects\":[" +
                    java.util.stream.IntStream.rangeClosed(1, 5).mapToObj(i -> domain("domain-" + i, "DOM-TANGO-0" + i))
                        .collect(java.util.stream.Collectors.joining(",")) + "]}");
                if (command.contains("show-last-published-session")) return ok("{\"uid\":\"published-001\",\"publish-time\":{\"posix\":1791158400000,\"iso-8601\":\"2026-10-05T00:00Z\"}}");
                if (command.contains("show-access-rulebase") && command.contains("DOM-TANGO-05")) return new ExecResult.TimedOut();
                return answer(command);
            });
            when(repository.previousDomain(anyString(), anyString())).thenAnswer(c -> Optional.ofNullable(saved.get(c.getArgument(1))));
            when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
            when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class),
                anyString(), anyInt(), nullable(String.class), anyString())).thenAnswer(c -> {
                    saved.put(c.getArgument(1), new PolicyCollectionRepository.DomainRun(c.getArgument(3), c.getArgument(4), c.getArgument(5)));
                    return true;
                });
            var full = new PolicyCollectionRepository.Request("mds-1", "", true, PolicyCollectionRepository.Mode.FULL, "job-full", 1);
            assertEquals(5, collector.collect(run, full, () -> true, s -> {}).size());
            assertEquals(4, saved.values().stream().filter(PolicyCollectionRepository.DomainRun::complete).count());
            assertFalse(saved.get(PolicySnapshot.ref("mds-1", "domain-5")).complete());
            reads.clear();
            var changed = new PolicyCollectionRepository.Request("mds-1", "", false, PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-changed", 1);
            assertEquals(5, collector.collect(run, changed, () -> true, s -> {}).size());
            var packageReads = reads.stream().filter(c -> c.contains("show-packages")).toList();
            assertEquals(1, packageReads.size());
            assertTrue(packageReads.get(0).contains("DOM-TANGO-05"));
            cleanup();
        }
    }

    @Test void packageTimeoutPreservesFailureAndOtherDomainsContinue() {
        var collector = setup(4, command -> {
            if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
            if (command.contains("show-domains")) return ok("{\"total\":2,\"objects\":[" + domain("broken", "DOM-BRAVO-02") + "," + domain("domain-01", "DOM-TANGO-01") + "]}");
            if (command.contains("show-packages") && command.contains("'DOM-BRAVO-02'")) return new ExecResult.TimedOut();
            return answer(command);
        });
        List<PolicySnapshot> published = new ArrayList<>();
        List<PolicySnapshot.CollectionFailure> failures = new ArrayList<>();
        var snapshots = collector.collect(run, request, () -> true, published::add, failures::add);
        assertEquals(1, snapshots.size());
        assertEquals(1, failures.size());
        assertTrue(failures.get(0).reason().endsWith(": TIMEOUT"));
        assertEquals("Packages", failures.get(0).layerName());
        assertEquals(PolicySnapshot.ref("mds-1", "broken"), failures.get(0).layerRef());
        assertFalse(snapshots.get(0).sections().isEmpty());
        assertTrue(published.contains(snapshots.get(0)));
        assertEquals(1, reads.stream().filter(c -> c.equals(MgmtCliCommands.showPackages("DOM-BRAVO-02"))).count());
        cleanup();
    }

    private static ExecResult ok(String json) { return new ExecResult.Completed(json, 0); }
    private static String domain(String uid, String name) { return "{\"uid\":\"" + uid + "\",\"name\":\"" + name + "\"}"; }
    private static String packages(String layers) {
        return "{\"from\":1,\"to\":1,\"total\":1,\"packages\":[{\"uid\":\"pkg-01\",\"name\":\"Package\",\"access-layers\":[" + layers + "],\"installation-targets\":[]}]}";
    }
    private static int offset(String command) {
        var matcher = java.util.regex.Pattern.compile(" offset '([0-9]+)'").matcher(command);
        assertTrue(matcher.find()); return Integer.parseInt(matcher.group(1));
    }
    private static ExecResult page(String uid, int offset, int to, int total, String rules, String dictionary) {
        return ok("{\"uid\":\"" + uid + "\",\"name\":\"Layer\",\"from\":" + (offset + 1) + ",\"to\":" + to
            + ",\"total\":" + total + ",\"rulebase\":[" + rules + "],\"objects-dictionary\":[" + dictionary + "]}");
    }
    private static String rule(String uid) { return "{\"uid\":\"" + uid + "\",\"type\":\"access-rule\"}"; }
    private static String pageRules(int offset, int to) {
        return java.util.stream.IntStream.range(offset, to).mapToObj(i -> rule("r" + i))
            .collect(java.util.stream.Collectors.joining(","));
    }
    private ExecResult answer(String command) {
        if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
        if (command.contains("show-domains")) return ok("{\"total\":1,\"objects\":[" + domain("domain-01", "DOM-TANGO-01") + "]}");
        if (command.contains("show-packages")) return ok(packages(domain("layer", "Layer")));
        if (command.contains("show-nat-rulebase")) return page("nat", 0, 0, 0, "", "");
        int offset = offset(command);
        return page("layer", offset, Math.min(offset + 100, 400), 400, pageRules(offset, Math.min(offset + 100, 400)), "");
    }
    private static List<String> rules(PolicySnapshot snapshot) {
        return snapshot.sections().stream().flatMap(s -> s.rules().stream()).map(PolicySnapshot.Rule::uuid).toList();
    }
    private void cleanup() { assertEquals(opened, closed); assertTrue(busy.isEmpty()); assertTrue(peak.get() <= 4); }
    private static void await(CountDownLatch latch) {
        try { assertTrue(latch.await(5, TimeUnit.SECONDS), "Expected concurrent work did not start"); }
        catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new AssertionError(interrupted); }
    }

    /**
     * Deterministic choreography, no sleeps and no reliance on thread scheduling. The adaptive limit starts at two, so
     * after the first page the in-flight access reads are offsets 100 and 200 and offset 300 is only submitted once the
     * coordinator has accepted a completion. Offset 200 waits until offset 100 is inside the transport (so the two reads
     * provably overlap), and offset 100 is held until offset 300 starts (so offset 200 provably completed and was
     * assembled first). The latches only gate the order; their time limit is a deadlock guard, not a tuning value.
     */
    @Test void outOfOrderPagesAreAssembledByOffsetAndPublishedIncrementally() {
        var firstInFlight = new CountDownLatch(1);
        var thirdStarted = new CountDownLatch(1);
        List<Integer> completionOrder = new CopyOnWriteArrayList<>();
        var collector = setup(4, command -> {
            if (!command.contains("show-access-rulebase")) return answer(command);
            int offset = offset(command);
            if (offset == 100) { firstInFlight.countDown(); await(thirdStarted); }
            if (offset == 200) await(firstInFlight);
            if (offset == 300) thirdStarted.countDown();
            var page = answer(command);
            completionOrder.add(offset);
            return page;
        });
        List<PolicySnapshot> checkpoints = new CopyOnWriteArrayList<>();
        var snapshots = collector.collect(run, request, () -> true, checkpoints::add);
        // The scenario really happened: page 200 finished reading before page 100, and the reads overlapped.
        assertTrue(completionOrder.indexOf(200) >= 0 && completionOrder.indexOf(100) >= 0, completionOrder::toString);
        assertTrue(completionOrder.indexOf(200) < completionOrder.indexOf(100), completionOrder::toString);
        assertTrue(peak.get() >= 2, () -> "peak=" + peak.get());
        // Assembly is by offset, not by arrival order.
        assertEquals(java.util.stream.IntStream.range(0, 400).mapToObj(i -> "r" + i).toList(), rules(snapshots.get(0)));
        assertTrue(snapshots.get(0).failures().isEmpty());
        // Incremental publication: NAT finishes first (offset 100 is held), so an earlier checkpoint carries the access
        // layer as pending with none of its rules, and the last checkpoint is the complete policy.
        assertTrue(checkpoints.size() >= 2, () -> "checkpoints=" + checkpoints.size());
        var first = checkpoints.get(0);
        assertTrue(rules(first).isEmpty(), () -> "rules in first checkpoint=" + rules(first).size());
        assertTrue(first.failures().stream().anyMatch(f -> f.reason().equals("COLLECTION_PENDING")), () -> "failures=" + first.failures());
        assertEquals(snapshots.get(0), checkpoints.get(checkpoints.size() - 1));
        cleanup();
    }

    @Test void schedulerActuallyReachesFourWithoutSharingSessions() {
        var four = new CountDownLatch(4);
        var collector = setup(4, command -> {
            if (command.contains("show-access-rulebase")) {
                int offset = offset(command);
                if (offset >= 200 && offset <= 500) { four.countDown(); await(four); }
                return page("layer", offset, Math.min(offset + 100, 700), 700, pageRules(offset, Math.min(offset + 100, 700)), "");
            }
            return answer(command);
        });
        var snapshot = collector.collect(run, request, () -> true).get(0);
        assertTrue(snapshot.failures().isEmpty()); assertEquals(4, peak.get()); cleanup();
    }

    @Test void adaptiveLimitStartsAtTwoRampsAfterThreeAndHalvesWithAFloorOfOne() throws Exception {
        var transcript = new JobTranscript();
        try (var scope = JobTranscriptScope.open(transcript)) {
            var safety = new CpPolicyParallelCollection.Safety(4);
            assertEquals(2, safety.limit);
            safety.success(1); safety.success(1); assertEquals(2, safety.limit);
            safety.success(Duration.ofSeconds(60).toNanos());
            safety.success(1); safety.success(1); assertEquals(2, safety.limit);
            safety.success(1); assertEquals(4, safety.limit);
            safety.pressure(); assertEquals(2, safety.limit);
            safety.pressure(); safety.pressure(); assertEquals(1, safety.limit);
            safety.success(1); safety.success(1); safety.success(1); assertEquals(4, safety.limit);
        }
        var bytes = new ByteArrayOutputStream(); transcript.writeTo(bytes);
        assertTrue(bytes.toString(java.nio.charset.StandardCharsets.UTF_8).contains("policy concurrency=2 previous=4"));
        var capped = new CpPolicyParallelCollection.Safety(3);
        capped.success(1); capped.success(1); capped.success(1); assertEquals(3, capped.limit);
    }

    @Test void timeoutChannelAndSessionPressureRetryExactlyOnceWithoutChangingCommand() {
        for (ExecResult failure : List.of(new ExecResult.TimedOut(), new ExecResult.ChannelFailed("synthetic-failure"),
                new ExecResult.Completed("{\"code\":\"synthetic-error\",\"message\":\"too many sessions\"}", 1),
                new ExecResult.Completed("{\"code\":\"synthetic-lock-error\",\"message\":\"synthetic-error\"}", 0))) {
            reset(transport, repository); opened.clear(); closed.clear(); reads.clear();
            var attempts = new AtomicInteger();
            var collector = setup(4, command -> command.contains("show-access-rulebase") && offset(command) == 0 && attempts.getAndIncrement() == 0
                ? failure : answer(command));
            var snapshot = collector.collect(run, request, () -> true).get(0);
            assertTrue(snapshot.failures().isEmpty(), () -> failure.getClass().getSimpleName() + ": " + snapshot.failures());
            assertEquals(2, attempts.get());
            assertEquals(2, Collections.frequency(reads, MgmtCliCommands.showAccessRulebase("DOM-TANGO-01", "layer", "Layer", 0)));
            assertTrue(reads.stream().noneMatch(c -> c.contains("show-access-rulebase") && c.contains(" limit 50 offset "))); cleanup();
        }
    }

    @Test void twiceFailedPageKeepsSiblingNatAndCleansAllSessions() {
        var collector = setup(4, command -> command.contains("show-access-rulebase") ? new ExecResult.TimedOut() : answer(command));
        var snapshot = collector.collect(run, request, () -> true).get(0);
        assertEquals(1, snapshot.failures().size());
        assertTrue(snapshot.failures().get(0).reason().endsWith(": TIMEOUT"));
        assertEquals(2, reads.stream().filter(c -> c.contains("show-access-rulebase")).count()); cleanup();
    }
    @Test void streamingTimeoutDoesNotRetryAndCleansAllSessions() {
        var collector = setup(4, command -> command.contains("show-access-rulebase") ? new ExecResult.TimedOut(true) : answer(command));
        var snapshot = collector.collect(run, request, () -> true).get(0);
        assertEquals(1, snapshot.failures().size());
        assertTrue(snapshot.failures().get(0).reason().endsWith(": STREAMING_TIMEOUT"));
        assertEquals(1, reads.stream().filter(c -> c.contains("show-access-rulebase")).count()); cleanup();
    }

    @Test void failedDisconnectStopsInsteadOfOpeningARetrySession() {
        var collector = setup(2, command -> command.contains("show-access-rulebase") ? new ExecResult.TimedOut() : answer(command));
        doThrow(new IllegalStateException("synthetic-failure")).when(transport).disconnect(any());
        var failure = assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.collect(run, request, () -> true));
        assertTrue(failure.getMessage().endsWith(": SESSION_CLEANUP_FAILED"));
        assertEquals(1, reads.stream().filter(c -> c.contains("show-access-rulebase")).count());
        assertTrue(busy.isEmpty());
    }

    @Test void cancellationDrainsInFlightPagesPublishesCompletedLayerAndStartsNoMoreWork() {
        var cancelled = new AtomicBoolean();
        var second = new CountDownLatch(1);
        var cancellationSet = new CountDownLatch(1);
        var collector = setup(2, command -> {
            if (command.contains("show-packages")) return ok(packages(domain("first", "First") + "," + domain("second", "Second") + "," + domain("third", "Third")));
            if (command.contains("uid 'first'")) { await(second); cancelled.set(true); cancellationSet.countDown(); return page("first", 0, 1, 1, rule("complete"), ""); }
            if (command.contains("uid 'second'")) { second.countDown(); await(cancellationSet); return page("second", 0, 1, 2, rule("partial"), ""); }
            return answer(command);
        });
        List<PolicySnapshot> checkpoints = new ArrayList<>();
        try (var scope = new JobCancellationScope(cancelled::get)) {
            var failure = assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.collect(run, request, () -> true, checkpoints::add));
            assertTrue(failure.getMessage().endsWith(": CANCELLED"));
        }
        assertTrue(checkpoints.stream().anyMatch(p -> rules(p).contains("complete")));
        assertTrue(checkpoints.stream().noneMatch(p -> rules(p).contains("partial")));
        assertTrue(reads.stream().noneMatch(c -> c.contains("uid 'third'") || c.contains("offset '1'") || c.contains("show-nat-rulebase"))); cleanup();
    }

    @Test void cancelledTimedOutPageIsNotRetried() {
        var cancelled = new AtomicBoolean();
        var collector = setup(2, command -> {
            if (command.contains("show-access-rulebase")) { cancelled.set(true); return new ExecResult.TimedOut(); }
            return answer(command);
        });
        try (var scope = new JobCancellationScope(cancelled::get)) {
            assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.collect(run, request, () -> true));
        }
        assertEquals(1, reads.stream().filter(c -> c.contains("show-access-rulebase")).count()); cleanup();
    }

    @Test void deadlineAndLeaseLossPreventFurtherPageAdmission() {
        for (boolean deadline : List.of(false, true)) {
            reset(transport); opened.clear(); closed.clear(); reads.clear();
            var clock = new AtomicLong();
            var lease = new AtomicBoolean(true);
            setup(2, command -> {
                if (command.contains("show-access-rulebase")) {
                    if (deadline) clock.set(Duration.ofHours(2).toNanos()); else lease.set(false);
                }
                return answer(command);
            });
            var collector = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), 2, clock::get);
            var failure = assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.collect(run, request, lease::get));
            assertTrue(failure.getMessage().endsWith(deadline ? ": JOB_DEADLINE" : ": LEASE_LOST"));
            assertTrue(reads.stream().noneMatch(c -> c.contains("offset '100'"))); cleanup();
        }
    }

    @Test void oneSessionProducesTheSameRulesObjectsAndFailuresAsParallel() {
        var serial = setup(1, this::answer).collect(run, request, () -> true).get(0);
        assertEquals(1, opened.size()); assertEquals(1, peak.get()); cleanup();
        reset(transport); opened.clear(); closed.clear();
        var parallel = setup(4, this::answer).collect(run, request, () -> true).get(0);
        assertEquals(400, rules(serial).size()); assertTrue(serial.failures().isEmpty());
        assertEquals(serial.sections(), parallel.sections()); assertEquals(serial.objects(), parallel.objects());
        assertEquals(serial.failures(), parallel.failures()); assertEquals(serial.metadata().id(), parallel.metadata().id()); cleanup();
    }

    @Test void domainAndLayerReadsFillAvailableSlots() {
        var domainReads = new CountDownLatch(2);
        var layerReads = new CountDownLatch(2);
        var collector = setup(2, command -> {
            if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
            if (command.contains("show-domains")) return ok("{\"total\":2,\"objects\":[" + domain("domain-01", "DOM-TANGO-01") + "," + domain("domain-02", "DOM-BRAVO-02") + "]}");
            if (command.contains("show-packages")) { domainReads.countDown(); await(domainReads); return ok(packages(domain("layer", "Layer"))); }
            if (command.contains("show-access-rulebase")) { layerReads.countDown(); await(layerReads); return page("layer", 0, 1, 1, rule("r0"), ""); }
            return answer(command);
        });
        var progress = new ArrayList<PolicyCollectionTrace.LayerProgress>();
        List<PolicySnapshot> snapshots;
        try (var trace = new PolicyCollectionTrace("run-1", (step, total) -> {}, measurement -> {}, progress::add)) {
            snapshots = collector.collect(run, request, () -> true);
        }
        var last = progress.get(progress.size() - 1);
        assertEquals(2, last.domainsTotal());
        assertEquals(2, last.domainsDone());
        assertEquals(2, last.packagesTotal());
        assertEquals(2, last.packagesDone());
        assertEquals(2, last.rules());
        assertTrue(last.lastActivity() > 0);
        assertEquals(2, snapshots.size()); assertTrue(snapshots.stream().allMatch(s -> s.failures().isEmpty())); cleanup();
    }

    @Test void changedOnlyDomainReuseAndScopeSkipPackageReads() {
        var collector = setup(4, this::answer);
        when(repository.beginDomain(argThat(request -> request.automatic()), anyString())).thenReturn(false);
        assertTrue(collector.collect(run, new PolicyCollectionRepository.Request("mds-1", "", true), () -> true).isEmpty());
        assertEquals(1, reads.size()); cleanup();
        assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.collect(run,
            new PolicyCollectionRepository.Request("mds-1", "missing-domain", false), () -> true)); cleanup();
    }

    @Test void trustAuthenticationLeaseAndMalformedMetadataStopAndCleanup() {
        for (ConnectResult failure : List.of(new ConnectResult.HostKeyRejected("synthetic-failure"), new ConnectResult.AuthenticationFailed("synthetic-failure"))) {
            var collector = setup(4, this::answer);
            doReturn(failure).when(transport).connect(any(), any(), any());
            assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.collect(run, request, () -> true));
            verify(transport, never()).execInteractive(any(), any(), any()); cleanup();
            verify(transport, never()).disconnect(any());
            assertTrue(opened.isEmpty());
        }
        reset(transport);
        var collector = setup(4, command -> command.contains("show-packages") ? ok("{\"total\":1,\"packages\":[]}") : answer(command));
        assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.collect(run, request, () -> true)); cleanup();
        int before = opened.size();
        assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.collect(run, request, () -> false));
        assertEquals(before, opened.size());
    }

    @Test void authenticatedSessionClosesOnFatalReadFailure() {
        for (String reason : List.of("HostKeyRejected", "AuthenticationFailed")) {
            reset(transport, repository); opened.clear(); closed.clear(); reads.clear();
            var collector = setup(4, command -> { throw PolicyCollectionTrace.failure(reason); });
            assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.collect(run, request, () -> true));
            assertEquals(1, opened.size()); assertEquals(1, reads.size()); cleanup();
            verify(transport, times(1)).disconnect(opened.iterator().next());
        }
    }

    @Test void inlineDiscoveryShortPagesAndDictionariesMatchSerial() {
        Function<String, ExecResult> responses = command -> {
            if (command.contains("uid 'layer'")) {
                int offset = offset(command);
                return page("layer", offset, offset + 1, 2,
                    offset == 0 ? "{\"uid\":\"parent\",\"type\":\"access-rule\",\"inline-layer\":\"child\",\"source\":[\"object-01\"]}" : rule("sibling"),
                    offset == 0 ? "{\"uid\":\"child\",\"name\":\"Inline\"},{\"uid\":\"object-01\",\"type\":\"host\",\"name\":\"OBJ-ADDRESS-01\",\"ipv4-address\":\"192.0.2.8\"}" : "");
            }
            if (command.contains("uid 'child'")) return page("child", 0, 1, 1, rule("nested"), "");
            return answer(command);
        };
        var serial = setup(1, responses).collect(run, request, () -> true).get(0); cleanup();
        reset(transport); opened.clear(); closed.clear();
        var parallel = setup(4, responses).collect(run, request, () -> true).get(0);
        assertEquals(List.of("parent", "nested", "sibling"), rules(parallel));
        assertEquals(serial.sections(), parallel.sections()); assertEquals(serial.objects(), parallel.objects());
        assertTrue(parallel.failures().isEmpty()); cleanup();
    }

    /** A restarted job takes over complete packages only, so a package's inline layer does not wait behind the other packages. */
    @Test void anInlineLayerIsReadBeforeTheWaitingPackagesSoItsPackageCompletesEarly() {
        var inlineRead = new CountDownLatch(1);
        var collector = setup(4, command -> {
            if (command.contains("show-packages")) return ok("{\"from\":1,\"to\":6,\"total\":6,\"packages\":["
                + java.util.stream.IntStream.rangeClosed(1, 6).mapToObj(i -> "{\"uid\":\"pkg-" + i + "\",\"name\":\"Package-" + i
                    + "\",\"access-layers\":[" + domain("layer-" + i, "Layer " + i) + "],\"installation-targets\":[]}")
                    .collect(java.util.stream.Collectors.joining(",")) + "]}");
            if (command.contains("uid 'child'")) { inlineRead.countDown(); return page("child", 0, 1, 1, rule("nested"), ""); }
            if (command.contains("uid 'layer-1'")) return page("layer-1", 0, 1, 1,
                "{\"uid\":\"parent\",\"type\":\"access-rule\",\"inline-layer\":\"child\"}", "{\"uid\":\"child\",\"name\":\"Inline\"}");
            if (command.contains("show-access-rulebase")) {
                await(inlineRead); // Were the inline layer queued last, these reads would hold every slot and time out.
                var layer = java.util.regex.Pattern.compile("uid '(layer-[0-9])'").matcher(command);
                assertTrue(layer.find());
                return page(layer.group(1), 0, 1, 1, rule(layer.group(1)), "");
            }
            return answer(command);
        });
        var snapshots = collector.collect(run, request, () -> true);
        assertEquals(6, snapshots.size());
        assertTrue(snapshots.stream().allMatch(s -> s.failures().isEmpty()));
        assertEquals(List.of("parent", "nested"), rules(snapshots.get(0)));
        cleanup();
    }

    @Test void changingTotalsAndWrongLayerIdentityStayIncomplete() {
        for (int sessions : List.of(1, 4)) for (boolean wrongUid : List.of(false, true)) {
            reset(transport); opened.clear(); closed.clear();
            var collector = setup(sessions, command -> command.contains("show-access-rulebase") && offset(command) == 100
                ? page(wrongUid ? "other" : "layer", 100, 200, wrongUid ? 400 : 401, pageRules(100, 200), "") : answer(command));
            var snapshot = collector.collect(run, request, () -> true).get(0);
            assertFalse(snapshot.failures().isEmpty()); assertTrue(rules(snapshot).isEmpty()); cleanup();
        }
    }

    @Test void incompleteRulesAndMissingDictionaryUidAreRejectedInBothModes() {
        for (int sessions : List.of(1, 4)) for (boolean missingDictionaryUid : List.of(false, true)) {
            reset(transport); opened.clear(); closed.clear();
            var collector = setup(sessions, command -> command.contains("show-access-rulebase")
                ? page("layer", 0, 100, 100, missingDictionaryUid ? pageRules(0, 100) : rule("r0"),
                    missingDictionaryUid ? "{\"type\":\"host\"}" : "") : answer(command));
            var snapshot = collector.collect(run, request, () -> true).get(0);
            assertEquals(1, snapshot.failures().size());
            assertTrue(snapshot.failures().get(0).reason().endsWith(": INVALID_OR_INCOMPLETE_RESPONSE"));
            assertTrue(rules(snapshot).isEmpty()); cleanup();
        }
    }

    @Test void malformedLayerBetweenCheckpointsKeepsSiblingAndPublishesFailedPackage() {
        var published = new CountDownLatch(1);
        setup(2, command -> {
            if (command.contains("show-packages")) return ok(packages(domain("first", "First") + "," + domain("broken", "Broken")));
            if (command.contains("uid 'broken'")) {
                await(published);
                return page("broken", 0, 1, 1, "{\"uid\":\"invalid\",\"type\":\"unsupported-entry\"}", "");
            }
            if (command.contains("show-access-rulebase")) return page("first", 0, 1, 1, rule("complete"), "");
            return answer(command);
        });
        var collector = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), 2, () -> 0);
        List<PolicySnapshot> checkpoints = new ArrayList<>();
        var snapshots = collector.collect(run, request, () -> true, checkpoint -> {
            checkpoints.add(checkpoint); published.countDown();
        });
        var snapshot = snapshots.get(0);
        assertEquals(List.of("complete"), rules(snapshot));
        assertEquals(1, snapshot.failures().size());
        assertEquals("Broken", snapshot.failures().get(0).layerName());
        assertEquals(2, checkpoints.size());
        assertEquals(snapshot, checkpoints.get(1));
        assertTrue(reads.stream().anyMatch(c -> c.contains("show-nat-rulebase")));
        cleanup();
    }

    @Test void checkpointsAreThrottledPerPackageButCompletionAlwaysPublishes() {
        var clock = new AtomicLong();
        setup(2, command -> {
            if (command.contains("show-packages")) return ok(packages(domain("first", "First") + ","
                + domain("second", "Second") + "," + domain("third", "Third")));
            if (command.contains("show-access-rulebase")) {
                String uid = command.contains("uid 'first'") ? "first" : command.contains("uid 'second'") ? "second" : "third";
                return page(uid, 0, 1, 1, rule(uid + "-rule"), "");
            }
            return answer(command);
        });
        var collector = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), 2, clock::get);
        List<PolicySnapshot> checkpoints = new ArrayList<>();
        var progress = new ArrayList<PolicyCollectionTrace.LayerProgress>();
        var steps = new AtomicInteger();
        List<PolicySnapshot> snapshots;
        try (var trace = new PolicyCollectionTrace("synthetic-source", (step, total) -> steps.incrementAndGet(),
                measurement -> {}, progress::add)) {
            snapshots = collector.collect(run, request, () -> true, checkpoints::add);
        }
        assertTrue(steps.get() >= 6); // Domain/package reads and every layer/page still report progress.
        assertTrue(progress.size() >= 7); // Page and completed-layer counters survive skipped checkpoints.
        assertEquals(2, checkpoints.size()); // First completed layer and final package, despite a frozen clock.
        assertEquals(snapshots.get(0), checkpoints.get(1));
        assertEquals(3, rules(snapshots.get(0)).size());
        assertTrue(snapshots.get(0).failures().isEmpty()); cleanup();
    }

    @Test void singleSessionAlsoThrottlesWholePackageCheckpoints() {
        setup(1, command -> {
            if (command.contains("show-packages")) return ok(packages(domain("first", "First") + "," + domain("second", "Second")));
            if (command.contains("show-access-rulebase")) {
                String uid = command.contains("uid 'first'") ? "first" : "second";
                return page(uid, 0, 1, 1, rule(uid + "-rule"), "");
            }
            return answer(command);
        });
        var collector = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), 1, () -> 0);
        List<PolicySnapshot> checkpoints = new ArrayList<>();
        var snapshots = collector.collect(run, request, () -> true, checkpoints::add);
        assertEquals(2, checkpoints.size()); assertEquals(snapshots.get(0), checkpoints.get(1));
        assertEquals(2, rules(snapshots.get(0)).size()); cleanup();
    }

    @Test void elapsedCheckpointIntervalAllowsAnotherPartialSnapshot() {
        var clock = new AtomicLong();
        setup(2, command -> {
            if (command.contains("show-packages")) return ok(packages(domain("first", "First") + ","
                + domain("second", "Second") + "," + domain("third", "Third")));
            if (command.contains("show-access-rulebase")) {
                String uid = command.contains("uid 'first'") ? "first" : command.contains("uid 'second'") ? "second" : "third";
                return page(uid, 0, 1, 1, rule(uid + "-rule"), "");
            }
            return answer(command);
        });
        var collector = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), 2, clock::get);
        List<PolicySnapshot> checkpoints = new ArrayList<>();
        var snapshots = collector.collect(run, request, () -> {
            clock.addAndGet(Duration.ofSeconds(60).toNanos()); return true;
        }, checkpoints::add);
        assertEquals(4, checkpoints.size()); // Three access layers plus NAT completion.
        assertEquals(snapshots.get(0), checkpoints.get(3)); cleanup();
    }

    @Test void checkpointIntervalIsConfigurableAndMustBePositive() {
        String key = "ui2.policy.cp.checkpoint-interval", old = System.getProperty(key);
        try {
            System.setProperty(key, "90"); assertEquals(Duration.ofSeconds(90), CpPolicyParallelCollection.configuredCheckpointInterval());
            for (String invalid : List.of("0", "-1")) {
                System.setProperty(key, invalid);
                assertThrows(IllegalArgumentException.class, CpPolicyParallelCollection::configuredCheckpointInterval);
            }
        } finally {
            if (old == null) System.clearProperty(key); else System.setProperty(key, old);
        }
    }

    @Test void synthetic3500RulePackageBuildAndSerializationAreBounded() {
        var json = new com.fasterxml.jackson.databind.ObjectMapper();
        List<com.fasterxml.jackson.databind.JsonNode> pages = new ArrayList<>();
        for (int offset = 0; offset < 3500; offset += 100) {
            var page = json.createObjectNode().put("uid", "synthetic-layer").put("name", "Layer").put("total", 3500)
                .put("from", offset + 1).put("to", offset + 100);
            var rulebase = page.putArray("rulebase");
            var dictionary = page.putArray("objects-dictionary");
            for (int i = offset; i < offset + 100; i++) {
                rulebase.addObject().put("uid", "synthetic-rule-" + i).put("type", "access-rule")
                    .putArray("source").add("synthetic-object-" + i);
                dictionary.addObject().put("uid", "synthetic-object-" + i).put("type", "host")
                    .put("name", "OBJ-ADDRESS-" + i).put("ipv4-address", "192.0.2.8");
            }
            pages.add(page);
        }
        var metadata = new PolicySnapshot.Metadata("synthetic-policy", "synthetic-source", "Synthetic source", "CP",
            "synthetic-domain", "DOM-TANGO-01", "Package", "2026-10-02T00:00:00Z", "", List.of());
        assertTimeout(TestTimeouts.scaled(Duration.ofSeconds(5)), () -> {
            long started = System.nanoTime();
            var snapshot = CheckPointPolicyCollector.snapshot(metadata, pages, List.of(), List.of());
            long mapped = System.nanoTime();
            String body = json.writeValueAsString(snapshot);
            long serialized = System.nanoTime();
            assertEquals(3500, rules(snapshot).size()); assertEquals(3500, snapshot.objects().size());
            assertFalse(body.isEmpty());
            System.out.printf("Synthetic policy rules=3500 mappingMs=%d serializationMs=%d%n",
                (mapped - started) / 1_000_000, (serialized - mapped) / 1_000_000);
        });
    }

    @Test void configurationUsesPropertyAndRejectsOutsideTheHardCap() {
        String old = System.getProperty("ui2.policy.cp.max-sessions");
        try {
            System.setProperty("ui2.policy.cp.max-sessions", "1"); assertEquals(1, CheckPointPolicyCollector.configuredMaxSessions());
            assertThrows(IllegalArgumentException.class, () -> new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), 0));
            assertThrows(IllegalArgumentException.class, () -> new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), 9));
            assertDoesNotThrow(() -> new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), 8));
            System.setProperty("ui2.policy.cp.max-sessions", "8"); assertEquals(8, CheckPointPolicyCollector.configuredMaxSessions());
        } finally {
            if (old == null) System.clearProperty("ui2.policy.cp.max-sessions"); else System.setProperty("ui2.policy.cp.max-sessions", old);
        }
    }

    private static long seconds(int count) { return Duration.ofSeconds(count).toNanos(); }
    private static void pages(CpPolicyParallelCollection.Safety safety, int count, int secondsEach, int allowed) {
        for (int i = 0; i < count; i++) safety.success(seconds(secondsEach), seconds(secondsEach), allowed);
    }
    /** Three fast reads bring the limit to four; twelve full pages at four are the baseline of 20 seconds. */
    private static CpPolicyParallelCollection.Safety atEight() {
        var safety = new CpPolicyParallelCollection.Safety(8);
        pages(safety, 3, 20, 2); assertEquals(4, safety.limit);
        pages(safety, 11, 20, 4); assertEquals(4, safety.limit);
        pages(safety, 1, 20, 4); assertEquals(8, safety.limit);
        return safety;
    }
    private static String transcript(Runnable work) throws Exception {
        var transcript = new JobTranscript();
        try (var scope = JobTranscriptScope.open(transcript)) { work.run(); }
        var bytes = new ByteArrayOutputStream(); transcript.writeTo(bytes);
        return bytes.toString(java.nio.charset.StandardCharsets.UTF_8);
    }

    @Test void aboveFourStartsAtTwoThenFourAndNeedsTheBaselineForEight() throws Exception {
        String log = transcript(() -> {
            var safety = new CpPolicyParallelCollection.Safety(8);
            assertEquals(2, safety.limit);
            // Pages sent while two were allowed are no baseline.
            pages(safety, 20, 20, 2); assertEquals(4, safety.limit);
            for (int i = 0; i < 20; i++) safety.success(1); // reads that are not compared
            assertEquals(4, safety.limit);
            pages(safety, 11, 20, 4); assertEquals(4, safety.limit);
            pages(safety, 1, 20, 4); assertEquals(8, safety.limit);
            var six = new CpPolicyParallelCollection.Safety(6);
            pages(six, 3, 20, 2); pages(six, 12, 20, 4); assertEquals(6, six.limit);
        });
        assertTrue(log.contains("policy concurrency=4 previous=2 reason=RAMP"));
        assertTrue(log.contains("policy concurrency=8 previous=4 reason=RAMP"));
    }

    @Test void slowerPagesAboveFourGoBackToFourForTheRestOfTheRun() throws Exception {
        String log = transcript(() -> {
            var safety = atEight();
            pages(safety, 7, 31, 8); assertEquals(8, safety.limit); // fewer than eight pages are not judged
            pages(safety, 1, 31, 8); assertEquals(4, safety.limit);
            pages(safety, 30, 5, 4); assertEquals(4, safety.limit);
            var steady = atEight();
            pages(steady, 40, 30, 8); assertEquals(8, steady.limit); // exactly 1.5 times is not slower
            pages(steady, 3, 59, 8); assertEquals(8, steady.limit); // the median of the last eight, not a few pages
            pages(steady, 1, 59, 8); assertEquals(4, steady.limit);
        });
        assertTrue(log.contains("policy concurrency=4 previous=8 reason=SLOWER_THAN_AT_FOUR medianAtFourMs=20000 medianAboveFourMs=31000"), log);
    }

    @Test void pressureNeverLetsTheRunGoAboveFourAgain() throws Exception {
        String log = transcript(() -> {
            var safety = atEight();
            safety.pressure(); assertEquals(4, safety.limit);
            pages(safety, 30, 1, 4); assertEquals(4, safety.limit);
            safety.pressure(); assertEquals(2, safety.limit);
            pages(safety, 30, 1, 2); assertEquals(4, safety.limit);
            var early = new CpPolicyParallelCollection.Safety(8);
            early.pressure(); assertEquals(1, early.limit);
            pages(early, 3, 1, 1); pages(early, 30, 1, 4); assertEquals(4, early.limit);
        });
        assertTrue(log.contains("policy concurrency=4 previous=8 reason=PRESSURE"));
    }

    @Test void aMaximumOfFourIgnoresPageTimes() {
        var safety = new CpPolicyParallelCollection.Safety(4);
        pages(safety, 3, 1, 2); assertEquals(4, safety.limit);
        pages(safety, 30, 1, 4); pages(safety, 30, 59, 4); assertEquals(4, safety.limit);
        safety.pressure(); assertEquals(2, safety.limit);
        pages(safety, 3, 1, 2); assertEquals(4, safety.limit);
    }

    @Test void onlyFullAccessPagesWithHitsAreCompared() throws Exception {
        var json = new com.fasterxml.jackson.databind.ObjectMapper();
        var full = json.readTree("{\"rulebase\":[" + pageRules(0, 100) + "]}");
        var nested = json.readTree("{\"rulebase\":[{\"uid\":\"section\",\"rulebase\":[" + pageRules(0, 100) + "]}]}");
        var brief = json.readTree("{\"rulebase\":[" + pageRules(0, 99) + "]}");
        assertTrue(CpPolicyParallelCollection.measured(3, full));
        assertTrue(CpPolicyParallelCollection.measured(3, nested));
        assertFalse(CpPolicyParallelCollection.measured(3, brief));
        assertFalse(CpPolicyParallelCollection.measured(1, full)); // no hit counts
        assertFalse(CpPolicyParallelCollection.measured(2, full)); // NAT
        assertFalse(CpPolicyParallelCollection.measured(com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates.NAT_BY_UID, full));
        assertFalse(CpPolicyParallelCollection.measured(com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates.OBJECT_BASE, full));
    }

    private final GateRegistryPort hitGates = key -> GateRegistryFixtureLoader.loadFromStream(
        getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml")).stream().filter(r -> r.key().equals(key)).toList();

    /** A frozen clock: every page takes no time, so only the order of events decides the number of sessions. */
    private CheckPointPolicyCollector withHits(int maximum, Function<String, ExecResult> answer) {
        setup(maximum, answer);
        return new CheckPointPolicyCollector(transport, hitGates, repository, Duration.ofHours(2), maximum, () -> 0L);
    }
    private ExecResult large(String command, int pageSize) {
        if (!command.contains("show-access-rulebase")) return answer(command);
        int offset = offset(command), to = Math.min(offset + pageSize, 4000);
        return page("layer", offset, to, 4000, pageRules(offset, to), "");
    }

    @Test void eightSessionsAreReachedOnlyAfterTheBaselineAndReadTheSameAsOneSession() throws Exception {
        var serial = withHits(1, command -> large(command, 100)).collect(run, request, () -> true).get(0);
        reset(transport); opened.clear(); closed.clear(); reads.clear(); peak.set(0);
        var done = new AtomicInteger();
        var eight = new CountDownLatch(8);
        var collector = withHits(8, command -> {
            if (!command.contains("show-access-rulebase")) return answer(command);
            assertTrue(command.endsWith(" show-hits true"));
            if (done.get() < 12) { assertTrue(active.get() <= 4); assertTrue(opened.size() <= 4); }
            int offset = offset(command);
            if (offset >= 2000 && offset < 2800) { eight.countDown(); await(eight); }
            var result = large(command, 100);
            done.incrementAndGet();
            return result;
        });
        var snapshots = new ArrayList<PolicySnapshot>();
        String log = transcript(() -> snapshots.addAll(collector.collect(run, request, () -> true)));
        var parallel = snapshots.get(0);
        assertEquals(8, peak.get()); assertEquals(8, opened.size()); assertEquals(opened, closed); assertTrue(busy.isEmpty());
        assertEquals(4000, rules(parallel).size()); assertTrue(parallel.failures().isEmpty());
        assertEquals(serial.sections(), parallel.sections()); assertEquals(serial.objects(), parallel.objects());
        assertTrue(log.contains("policy concurrency=8 previous=4 reason=RAMP"));
        assertTrue(log.contains("policy concurrencySummary highest=8 pages="), log);
    }

    @Test void shortPagesNeverGiveABaseline() {
        var collector = withHits(8, command -> large(command, 50));
        var snapshot = collector.collect(run, request, () -> true).get(0);
        assertEquals(4000, rules(snapshot).size()); assertTrue(snapshot.failures().isEmpty());
        assertTrue(peak.get() <= 4, () -> "peak=" + peak.get()); assertTrue(opened.size() <= 4);
        assertEquals(opened, closed);
    }

    @Test void cancellationWithEightReadsInFlightClosesAllSessions() {
        var cancelled = new AtomicBoolean();
        var eight = new CountDownLatch(8);
        var cancellationSet = new CountDownLatch(1);
        var collector = withHits(8, command -> {
            if (command.contains("show-access-rulebase") && offset(command) >= 2000) {
                eight.countDown(); await(eight);
                cancelled.set(true); cancellationSet.countDown(); await(cancellationSet);
            }
            return large(command, 100);
        });
        try (var scope = new JobCancellationScope(cancelled::get)) {
            var failure = assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.collect(run, request, () -> true));
            assertTrue(failure.getMessage().endsWith(": CANCELLED"), failure.getMessage());
        }
        assertEquals(8, peak.get()); assertEquals(8, opened.size()); assertEquals(opened, closed); assertTrue(busy.isEmpty());
        assertTrue(reads.stream().filter(c -> c.contains("show-access-rulebase")).noneMatch(c -> offset(c) >= 2800));
    }

    /** Eight by the setting, and an admission that grants only {@code granted} sessions, as a busy fleet would. */
    private CheckPointPolicyCollector admittingOnly(int granted, AtomicInteger refusals) {
        var fourOpen = new CountDownLatch(Math.min(4, granted));
        var refused = new CountDownLatch(1);
        var collector = withHits(8, command -> {
            if (!command.contains("show-access-rulebase")) return answer(command);
            int offset = offset(command);
            if (granted >= 4 && offset >= 500 && offset < 900) { fourOpen.countDown(); await(fourOpen); }
            // Holding these reads keeps every granted session busy, so the next read has to ask for one more.
            if (offset >= (granted >= 4 ? 2000 : 300)) await(refused);
            return large(command, 100);
        });
        var asked = new AtomicInteger();
        doAnswer(call -> {
            if (asked.incrementAndGet() > granted) {
                refusals.incrementAndGet(); refused.countDown();
                throw new EndpointRuntime.AdmissionWait();
            }
            String id = "synthetic-session-" + sequence.incrementAndGet();
            TransportSession session = () -> id; opened.add(session);
            return new ConnectResult.Authenticated(session);
        }).when(transport).connect(any(), any(), any());
        return collector;
    }

    @Test void aRefusedFifthSessionGoesBackToFourAndReadsEveryPageOnce() throws Exception {
        var serial = withHits(1, command -> large(command, 100)).collect(run, request, () -> true).get(0);
        reset(transport); opened.clear(); closed.clear(); reads.clear(); peak.set(0);
        var refusals = new AtomicInteger();
        var collector = admittingOnly(4, refusals);
        var snapshots = new ArrayList<PolicySnapshot>();
        String log = transcript(() -> snapshots.addAll(collector.collect(run, request, () -> true)));
        var snapshot = snapshots.get(0);
        assertTrue(refusals.get() >= 1 && refusals.get() <= 4, () -> "refusals=" + refusals.get());
        assertTrue(log.contains("policy concurrency=4 previous=8 reason=SESSION_NOT_ADMITTED"), log);
        assertFalse(log.contains("previous=4 reason=SESSION_NOT_ADMITTED"), log);
        var pages = reads.stream().filter(c -> c.contains("show-access-rulebase")).map(c -> offset(c)).sorted().toList();
        assertEquals(java.util.stream.IntStream.range(0, 40).mapToObj(i -> i * 100).toList(), pages);
        assertEquals(serial.sections(), snapshot.sections()); assertEquals(serial.objects(), snapshot.objects());
        assertEquals(serial.failures(), snapshot.failures()); assertTrue(snapshot.failures().isEmpty());
        assertEquals(4, opened.size()); cleanup();
    }

    @Test void aRefusalAtFourOrBelowStillEndsTheRead() {
        for (int granted : List.of(0, 2)) {
            reset(transport); opened.clear(); closed.clear(); reads.clear(); peak.set(0);
            var refusals = new AtomicInteger();
            var collector = admittingOnly(granted, refusals);
            assertThrows(EndpointRuntime.AdmissionWait.class, () -> collector.collect(run, request, () -> true));
            assertTrue(refusals.get() >= 1); assertEquals(granted, opened.size()); cleanup();
        }
    }

    @Test void aRefusalByAReleaseStillEndsTheRead() {
        var admission = mock(EndpointAdmissionRepository.class);
        when(admission.openingAllowed(any())).thenReturn(true);
        when(admission.drainRequested(any())).thenReturn(true);
        var refusals = new AtomicInteger();
        var collector = admittingOnly(4, refusals);
        try (var installed = new InstalledAdmission(admission, new EndpointAdmissionRepository.Owner(
                "job-1", 1, null, 0, "policy", "policy-test", 1, "POLICY", true, 8))) {
            assertThrows(EndpointRuntime.AdmissionWait.class, () -> collector.collect(run, request, () -> true));
        }
        assertTrue(refusals.get() >= 1); assertEquals(4, opened.size()); assertEquals(opened, closed);
    }
}
