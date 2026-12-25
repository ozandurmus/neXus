package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.*;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import com.securityexpert.nexus.ui2.worker.discovery.cp.MgmtCliCommands;

@ScaledTimeout(60)
class CpRulebaseTotalChangedAndNightlyHitsTest {
    private static final String DOMAIN_TRIAL_NAME = "DOM-TANGO-01";
    private static final String DOMAIN_OTHER_NAME = "DOM-BRAVO-02";
    private static final String DOMAIN_TRIAL_UID = "00000000-0000-0000-0000-000000000101";
    private static final String DOMAIN_OTHER_UID = "00000000-0000-0000-0000-000000000102";
    private static final String PACKAGE_UID = "00000000-0000-0000-0000-000000000201";
    private static final String PACKAGE_NAME = "OBJ-POLICY-01";
    private static final String LAYER_A_UID = "00000000-0000-0000-0000-000000000301";
    private static final String LAYER_B_UID = "00000000-0000-0000-0000-000000000302";
    private static final String LAYER_C_UID = "00000000-0000-0000-0000-000000000303";
    private static final String LAYER_D_UID = "00000000-0000-0000-0000-000000000304";
    private static final String ANY_UID = "97aeb369-9aea-11d5-bd16-0090272ccb30";
    private static final String ACCEPT_UID = "6c488338-8eec-4103-ad21-cd461ac2c476";
    private static final String NIGHTLY_HITS_AT = "2026-12-17T00:05:00Z";
    private static final String LAST_HIT_AT = "2026-12-10T08:00:00Z";

    private static final String DICTIONARY = """
        {"uid":"%s","name":"Any","type":"CpmiAnyObject"},
        {"uid":"%s","name":"Accept","type":"RulebaseAction"}
        """.formatted(ANY_UID, ACCEPT_UID).replace("\n", "");

    private final ObjectMapper json = new ObjectMapper();
    private final DeviceTransport transport = mock(DeviceTransport.class);
    private final PolicyCollectionRepository repository = mock(PolicyCollectionRepository.class);
    private final DiscoveryRun run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref",
        PolicyCollectionRepository.SCHEDULED_REFRESH_ACTOR, DiscoveryRunState.FINISHED,
        Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());

    @BeforeEach
    void isolate() {
        System.setProperty("ui2.policy.cp.collect-objects", "false");
        System.setProperty("ui2.policy.cp.layer-restart-backoff-ms", "0");
    }

    @AfterEach
    void restore() {
        System.clearProperty("ui2.policy.cp.collect-objects");
        System.clearProperty("ui2.policy.cp.layer-restart-backoff-ms");
        System.clearProperty("ui2.policy.cp.changed-only-domains");
    }

    private GateRegistryPort allGatesWithHits() {
        var loaded = GateRegistryFixtureLoader.loadFromStream(
            getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
        return key -> loaded.stream().filter(row -> row.key().equals(key)).toList();
    }

    private CheckPointPolicyCollector setupCollector(int sessions, List<String> commands, Function<String, ExecResult> handler) {
        reset(transport, repository);
        var seq = new AtomicInteger();
        when(transport.connect(any(), any(), any())).thenAnswer(call -> {
            String id = "synthetic-session-" + seq.incrementAndGet();
            TransportSession s = () -> id;
            return new ConnectResult.Authenticated(s);
        });
        when(transport.execInteractive(any(), any(), any())).thenAnswer(call -> {
            String cmd = ((ExecSpec) call.getArgument(1)).command();
            commands.add(cmd);
            return handler.apply(cmd);
        });
        when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(true);
        when(repository.targets(anyString(), anyString(), anyString()))
            .thenReturn(List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "", "UNKNOWN")));
        when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class),
            anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
        return new CheckPointPolicyCollector(transport, allGatesWithHits(), repository, Duration.ofHours(2), sessions);
    }

    /**
     * A2 reproduction: when gate 3 (show-hits true) exhausts MAX_LAYER_RESTARTS (3 passes) on TOTAL_CHANGED,
     * both serial and parallel collectors fall back to gate 1 with restarts reset to 0, keep gate 1's own
     * MAX_LAYER_RESTARTS budget, complete the unit, and leave the fallen-back layer's hit metrics null while
     * preserving a sibling layer's fresh hit metrics.
     */
    @ParameterizedTest
    @ValueSource(ints = {1, 4})
    void totalChangedThreeTimesOnShowHitsFallsBackToGate1WithFreshRestartBudgetAndCompletesUnit(int sessions) {
        List<String> commands = new CopyOnWriteArrayList<>();
        var gate1TotalChanges = new AtomicInteger();
        var collector = setupCollector(sessions, commands, command -> {
            if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
            if (command.contains("show-domains")) {
                return ok("{\"total\":1,\"objects\":[{\"uid\":\"" + DOMAIN_TRIAL_UID + "\",\"name\":\"" + DOMAIN_TRIAL_NAME + "\"}]}");
            }
            if (command.contains("show-last-published-session")) {
                return ok("{\"uid\":\"published-001\",\"publish-time\":{\"posix\":1765930000000,\"iso-8601\":\"2026-12-17T00:05+0000\"}}");
            }
            if (command.contains("show-packages")) {
                return ok("{\"from\":1,\"to\":1,\"total\":1,\"packages\":[{\"uid\":\"" + PACKAGE_UID + "\",\"name\":\"" + PACKAGE_NAME + "\","
                    + "\"access-layers\":["
                    + "{\"uid\":\"" + LAYER_A_UID + "\",\"name\":\"OBJ-LAYER-01\",\"domain\":{\"domain-type\":\"domain\"}},"
                    + "{\"uid\":\"" + LAYER_B_UID + "\",\"name\":\"OBJ-LAYER-02\",\"domain\":{\"domain-type\":\"domain\"}}"
                    + "],\"installation-targets\":[\"target-01\"]}]}");
            }
            if (command.contains("show-nat-rulebase")) {
                return ok("{\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}");
            }
            int off = offset(command);
            boolean hits = command.endsWith(" show-hits true");
            if (command.contains("'" + LAYER_B_UID + "'")) {
                return ok(rulebasePage(LAYER_B_UID, "b", off, Math.min(off + 100, 10), 10, hits));
            }
            if (hits) {
                // Every gate-3 pass reports a changed total at offset 600 -> exhausts all 3 passes (1 + MAX_LAYER_RESTARTS).
                int total = off == 600 ? 751 : 750;
                return ok(rulebasePage(LAYER_A_UID, "a", off, Math.min(off + 100, 750), total, true));
            }
            // Gate-1 fallback must have its own fresh MAX_LAYER_RESTARTS = 2 budget: fail twice at offset 600, succeed on pass 3.
            int total = (off == 600 && gate1TotalChanges.getAndIncrement() < 2) ? 752 : 750;
            return ok(rulebasePage(LAYER_A_UID, "a", off, Math.min(off + 100, 750), total, false));
        });

        var fullRequest = new PolicyCollectionRepository.Request("mds-1", "", true, Mode.FULL, "job-full", 1L, true);
        try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
            var snapshots = collector.collect(run, fullRequest, () -> true);
            assertEquals(1, snapshots.size());
            var snapshot = snapshots.get(0);
            assertTrue(snapshot.failures().isEmpty(), () -> "Expected unit to complete via gate 1, got: " + snapshot.failures());
            assertEquals(760, snapshot.ruleCount());

            var layerARules = snapshot.sections().stream()
                .filter(s -> s.rules().stream().anyMatch(r -> r.uuid().startsWith("a-rule-")))
                .flatMap(s -> s.rules().stream()).toList();
            var layerBRules = snapshot.sections().stream()
                .filter(s -> s.rules().stream().anyMatch(r -> r.uuid().startsWith("b-rule-")))
                .flatMap(s -> s.rules().stream()).toList();
            assertEquals(750, layerARules.size());
            assertEquals(10, layerBRules.size());
            // Fallen-back layer's hit metrics are null (missing) for this Mode.FULL run; sibling layer keeps fresh hits.
            assertTrue(layerARules.stream().allMatch(r -> r.hitCounts() == null));
            assertTrue(layerBRules.stream().allMatch(r -> r.hitCounts() != null && r.hitCounts().hits() != null));

            long gate3Page0 = commands.stream()
                .filter(c -> c.contains("'" + LAYER_A_UID + "'") && c.contains("offset '0'") && c.endsWith(" show-hits true"))
                .count();
            long gate1Page0 = commands.stream()
                .filter(c -> c.contains("'" + LAYER_A_UID + "'") && c.contains("offset '0'") && !c.endsWith(" show-hits true"))
                .count();
            assertEquals(3, gate3Page0, "gate 3 must run 1 + MAX_LAYER_RESTARTS passes before falling back");
            assertEquals(3, gate1Page0, "gate 1 must receive a fresh MAX_LAYER_RESTARTS = 2 budget");

            int totalChangedRejects = trace.rejects().entrySet().stream()
                .filter(e -> e.getKey().check().equals("TOTAL_CHANGED"))
                .mapToInt(Map.Entry::getValue).sum();
            assertEquals(5, totalChangedRejects, "3 gate-3 + 2 gate-1 TOTAL_CHANGED rejects expected");
        }
    }

    /**
     * A1 reproduction: in CpPolicyParallelCollection, when offset=0 of an active layer completes (or when an active
     * layer restarts on TOTAL_CHANGED), its remaining pages are enqueued at the FRONT of pending in ascending offset
     * order, ahead of later queued layers and NAT.
     */
    @Test
    void parallelCollectorDrainsActiveLayerDepthFirstOnInitialPagingAndTotalChangedRestart() {
        for (boolean restartOnce : List.of(false, true)) {
            List<String> commands = new CopyOnWriteArrayList<>();
            var layerBInFlight = new CountDownLatch(1);
            var releaseLayerB = new CountDownLatch(1);
            var restarted = new AtomicInteger();
            List<String> beforeLayerACompleted = new CopyOnWriteArrayList<>();

            var collector = setupCollector(2, commands, command -> {
                if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
                if (command.contains("show-domains")) {
                    return ok("{\"total\":1,\"objects\":[{\"uid\":\"" + DOMAIN_TRIAL_UID + "\",\"name\":\"" + DOMAIN_TRIAL_NAME + "\"}]}");
                }
                if (command.contains("show-last-published-session")) {
                    return ok("{}");
                }
                if (command.contains("show-packages")) {
                    return ok("{\"from\":1,\"to\":1,\"total\":1,\"packages\":[{\"uid\":\"" + PACKAGE_UID + "\",\"name\":\"" + PACKAGE_NAME + "\","
                        + "\"access-layers\":["
                        + "{\"uid\":\"" + LAYER_A_UID + "\",\"name\":\"OBJ-LAYER-01\"},"
                        + "{\"uid\":\"" + LAYER_B_UID + "\",\"name\":\"OBJ-LAYER-02\"},"
                        + "{\"uid\":\"" + LAYER_C_UID + "\",\"name\":\"OBJ-LAYER-03\"},"
                        + "{\"uid\":\"" + LAYER_D_UID + "\",\"name\":\"OBJ-LAYER-04\"}"
                        + "],\"installation-targets\":[]}]}");
                }
                if (command.contains("show-nat-rulebase")) {
                    return ok("{\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}");
                }
                int off = offset(command);
                if (command.contains("'" + LAYER_B_UID + "'")) {
                    layerBInFlight.countDown();
                    await(releaseLayerB);
                    return ok(rulebasePage(LAYER_B_UID, "b", 0, 50, 50, false));
                }
                if (command.contains("'" + LAYER_A_UID + "'")) {
                    await(layerBInFlight);
                    if (restartOnce && off == 200 && restarted.getAndIncrement() == 0) {
                        return ok(rulebasePage(LAYER_A_UID, "a", 200, 300, 401, false));
                    }
                    int total = (restartOnce && restarted.get() > 0) ? 401 : 400;
                    int to = Math.min(off + 100, total);
                    if (to == total) {
                        beforeLayerACompleted.addAll(commands);
                        releaseLayerB.countDown();
                    }
                    return ok(rulebasePage(LAYER_A_UID, "a", off, to, total, false));
                }
                if (command.contains("'" + LAYER_C_UID + "'")) {
                    return ok(rulebasePage(LAYER_C_UID, "c", 0, 20, 20, false));
                }
                return ok(rulebasePage(LAYER_D_UID, "d", 0, 20, 20, false));
            });

            var request = new PolicyCollectionRepository.Request("mds-1", "", false, Mode.CHANGED_ONLY, "", 0);
            var snapshots = collector.collect(run, request, () -> true);
            assertEquals(1, snapshots.size());
            assertTrue(snapshots.get(0).failures().isEmpty(), () -> "failures=" + snapshots.get(0).failures());
            assertEquals(restartOnce ? 491 : 490, snapshots.get(0).ruleCount());

            // While Layer B occupied slot 2, slot 1 must have drained all pages (and any TOTAL_CHANGED restart)
            // of Layer A in ascending offset order BEFORE touching Layer C, Layer D, or NAT.
            assertFalse(beforeLayerACompleted.isEmpty(), "Layer A final page must have been reached");
            assertTrue(beforeLayerACompleted.stream().noneMatch(c -> c.contains("'" + LAYER_C_UID + "'")),
                () -> "Layer C ran before Layer A finished: " + beforeLayerACompleted);
            assertTrue(beforeLayerACompleted.stream().noneMatch(c -> c.contains("'" + LAYER_D_UID + "'")),
                () -> "Layer D ran before Layer A finished: " + beforeLayerACompleted);
            assertTrue(beforeLayerACompleted.stream().noneMatch(c -> c.contains("show-nat-rulebase")),
                () -> "NAT ran before Layer A finished: " + beforeLayerACompleted);

            List<Integer> layerAOffsets = beforeLayerACompleted.stream()
                .filter(c -> c.contains("'" + LAYER_A_UID + "'"))
                .map(CpRulebaseTotalChangedAndNightlyHitsTest::offset)
                .toList();
            if (!restartOnce) {
                assertEquals(List.of(0, 100, 200, 300), layerAOffsets);
            } else {
                assertEquals(List.of(0, 100, 200, 0, 100, 200, 300, 400), layerAOffsets);
            }
        }
    }

    /**
     * E3 reproduction: Mode.FULL issues show-hits true (gate 3), whereas Mode.CHANGED_ONLY (scheduled daytime runs on
     * both changed trial domains and non-trial domains, plus manual/automatic CHANGED_ONLY runs) NEVER issues
     * show-hits true (always gate 1) and preserves each existing rule's last hit-refresh timestamp (hitsCollectedAt)
     * without fabricating counters for newly added rules.
     */
    @ParameterizedTest
    @ValueSource(ints = {1, 4})
    void changedOnlyNeverIssuesShowHitsAndPreservesTruthfulHitRefreshTimestampsAcrossDaytimeRuns(int sessions) throws Exception {
        String trialContainer = PolicySnapshot.ref("mds-1", DOMAIN_TRIAL_UID);
        String otherContainer = PolicySnapshot.ref("mds-1", DOMAIN_OTHER_UID);
        System.setProperty("ui2.policy.cp.changed-only-domains", trialContainer);

        Map<String, PolicyCollectionRepository.DomainRun> savedDomains = new ConcurrentHashMap<>();
        Map<String, String> savedSnapshots = new ConcurrentHashMap<>();
        Map<String, String> lastSavedHitsAt = new ConcurrentHashMap<>();
        List<String> commands = new CopyOnWriteArrayList<>();

        var signalNight = "{\"uid\":\"published-001\",\"publish-time\":{\"posix\":1765929600000,\"iso-8601\":\"2026-12-17T00:00+0000\"}}";
        var signalNoon = "{\"uid\":\"published-002\",\"publish-time\":{\"posix\":1765972500000,\"iso-8601\":\"2026-12-17T11:55+0000\"}}";
        String[] activeTrialSignal = {signalNight};
        int[] trialRuleCount = {2};

        var collector = setupCollector(sessions, commands, command -> {
            if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
            if (command.contains("show-domains")) {
                return ok("{\"total\":2,\"objects\":["
                    + "{\"uid\":\"" + DOMAIN_TRIAL_UID + "\",\"name\":\"" + DOMAIN_TRIAL_NAME + "\"},"
                    + "{\"uid\":\"" + DOMAIN_OTHER_UID + "\",\"name\":\"" + DOMAIN_OTHER_NAME + "\"}]}");
            }
            if (command.contains("show-last-published-session")) {
                return ok(command.contains("'" + DOMAIN_TRIAL_NAME + "'") ? activeTrialSignal[0] : signalNight);
            }
            if (command.contains("show-packages")) {
                return ok("{\"from\":1,\"to\":1,\"total\":1,\"packages\":[{\"uid\":\"" + PACKAGE_UID + "\",\"name\":\"" + PACKAGE_NAME + "\","
                    + "\"access-layers\":[{\"uid\":\"" + LAYER_A_UID + "\",\"name\":\"OBJ-LAYER-01\"}],\"installation-targets\":[]}]}");
            }
            if (command.contains("show-nat-rulebase")) {
                return ok("{\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}");
            }
            boolean hits = command.endsWith(" show-hits true");
            int count = command.contains("'" + DOMAIN_TRIAL_NAME + "'") ? trialRuleCount[0] : 2;
            return ok(rulebasePageWithTimestampedHits(LAYER_A_UID, "r", 0, count, count, hits));
        });

        when(repository.previousDomain(eq("mds-1"), anyString()))
            .thenAnswer(call -> Optional.ofNullable(savedDomains.get(call.getArgument(1, String.class))));
        when(repository.storedSnapshot(anyString()))
            .thenAnswer(call -> Optional.ofNullable(savedSnapshots.get(call.getArgument(0, String.class))));
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class),
                anyString(), anyInt(), nullable(String.class), anyString())).thenAnswer(call -> {
            String domainRef = call.getArgument(1, String.class);
            boolean complete = call.getArgument(3, Boolean.class);
            String signal = call.getArgument(4, String.class);
            String snapshotsJson = call.getArgument(5, String.class);
            String hitsAt = call.getArgument(7, String.class);
            savedDomains.put(domainRef, new PolicyCollectionRepository.DomainRun(complete, signal, snapshotsJson));
            if (hitsAt != null) lastSavedHitsAt.put(domainRef, hitsAt);
            else lastSavedHitsAt.remove(domainRef);
            return true;
        });

        // 1. Nightly 00:00 Mode.FULL run: issues show-hits true (gate 3) on all domains.
        var fullRequest = new PolicyCollectionRepository.Request("mds-1", "", true, Mode.FULL, "job-0000", 1L, true);
        var fullSnapshots = collector.collect(run, fullRequest, () -> true, s -> {
            try { savedSnapshots.put(s.metadata().id(), json.writeValueAsString(s)); }
            catch (Exception e) { throw new AssertionError(e); }
        });
        assertEquals(2, fullSnapshots.size());
        assertTrue(commands.stream().filter(c -> c.contains("show-access-rulebase")).allMatch(c -> c.endsWith(" show-hits true")),
            "Mode.FULL must collect rulebase pages with show-hits true");

        // Pin the nightly hit refresh timestamp to NIGHTLY_HITS_AT so daytime runs prove they preserve it verbatim.
        for (String domainRef : List.of(trialContainer, otherContainer)) {
            var previous = savedDomains.get(domainRef);
            List<PolicySnapshot> pinned = new ArrayList<>();
            for (var node : json.readTree(previous.snapshotsJson())) {
                PolicySnapshot snap = json.treeToValue(node, PolicySnapshot.class);
                List<PolicySnapshot.Section> sections = snap.sections().stream().map(sec -> new PolicySnapshot.Section(
                    sec.id(), sec.name(), sec.source(), sec.parentRuleId(),
                    sec.rules().stream().map(r -> r.hitCounts() == null ? r : r.withHitCounts(new PolicySnapshot.HitCounts(
                        r.hitCounts().hits(), r.hitCounts().firstHit(), r.hitCounts().lastHit(),
                        r.hitCounts().source(), NIGHTLY_HITS_AT, r.hitCounts().level(), r.hitCounts().firewalls()))).toList()
                )).toList();
                var updated = new PolicySnapshot(
                    new PolicySnapshot.Metadata(snap.metadata().id(), snap.metadata().sourceId(), snap.metadata().sourceName(),
                        snap.metadata().vendor(), snap.metadata().containerId(), snap.metadata().containerName(),
                        snap.metadata().name(), NIGHTLY_HITS_AT, snap.metadata().artefactRef(), snap.metadata().targets()),
                    sections, snap.objects(), snap.failures());
                pinned.add(updated);
                savedSnapshots.put(updated.metadata().id(), json.writeValueAsString(updated));
            }
            savedDomains.put(domainRef, new PolicyCollectionRepository.DomainRun(true, previous.signalJson(), json.writeValueAsString(pinned)));
        }

        // 2. Daytime 12:00 scheduled Mode.CHANGED_ONLY run:
        //    - trialContainer has READ_SIGNAL_CHANGED and adds a 3rd rule (r-rule-2);
        //    - otherContainer is non-trial (READ_NOT_IN_CHANGED_ONLY_SET).
        //    Both domains are re-read, NEITHER may issue show-hits true, existing rules keep NIGHTLY_HITS_AT, new rule has null hitCounts!
        commands.clear();
        activeTrialSignal[0] = signalNoon;
        trialRuleCount[0] = 3;
        var noonRequest = new PolicyCollectionRepository.Request("mds-1", "", true, Mode.CHANGED_ONLY, "job-1200", 1L, true);
        var noonSnapshots = collector.collect(run, noonRequest, () -> true, s -> {
            try { savedSnapshots.put(s.metadata().id(), json.writeValueAsString(s)); }
            catch (Exception e) { throw new AssertionError(e); }
        });
        assertEquals(2, noonSnapshots.size());
        assertEquals(2, commands.stream().filter(c -> c.contains("show-access-rulebase")).count(), "both domains re-read access rulebase");
        assertTrue(commands.stream().noneMatch(c -> c.contains("show-hits")),
            () -> "CHANGED_ONLY must NEVER issue show-hits: " + commands);

        for (PolicySnapshot snap : noonSnapshots) {
            assertNotEquals(NIGHTLY_HITS_AT, snap.metadata().collectedAt(), "policy snapshot timestamp itself is refreshed");
            var rules = snap.sections().stream()
                .filter(s -> !"CP NAT rulebase".equals(s.source()))
                .flatMap(s -> s.rules().stream()).toList();
            for (var r : rules) {
                if (r.uuid().equals("r-rule-2")) {
                    assertNull(r.hitCounts(), "newly added daytime rule must not receive fabricated hit counts");
                } else {
                    assertNotNull(r.hitCounts(), "existing rule must retain last nightly hit counts: " + r.uuid());
                    assertEquals(NIGHTLY_HITS_AT, r.hitCounts().collectedAt(),
                        "retained hit counts must keep the original nightly refresh timestamp");
                    assertEquals(LAST_HIT_AT, r.hitCounts().lastHit());
                }
            }
        }
        assertEquals(NIGHTLY_HITS_AT, lastSavedHitsAt.get(trialContainer));
        assertEquals(NIGHTLY_HITS_AT, lastSavedHitsAt.get(otherContainer));

        // 3. Daytime 18:00 scheduled Mode.CHANGED_ONLY run: trialContainer is now unchanged (REUSED) and still reports NIGHTLY_HITS_AT;
        //    manual Mode.CHANGED_ONLY also never issues show-hits.
        commands.clear();
        var eveningRequest = new PolicyCollectionRepository.Request("mds-1", "", true, Mode.CHANGED_ONLY, "job-1800", 1L, true);
        var eveningSnapshots = collector.collect(run, eveningRequest, () -> true);
        assertEquals(2, eveningSnapshots.size());
        assertTrue(commands.stream().noneMatch(c -> c.contains("show-hits")));
        assertEquals(NIGHTLY_HITS_AT, lastSavedHitsAt.get(trialContainer));

        // 4. Fallback to storedSnapshot when previousDomain was an incomplete attempt with empty snapshots ("[]").
        commands.clear();
        savedDomains.put(trialContainer, new PolicyCollectionRepository.DomainRun(false, null, "[]"));
        var manualChangedOnly = new PolicyCollectionRepository.Request("mds-1", trialContainer, false, Mode.CHANGED_ONLY, "job-manual", 1L, false);
        var manualSnapshots = collector.collect(run, manualChangedOnly, () -> true);
        assertEquals(1, manualSnapshots.size());
        assertTrue(commands.stream().noneMatch(c -> c.contains("show-hits")));
        var manualRules = manualSnapshots.get(0).sections().stream()
            .filter(s -> !"CP NAT rulebase".equals(s.source()))
            .flatMap(s -> s.rules().stream()).toList();
        assertEquals(NIGHTLY_HITS_AT, manualRules.get(0).hitCounts().collectedAt());
        assertNull(manualRules.get(2).hitCounts());
    }

    private static void await(CountDownLatch latch) {
        try {
            assertTrue(latch.await(10, TimeUnit.SECONDS), "Timed out waiting for latch");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }

    private static ExecResult ok(String body) {
        return new ExecResult.Completed(body, 0);
    }

    private static int offset(String command) {
        var matcher = java.util.regex.Pattern.compile(" offset '([0-9]+)'").matcher(command);
        if (!matcher.find()) throw new AssertionError("Missing offset in command: " + command);
        return Integer.parseInt(matcher.group(1));
    }

    private static String rulebasePage(String layerUid, String prefix, int offset, int to, int total, boolean withHits) {
        List<String> rules = new ArrayList<>(Math.max(0, to - offset));
        for (int i = offset; i < to; i++) {
            String hits = withHits ? ",\"hits\":{\"level\":\"low\",\"value\":" + (i + 1) + "}" : "";
            rules.add("{\"uid\":\"" + prefix + "-rule-" + i + "\",\"name\":\"RULE-SYNTHETIC-" + i + "\",\"type\":\"access-rule\","
                + "\"rule-number\":" + (i + 1) + ",\"enabled\":true,\"source\":[\"" + ANY_UID + "\"],"
                + "\"destination\":[\"" + ANY_UID + "\"],\"service\":[\"" + ANY_UID + "\"],"
                + "\"action\":\"" + ACCEPT_UID + "\"" + hits + "}");
        }
        return "{\"uid\":\"" + layerUid + "\",\"name\":\"OBJ-LAYER\",\"from\":" + (offset + 1)
            + ",\"to\":" + to + ",\"total\":" + total + ",\"rulebase\":[" + String.join(",", rules) + "],"
            + "\"objects-dictionary\":[" + DICTIONARY + "]}";
    }

    private static String rulebasePageWithTimestampedHits(String layerUid, String prefix, int offset, int to, int total, boolean withHits) {
        List<String> rules = new ArrayList<>(Math.max(0, to - offset));
        for (int i = offset; i < to; i++) {
            String hits = withHits
                ? ",\"hits\":{\"level\":\"low\",\"value\":" + (10 + i) + ",\"last-date\":\"" + LAST_HIT_AT + "\"}"
                : "";
            rules.add("{\"uid\":\"" + prefix + "-rule-" + i + "\",\"name\":\"RULE-SYNTHETIC-" + i + "\",\"type\":\"access-rule\","
                + "\"rule-number\":" + (i + 1) + ",\"enabled\":true,\"source\":[\"" + ANY_UID + "\"],"
                + "\"destination\":[\"" + ANY_UID + "\"],\"service\":[\"" + ANY_UID + "\"],"
                + "\"action\":\"" + ACCEPT_UID + "\"" + hits + "}");
        }
        return "{\"uid\":\"" + layerUid + "\",\"name\":\"OBJ-LAYER\",\"from\":" + (offset + 1)
            + ",\"to\":" + to + ",\"total\":" + total + ",\"rulebase\":[" + String.join(",", rules) + "],"
            + "\"objects-dictionary\":[" + DICTIONARY + "]}";
    }
}
