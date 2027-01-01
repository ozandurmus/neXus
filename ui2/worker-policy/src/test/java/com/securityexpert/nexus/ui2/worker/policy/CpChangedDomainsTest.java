package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.capability.*;
import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.worker.discovery.cp.MgmtCliCommands;

class CpChangedDomainsTest {
    private static final String SIGNAL = """
        {"uid":"published-001","publish-time":{"posix":1791158400000,"iso-8601":"2026-10-05T00:00+0000"}}
        """;
    private final ObjectMapper json = new ObjectMapper();
    private final String container = PolicySnapshot.ref("source-1", "domain-1");
    private final DiscoveryRun run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
        DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    private final GateRegistryPort gates = key -> GateRegistryFixtureLoader.loadFromStream(
        getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml")).stream()
        .filter(row -> row.key().equals(key) && !row.gateId().equals("cp_policy_access_rulebase_hits")).toList();

    private PolicySnapshot stored() {
        var metadata = new PolicySnapshot.Metadata("policy-1", "source-1", "MGR-TANGO-01", "CP", container,
            "DOM-TANGO-01", "OBJ-POLICY-01", "2026-10-04T00:00:00Z", "", List.of());
        var cell = new PolicySnapshot.Cell(List.of(), false);
        var hits = new PolicySnapshot.HitCounts(7L, null, null, "mds", "2026-10-04T00:00:00Z", "low", List.of());
        var rule = new PolicySnapshot.Rule("rule-1", "rule-001", 1, "OBJ-RULE-01", true, cell, cell, cell, cell,
            "Accept", "None", "", Map.of(), hits);
        return new PolicySnapshot(metadata, List.of(new PolicySnapshot.Section("layer-1", "OBJ-LAYER-01", "Access", null, List.of(rule))), Map.of());
    }
    private List<String> collect(int maximum, PolicyCollectionRepository.Mode mode, String reply, boolean complete, boolean match) throws Exception {
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
        var signal = CpDomainReuse.signal(json.readTree(SIGNAL));
        if (!match) signal = new CpDomainReuse.Signal("published-002", signal.posix(), signal.iso8601(), signal.publishTime());
        when(repository.previousDomain("source-1", container)).thenReturn(Optional.of(new PolicyCollectionRepository.DomainRun(
            complete, json.writeValueAsString(signal), json.writeValueAsString(List.of(stored())))));
        when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(true);
        when(repository.targets(anyString(), anyString(), anyString())).thenReturn(List.of());
        when(repository.inventoryFresh(anyString(), anyString(), anyString(), any())).thenReturn(true);
        List<String> commands = new CopyOnWriteArrayList<>();
        var transport = mock(DeviceTransport.class);
        when(transport.connect(any(), any(), any())).thenAnswer(call -> new ConnectResult.Authenticated(() -> UUID.randomUUID().toString()));
        when(transport.execInteractive(any(), any(), any())).thenAnswer(call -> {
            String command = ((ExecSpec) call.getArgument(1)).command(); commands.add(command);
            if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
            if (command.contains("show-domains")) return new ExecResult.Completed("{\"total\":1,\"objects\":[{\"uid\":\"domain-1\",\"name\":\"DOM-TANGO-01\"}]}", 0);
            if (command.contains("show-last-published-session")) return reply == null ? new ExecResult.TimedOut() : new ExecResult.Completed(reply, 0);
            if (command.contains("show-packages")) return new ExecResult.Completed("{\"total\":1,\"from\":1,\"to\":1,\"packages\":[{\"uid\":\"package-1\",\"name\":\"OBJ-POLICY-01\",\"access-layers\":[{\"uid\":\"layer-1\",\"name\":\"OBJ-LAYER-01\"}],\"installation-targets\":[]}]}", 0);
            return new ExecResult.Completed("{\"uid\":\"layer-1\",\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}", 0);
        });
        var collector = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofMinutes(5), maximum);
        var request = new PolicyCollectionRepository.Request("source-1", "", false, mode, "", 0);
        var result = collector.collect(run, request, () -> true);
        assertEquals(1, result.size()); assertTrue(result.get(0).failures().isEmpty());
        if (commands.stream().noneMatch(c -> c.contains("show-packages"))) {
            assertEquals(stored(), result.get(0));
            assertEquals("2026-10-04T00:00:00Z", result.get(0).sections().get(0).rules().get(0).hitCounts().collectedAt());
        }
        return commands;
    }
    /** The layer setting does not move the published-session signal: a reused policy takes it, and counts as newer evidence. */
    @Test void aReusedPolicyTakesTheCurrentLayerSettingAsNewerEvidence() throws Exception {
        var base = stored();
        var before = new PolicySnapshot(base.metadata().withLayerEnds(
                List.of(new PolicySnapshot.LayerEnd("layer-uid", "drop", List.of("layer-1")))), base.sections(), base.objects(), base.failures());
        for (var expected : Map.of("drop", "drop", "accept", "accept", "", "unread").entrySet()) {
            var repository = mock(PolicyCollectionRepository.class);
            when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
            when(repository.previousDomain("source-1", container)).thenReturn(Optional.of(new PolicyCollectionRepository.DomainRun(
                    true, json.writeValueAsString(CpDomainReuse.signal(json.readTree(SIGNAL))), json.writeValueAsString(List.of(before)))));
            var reuse = new CpDomainReuse(repository,
                    new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-1", 7));
            reuse.begin(container);
            reuse.layerEnds(container, expected.getKey().isEmpty() ? Map.of() : Map.of("layer-uid", expected.getKey()));
            var reused = reuse.decide(container, json.readTree(SIGNAL)).get(0);
            assertEquals(expected.getValue().equals("unread") ? null : expected.getValue(), reused.layerEndAction(reused.sections()));
            var collected = java.time.Instant.parse(before.metadata().collectedAt());
            assertEquals(expected.getKey().equals("drop") ? collected : collected.plusNanos(1000),
                    java.time.Instant.parse(reused.metadata().collectedAt()));
        }
    }
    /** A snapshot stored before the setting was read says so, and is read once more when the setting is there. */
    @Test void aSnapshotStoredWithoutTheSettingLoadsAsNotReadAndIsReadAgain() throws Exception {
        String old = json.writeValueAsString(stored()).replace(",\"layerEnds\":[]", "").replace("\"Access\"", "\"CP access layer\"");
        assertFalse(old.contains("layerEnds"));
        var loaded = json.readValue(old, PolicySnapshot.class);
        assertEquals(List.of(), loaded.metadata().layerEnds());
        assertNull(loaded.layerEndAction(loaded.sections()));
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
        when(repository.previousDomain("source-1", container)).thenReturn(Optional.of(new PolicyCollectionRepository.DomainRun(
                true, json.writeValueAsString(CpDomainReuse.signal(json.readTree(SIGNAL))), "[" + old + "]")));
        var reuse = new CpDomainReuse(repository,
                new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-1", 7));
        reuse.begin(container);
        reuse.layerEnds(container, Map.of("layer-uid", "drop"));
        assertNull(reuse.decide(container, json.readTree(SIGNAL)));
    }
    @Test void unchangedDomainsReuseBothCollectorsWithoutPackagesOrRulebaseReads() throws Exception {
        for (int maximum : List.of(1, 4)) {
            var commands = collect(maximum, PolicyCollectionRepository.Mode.CHANGED_ONLY, SIGNAL, true, true);
            assertEquals(3, commands.size());
            assertTrue(commands.stream().noneMatch(c -> c.contains("show-packages") || c.contains("rulebase")));
        }
    }
    @Test void changedMissingMalformedFailedAndGappedSignalsCollectFullyInBothCollectors() throws Exception {
        for (int maximum : List.of(1, 4)) {
            assertFetched(collect(maximum, PolicyCollectionRepository.Mode.CHANGED_ONLY, SIGNAL, true, false));
            assertFetched(collect(maximum, PolicyCollectionRepository.Mode.CHANGED_ONLY, SIGNAL, false, true));
            for (String reply : Arrays.asList("{}", "{\"uid\":\"published-001\",\"publish-time\":{\"posix\":1,\"iso-8601\":\"invalid\"}}", "not-json", null))
                assertFetched(collect(maximum, PolicyCollectionRepository.Mode.CHANGED_ONLY, reply, true, true));
        }
    }
    @Test void fullIgnoresIdenticalStoredSignal() throws Exception {
        for (int maximum : List.of(1, 4)) {
            var commands = collect(maximum, PolicyCollectionRepository.Mode.FULL, SIGNAL, true, true);
            assertFetched(commands);
            assertTrue(commands.stream().noneMatch(c -> c.contains("show-last-published-session")));
        }
    }
    private static void assertFetched(List<String> commands) {
        assertTrue(commands.stream().anyMatch(c -> c.contains("show-packages")));
        assertTrue(commands.stream().anyMatch(c -> c.contains("show-access-rulebase")));
        assertTrue(commands.stream().anyMatch(c -> c.contains("show-nat-rulebase")));
    }
    @Test void gateIsSignedOffAndDomainArgumentsCannotEscapeTheirShellWord() {
        CpPolicyGates.require(gates, CpPolicyGates.LAST_PUBLISHED_SESSION);
        assertThrows(IllegalStateException.class, () -> CpPolicyGates.require(key -> List.of(), CpPolicyGates.LAST_PUBLISHED_SESSION));
        assertEquals("mgmt_cli -r true -d 'DOM'\\''; echo injected; '\\''' -f json show-last-published-session",
            MgmtCliCommands.showLastPublishedSession("DOM'; echo injected; '"));
        assertThrows(IllegalArgumentException.class, () -> MgmtCliCommands.showLastPublishedSession("DOM\nmalformed"));
        assertThrows(IllegalArgumentException.class, () -> MgmtCliCommands.showLastPublishedSession(""));
    }
    @Test void signalPreservesOpaqueUidAndRequiresBothTimeFields() throws Exception {
        assertEquals("published-001", CpDomainReuse.signal(json.readTree(SIGNAL)).uid());
        for (String signal : List.of("{}", "{\"uid\":1}", SIGNAL.replace("1791158400000", "null"), SIGNAL.replace("2026-10-05T00:00+0000", "invalid")))
            assertNull(CpDomainReuse.signal(json.readTree(signal)));
    }
    @Test void domainMarkersCompleteAfterFinalPackageAndHitTimeIsPreserved() throws Exception {
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
        var request = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-1", 7);
        when(repository.previousDomain(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
        var reuse = new CpDomainReuse(repository, request);
        reuse.begin(container);
        verify(repository).saveDomain(eq(request), eq(container), eq("COLLECTING"), eq(false), isNull(), eq("[]"), eq(0), isNull(), anyString());
        assertNull(reuse.decide(container, json.readTree(SIGNAL)));
        reuse.planned(container, 1);
        reuse.snapshot(stored());
        verify(repository).saveDomain(eq(request), eq(container), eq("COLLECTED"), eq(true), contains("published-001"),
            contains("rule-001"), eq(1), eq("2026-10-04T00:00:00Z"), anyString());
        reuse.finish();
        verify(repository, atLeastOnce()).saveDomain(eq(request), eq(container), eq("COLLECTED"), eq(true), contains("published-001"),
            contains("rule-001"), eq(1), eq("2026-10-04T00:00:00Z"), anyString());
        reuse.gap(container);
        verify(repository, atLeastOnce()).saveDomain(eq(request), eq(container), eq("COLLECTED"), eq(false), contains("published-001"),
            contains("rule-001"), eq(1), eq("2026-10-04T00:00:00Z"), anyString());
    }
    @Test void publishedSessionApiErrorsCollectFullyWithoutInvalidPreflightNoise() throws Exception {
        for (int maximum : List.of(1, 4)) for (String code : List.of("generic_err_object_not_found", "err_not_supported")) {
            var transcript = new com.securityexpert.nexus.ui2.worker.transcript.JobTranscript();
            try (var scope = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.open(transcript)) {
                assertFetched(collect(maximum, PolicyCollectionRepository.Mode.CHANGED_ONLY,
                    "{\"code\":\"" + code + "\",\"message\":\"Sensitive synthetic message\"}", true, true));
            }
            var sink = new java.io.ByteArrayOutputStream(); transcript.writeTo(sink);
        String notes = sink.toString(java.nio.charset.StandardCharsets.UTF_8);
            assertTrue(notes.contains("signal unavailable code=" + code));
            assertFalse(notes.contains("invalid preflight")); assertFalse(notes.contains("Sensitive synthetic message"));
        }
        assertEquals("<masked-code>", CheckPointPolicyCollector.safeApiCode(json.readTree("\"private-identity\"")));
    }

    @Test void ruleGapPreservesCheckpointSignalWithoutBecomingReusable() throws Exception {
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
        var request = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-1", 7);
        when(repository.previousDomain(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
        var reuse = new CpDomainReuse(repository, request);
        reuse.begin(container); reuse.decide(container, json.readTree(SIGNAL)); reuse.planned(container, 1);
        reuse.gap(container); reuse.snapshot(stored()); reuse.finish();
        verify(repository, never()).saveDomain(any(), anyString(), anyString(), eq(true), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString());
        verify(repository, atLeastOnce()).saveDomain(any(), anyString(), anyString(), eq(false), contains("published-001"), anyString(), anyInt(), nullable(String.class), anyString());
    }

    @Test void inventoryWriteGapIsRecordedAndDoesNotInvalidateRuleReuseInEitherCollector() throws Exception {
        for (int maximum : List.of(1, 4)) {
            var repository = mock(PolicyCollectionRepository.class);
            when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
            var signal = CpDomainReuse.signal(json.readTree(SIGNAL));
            when(repository.previousDomain("source-1", container)).thenReturn(Optional.of(new PolicyCollectionRepository.DomainRun(
                true, json.writeValueAsString(signal), json.writeValueAsString(List.of(stored())))));
            when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(true);
            when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
            doThrow(new com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure("synthetic", "INVENTORY_UPSERT", 100))
                .when(repository).saveInventory(anyString(), anyString(), anyString(), anyString(), anyString(), anyString());
            var transport = mock(DeviceTransport.class);
            var commands = new CopyOnWriteArrayList<String>();
            when(transport.connect(any(), any(), any())).thenAnswer(call -> new ConnectResult.Authenticated(() -> UUID.randomUUID().toString()));
            when(transport.execInteractive(any(), any(), any())).thenAnswer(call -> {
                String command = ((ExecSpec) call.getArgument(1)).command(); commands.add(command);
                if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
                if (command.contains("show-domains")) return new ExecResult.Completed("{\"total\":1,\"objects\":[{\"uid\":\"domain-1\",\"name\":\"DOM-TANGO-01\"}]}", 0);
                if (command.contains("show-last-published-session")) return new ExecResult.Completed(SIGNAL, 0);
                return new ExecResult.Completed("{\"total\":0,\"from\":0,\"to\":0,\"objects\":[]}", 0);
            });
            var collector = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofMinutes(5), maximum);
            var request = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-1", 7);
            var gaps = new ArrayList<PolicySnapshot.CollectionFailure>();
            var published = new ArrayList<PolicySnapshot>();
            assertEquals(List.of(stored()), collector.collect(run, request, () -> true, published::add, gaps::add));
            assertEquals(List.of(stored()), published);
            verify(repository).beginDomain(request, container);
            assertFalse(gaps.isEmpty()); assertTrue(gaps.stream().allMatch(g -> g.reason().equals("POLICY_DB_INVENTORY_WRITE_FAILED")));
            assertTrue(commands.stream().noneMatch(c -> c.contains("show-packages") || c.contains("rulebase")));
            verify(repository, atLeastOnce()).saveDomain(eq(request), eq(container), eq("REUSED"), eq(true), contains("published-001"),
                contains("rule-001"), eq(1), eq("2026-10-04T00:00:00Z"), anyString());
        }
    }

    @Test void domainDatabaseFailureDisablesReuseAndDoesNotStopCollection() throws Exception {
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
        var request = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-1", 7);
        var signal = CpDomainReuse.signal(json.readTree(SIGNAL));
        when(repository.previousDomain(anyString(), anyString())).thenReturn(Optional.of(new PolicyCollectionRepository.DomainRun(
            true, json.writeValueAsString(signal), json.writeValueAsString(List.of(stored())))));
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString()))
            .thenThrow(new com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure("PolicyCollectionRepository.saveDomain", "DOMAIN_UPSERT", 100000));
        List<PolicySnapshot.CollectionFailure> gaps = new ArrayList<>();
        var reuse = new CpDomainReuse(repository, request).onDatabaseGap(gaps::add);
        reuse.begin(container); assertNull(reuse.decide(container, json.readTree(SIGNAL)));
        reuse.planned(container, 1); reuse.snapshot(stored()); reuse.finish();
        assertEquals("POLICY_DB_DOMAIN_WRITE_FAILED", gaps.get(0).reason()); assertEquals(1, gaps.size());
    }

    @Test void consecutiveRunsReuseOnlyDomainsWhoseRulesCompletedInBothCollectors() throws Exception {
        for (int maximum : List.of(1, 4)) for (boolean gap : List.of(false, true)) for (boolean drain : List.of(false, true)) {
            var repository = mock(PolicyCollectionRepository.class);
            Map<String, PolicyCollectionRepository.DomainRun> saved = new java.util.concurrent.ConcurrentHashMap<>();
            when(repository.previousDomain(anyString(), anyString())).thenAnswer(c -> Optional.ofNullable(saved.get(c.getArgument(1))));
            when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(true);
            when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
            when(repository.targets(anyString(), anyString(), anyString())).thenReturn(List.of());
            boolean[] first = {true};
            when(repository.inventoryFresh(anyString(), anyString(), anyString(), any())).thenAnswer(c -> {
                if (first[0] && drain) throw new com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.AdmissionWait();
                return true;
            });
            when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString()))
                .thenAnswer(c -> {
                    saved.put(c.getArgument(1), new PolicyCollectionRepository.DomainRun(c.getArgument(3), c.getArgument(4), c.getArgument(5)));
                    return true;
                });
            var commands = new CopyOnWriteArrayList<String>();
            var transport = mock(DeviceTransport.class);
            when(transport.connect(any(), any(), any())).thenAnswer(c -> new ConnectResult.Authenticated(() -> UUID.randomUUID().toString()));
            when(transport.execInteractive(any(), any(), any())).thenAnswer(c -> {
                String command = ((ExecSpec) c.getArgument(1)).command(); commands.add(command);
                if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
                if (command.contains("show-domains")) return new ExecResult.Completed("{\"total\":2,\"objects\":[{\"uid\":\"domain-1\",\"name\":\"DOM-TANGO-01\"},{\"uid\":\"domain-2\",\"name\":\"DOM-TANGO-02\"}]}", 0);
                if (command.contains("show-last-published-session")) return new ExecResult.Completed(SIGNAL, 0);
                if (command.contains("show-packages")) return new ExecResult.Completed("{\"total\":1,\"from\":1,\"to\":1,\"packages\":[{\"uid\":\"package-1\",\"name\":\"OBJ-POLICY-01\",\"access-layers\":[{\"uid\":\"layer-1\",\"name\":\"OBJ-LAYER-01\"}],\"installation-targets\":[]}]}", 0);
                if (first[0] && gap && command.contains("DOM-TANGO-02") && command.contains("show-access-rulebase"))
                    return new ExecResult.Completed("{\"uid\":\"layer-1\",\"total\":1,\"from\":2,\"to\":1,\"rulebase\":[],\"objects-dictionary\":[]}", 0);
                return new ExecResult.Completed("{\"uid\":\"layer-1\",\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}", 0);
            });
            var collector = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofMinutes(5), maximum);
            var a = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.FULL, "job-a", 7);
            // The drain is met at the object pass after the policies: with object reads off, nothing is read ahead of them.
            if (drain) System.setProperty("ui2.policy.cp.collect-objects", "false");
            if (drain) assertThrows(com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.AdmissionWait.class,
                () -> collector.collect(run, a, () -> true, snapshot -> {}, failure -> {}));
            else assertEquals(2, collector.collect(run, a, () -> true, snapshot -> {}, failure -> {}).size());
            assertTrue(saved.get(container).complete());
            assertEquals(!gap, saved.get(PolicySnapshot.ref("source-1", "domain-2")).complete());
            assertNotNull(saved.get(container).signalJson());
            commands.clear(); first[0] = false;
            System.clearProperty("ui2.policy.cp.collect-objects");
            var b = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-b", 8);
            assertEquals(2, collector.collect(run, b, () -> true, snapshot -> {}, failure -> {}).size());
            var reads = commands.stream().filter(c -> c.contains("rulebase")).toList();
            assertEquals(gap ? 2 : 0, reads.size());
            assertTrue(reads.stream().allMatch(c -> c.contains("DOM-TANGO-02")));
            assertTrue(saved.values().stream().allMatch(PolicyCollectionRepository.DomainRun::complete));
        }
    }

    @Test void rejectedAccessAndNatPagesLogOneMaskedStructureLineEach() throws Exception {
        var page = json.readTree("{\"uid\":\"private-layer\",\"private-key\":\"private-value\",\"total\":2,\"from\":1,\"to\":2,\"rulebase\":[{\"rulebase\":[{\"uid\":\"private-rule\"}]}],\"objects-dictionary\":[]}");
        var transport = mock(DeviceTransport.class);
        when(transport.execInteractive(any(), any(), any())).thenReturn(new ExecResult.Completed(page.toString(), 0));
        var collector = new CheckPointPolicyCollector(transport, gates, mock(PolicyCollectionRepository.class), Duration.ofMinutes(5), 1);
        var transcript = new com.securityexpert.nexus.ui2.worker.transcript.JobTranscript();
        try (var scope = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.open(transcript)) {
            for (int gate : List.of(1, 2)) {
                String command = gate == 1 ? MgmtCliCommands.showAccessRulebase("DOM-TANGO-01", "OBJ-LAYER-01", 0)
                    : MgmtCliCommands.showNatRulebase("DOM-TANGO-01", "OBJ-POLICY-01", 0);
                var tested = collector;
                assertThrows(PolicyCollectionTrace.Failure.class, () -> tested.read(() -> "synthetic-session", command, gate, System.nanoTime() + Duration.ofMinutes(1).toNanos(), () -> true));
            }
        }
        var sink = new java.io.ByteArrayOutputStream(); transcript.writeTo(sink);
        String notes = sink.toString(java.nio.charset.StandardCharsets.UTF_8);
        assertEquals(2, notes.lines().filter(line -> line.contains("STRUCTURE")).count());
        assertTrue(notes.contains("sections=1 rules=1 check=NESTED_RULE_COUNT"));
        assertTrue(notes.contains("rulebase:ARRAY(size=1)"));
        assertFalse(notes.contains("private-"));
    }

    @Test void resumedPackageCompletesDomainWithItsOriginalSignal() throws Exception {
        var repository = mock(PolicyCollectionRepository.class);
        var request = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.FULL, "job-a", 8);
        String signal = json.writeValueAsString(CpDomainReuse.signal(json.readTree(SIGNAL)));
        when(repository.domainForRequest(request, container)).thenReturn(Optional.of(
            new PolicyCollectionRepository.DomainRun(false, signal, "[]")));
        when(repository.resumedUnit(request, "policy-1", signal)).thenReturn(Optional.of(json.writeValueAsString(stored())));
        when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
        var reuse = new CpDomainReuse(repository, request);
        reuse.begin(container); assertNull(reuse.decide(container, json.readTree(SIGNAL)));
        reuse.planned(container, 1);
        var resumed = reuse.resumedPackage(container, "policy-1");
        assertEquals(stored(), resumed);
        reuse.snapshot(resumed);
        verify(repository).saveDomain(eq(request), eq(container), eq("COLLECTED"), eq(true), eq(signal),
            contains("rule-001"), eq(1), eq("2026-10-04T00:00:00Z"), anyString());
    }

    /**
     * Deploy-freeze Phase 1: a domain finished before a drain yield published a change before the resume. Its stale
     * checkpoint is discarded (domain row rewritten as COLLECTING with the new signal and no snapshots; no old package
     * checkpoint is read) and the domain is read again, instead of failing with CHECKPOINT_SOURCE_VERSION_NOT_EVALUABLE.
     */
    @Test void resumedDomainWhoseSignalChangedDiscardsItsCheckpointAndIsReadAgain() throws Exception {
        for (String newer : new String[]{
                "{\"uid\":\"published-002\",\"publish-time\":{\"posix\":1791158500000,\"iso-8601\":\"2026-10-05T00:01+0000\"}}",
                "{\"uid\":\"\"}"}) {
            var repository = mock(PolicyCollectionRepository.class);
            var request = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-a", 9);
            String oldSignal = json.writeValueAsString(CpDomainReuse.signal(json.readTree(SIGNAL)));
            when(repository.domainForRequest(request, container)).thenReturn(Optional.of(
                new PolicyCollectionRepository.DomainRun(true, oldSignal, json.writeValueAsString(List.of(stored())))));
            when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
            when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
            var reuse = new CpDomainReuse(repository, request);
            reuse.begin(container);
            assertNull(assertDoesNotThrow(() -> reuse.decide(container, json.readTree(newer))));
            var current = CpDomainReuse.signal(json.readTree(newer));
            verify(repository).saveDomain(eq(request), eq(container), eq("COLLECTING"), eq(false),
                current == null ? isNull() : eq(json.writeValueAsString(current)), eq("[]"), eq(0), isNull(), anyString());
            reuse.planned(container, 1);
            assertNull(reuse.resumedPackage(container, "policy-1"));
            verify(repository, never()).resumedUnit(any(), anyString(), anyString());
            verify(repository, never()).previousDomain(anyString(), anyString());
        }
    }

    /** Review D8: a partially collected domain (COLLECTING, no snapshots) whose signal changed is recollected too. */
    @Test void partiallyCollectedDomainWhoseSignalChangedIsRecollectedWithoutStaleLookups() throws Exception {
        var repository = mock(PolicyCollectionRepository.class);
        var request = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.FULL, "job-a", 9);
        String oldSignal = json.writeValueAsString(CpDomainReuse.signal(json.readTree(SIGNAL)));
        when(repository.domainForRequest(request, container)).thenReturn(Optional.of(
            new PolicyCollectionRepository.DomainRun(false, oldSignal, "[]")));
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
        var reuse = new CpDomainReuse(repository, request);
        reuse.begin(container);
        var newer = json.readTree(SIGNAL.replace("published-001", "published-002"));
        assertNull(reuse.decide(container, newer));
        verify(repository).saveDomain(eq(request), eq(container), eq("COLLECTING"), eq(false),
            eq(json.writeValueAsString(CpDomainReuse.signal(newer))), eq("[]"), eq(0), isNull(), anyString());
        assertNull(reuse.resumedPackage(container, "policy-1"));
        verify(repository, never()).resumedUnit(any(), anyString(), anyString());
    }

    @Test void resumedDomainWithAnUnchangedSignalIsStillReusedFromItsCheckpoint() throws Exception {
        var repository = mock(PolicyCollectionRepository.class);
        var request = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.FULL, "job-a", 9);
        String signal = json.writeValueAsString(CpDomainReuse.signal(json.readTree(SIGNAL)));
        when(repository.domainForRequest(request, container)).thenReturn(Optional.of(
            new PolicyCollectionRepository.DomainRun(true, signal, json.writeValueAsString(List.of(stored())))));
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
        var reuse = new CpDomainReuse(repository, request);
        reuse.begin(container);
        assertEquals(List.of(stored()), reuse.decide(container, json.readTree(SIGNAL)));
    }

}
