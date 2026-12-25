package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.*;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.worker.discovery.cp.MgmtCliCommands;
import com.securityexpert.nexus.ui2.worker.transcript.*;

class CpRulebasePageRejectionTelemetryTest {
    private static final String DOMAIN = "DOM-TANGO-01";
    private static final String DOMAIN_UID = "00000000-0000-0000-0000-000000000101";
    private static final String PACKAGE_UID = "00000000-0000-0000-0000-000000000201";
    private static final String PACKAGE_NAME = "OBJ-POLICY-01";
    private static final String LAYER_UID = "00000000-0000-0000-0000-000000000301";
    private static final String LAYER_NAME = "OBJ-LAYER-01";
    private static final String SIBLING_UID = "00000000-0000-0000-0000-000000000302";
    private static final String SIBLING_NAME = "OBJ-LAYER-02";

    private static final String ANY_UID = "97aeb369-9aea-11d5-bd16-0090272ccb30";
    private static final String ACCEPT_UID = "6c488338-8eec-4103-ad21-cd461ac2c476";
    private static final String TRACK_UID = "29e53e3d-23bf-48fe-b6b1-d59bd88036f9";
    private static final String HOST_UID = "00000000-0000-0000-0000-000000000401";

    private static final String VENDOR_DICTIONARY = """
        {"uid":"%s","name":"Any","type":"CpmiAnyObject"},
        {"uid":"%s","name":"Accept","type":"RulebaseAction"},
        {"uid":"%s","name":"Log","type":"Track"},
        {"uid":"%s","name":"OBJ-HOST-01","type":"host","ipv4-address":"192.0.2.25"}
        """.formatted(ANY_UID, ACCEPT_UID, TRACK_UID, HOST_UID).replace("\n", "");

    private final ObjectMapper json = new ObjectMapper();
    private final DeviceTransport transport = mock(DeviceTransport.class);
    private final TransportSession session = () -> "synthetic-session";
    private final PolicyCollectionRepository repository = mock(PolicyCollectionRepository.class);
    private final DiscoveryRun run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref",
        PolicyCollectionRepository.SCHEDULED_REFRESH_ACTOR, DiscoveryRunState.FINISHED,
        Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    private final PolicyCollectionRepository.Request plainRequest = new PolicyCollectionRepository.Request(
        "mds-1", "", false, PolicyCollectionRepository.Mode.FULL, "", 0);
    private final PolicyCollectionRepository.Request leasedRequest = new PolicyCollectionRepository.Request(
        "mds-1", "", true, PolicyCollectionRepository.Mode.FULL, "job-1", 1L, true);

    @BeforeEach
    void isolate() {
        System.setProperty("ui2.policy.cp.collect-objects", "false");
        System.setProperty("ui2.policy.cp.layer-restart-backoff-ms", "0");
    }

    @AfterEach
    void restore() {
        System.clearProperty("ui2.policy.cp.collect-objects");
        System.clearProperty("ui2.policy.cp.layer-restart-backoff-ms");
    }

    private GateRegistryPort gates(boolean hitsEnabled) {
        var loaded = GateRegistryFixtureLoader.loadFromStream(
            getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
        return key -> loaded.stream()
            .filter(row -> row.key().equals(key))
            .filter(row -> hitsEnabled || !row.gateId().equals("cp_policy_access_rulebase_hits"))
            .toList();
    }

    private CheckPointPolicyCollector collector(int sessions, boolean hitsEnabled, Function<String, ExecResult> answers) {
        reset(transport, repository);
        var seq = new AtomicInteger();
        when(transport.connect(any(), any(), any())).thenAnswer(call -> {
            String id = "synthetic-session-" + seq.incrementAndGet();
            TransportSession s = () -> id;
            return new ConnectResult.Authenticated(s);
        });
        when(transport.execInteractive(any(), any(), any()))
            .thenAnswer(call -> answers.apply(((ExecSpec) call.getArgument(1)).command()));
        when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(true);
        when(repository.targets(anyString(), anyString(), anyString()))
            .thenReturn(List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "", "UNKNOWN")));
        when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(),
            nullable(String.class), anyString())).thenReturn(true);
        return new CheckPointPolicyCollector(transport, gates(hitsEnabled), repository, Duration.ofHours(2), sessions);
    }

    @Test
    void brokenReplyChecksRecordDistinctCheckExitEofAndSizeBucketWithoutLeakingOutput() {
        record Case(String label, ExecResult reply, int expectedTotal, String expectedCheck,
                String expectedExit, boolean expectedEof, String expectedOuterSuffix) {}
        List<Case> cases = List.of(
            new Case("proxy-502-html",
                new ExecResult.Completed("<html><body>502 Bad Gateway DOM-TANGO-01</body></html>", 0),
                -1, "NON_JSON_BODY", "0", false, ": INVALID_OR_INCOMPLETE_RESPONSE"),
            new Case("truncated-mid-json",
                new ExecResult.Completed("{\"uid\":\"" + LAYER_UID + "\",\"from\":601,\"to\":700,\"total\":750,\"rulebase\":[{\"uid\":\"r-601\"", 0),
                750, "JSON_PARSE", "0", true, ": INVALID_OR_INCOMPLETE_RESPONSE"),
            new Case("malformed-closed-json",
                new ExecResult.Completed("{\"uid\":\"" + LAYER_UID + "\",\"from\":1,\"to\":1,} trailing", 0),
                -1, "JSON_PARSE", "0", false, ": INVALID_OR_INCOMPLETE_RESPONSE"),
            new Case("nonzero-exit-with-truncated-json",
                new ExecResult.Completed("{\"uid\":\"" + LAYER_UID + "\",\"from\":1", 7),
                -1, "JSON_PARSE", "7", true, ": EXIT_7"),
            new Case("non-object-root",
                new ExecResult.Completed("[]", 0),
                -1, "NON_OBJECT_ROOT", "0", false, ": INVALID_OR_INCOMPLETE_RESPONSE"),
            new Case("vendor-api-error-json",
                new ExecResult.Completed("{\"code\":\"generic_internal_error\",\"message\":\"Timeout was reached for OBJ-LAYER-01\"}", 0),
                -1, "API_ERROR", "0", false, ": INVALID_OR_INCOMPLETE_RESPONSE"),
            new Case("missing-total-or-dictionary",
                new ExecResult.Completed("{\"uid\":\"" + LAYER_UID + "\",\"from\":1,\"to\":1,\"total\":1,\"rulebase\":[{\"uid\":\"r-1\"}]}", 0),
                -1, "PAGE_SCHEMA", "0", false, ": INVALID_OR_INCOMPLETE_RESPONSE"),
            new Case("dictionary-entry-without-uid",
                new ExecResult.Completed("{\"uid\":\"" + LAYER_UID + "\",\"from\":1,\"to\":1,\"total\":1,\"rulebase\":[{\"uid\":\"r-1\"}],\"objects-dictionary\":[{\"name\":\"OBJ-HOST-01\"}]}", 0),
                -1, "DICTIONARY_OBJECT_UID", "0", false, ": INVALID_OR_INCOMPLETE_RESPONSE"),
            new Case("missing-from-counter",
                new ExecResult.Completed("{\"uid\":\"" + LAYER_UID + "\",\"to\":1,\"total\":1,\"rulebase\":[{\"uid\":\"r-1\"}],\"objects-dictionary\":[]}", 0),
                -1, "PAGE_FROM", "0", false, ": INVALID_OR_INCOMPLETE_RESPONSE"),
            new Case("to-exceeds-page-width",
                new ExecResult.Completed("{\"uid\":\"" + LAYER_UID + "\",\"from\":601,\"to\":701,\"total\":800,\"rulebase\":[],\"objects-dictionary\":[]}", 0),
                800, "PAGE_TO", "0", false, ": INVALID_OR_INCOMPLETE_RESPONSE"),
            new Case("empty-page-nonzero-to",
                new ExecResult.Completed("{\"uid\":\"" + LAYER_UID + "\",\"from\":0,\"to\":1,\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}", 0),
                -1, "EMPTY_PAGE_RANGE", "0", false, ": INVALID_OR_INCOMPLETE_RESPONSE")
        );

        String command = MgmtCliCommands.showAccessRulebase(DOMAIN, LAYER_UID, LAYER_NAME, 600) + " show-hits true";
        for (Case c : cases) {
            var cp = collector(1, true, ignored -> c.reply());
            try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
                var error = assertThrows(PolicyCollectionTrace.Failure.class,
                    () -> cp.read(session, command, 3, Long.MAX_VALUE, () -> true, c.expectedTotal, "domain"), c.label());
                assertTrue(error.getMessage().endsWith(c.expectedOuterSuffix()), c.label() + ": " + error.getMessage());
                assertFalse(error.getMessage().contains("DOM-TANGO-01"), c.label());
                assertFalse(error.getMessage().contains("OBJ-LAYER-01"), c.label());
                assertFalse(error.getMessage().contains("Timeout was reached"), c.label());
                if (c.expectedOuterSuffix().equals(": INVALID_OR_INCOMPLETE_RESPONSE")) {
                    assertTrue(error.getMessage().contains("check=" + c.expectedCheck()
                        + " exit=" + c.expectedExit()
                        + " eof=" + c.expectedEof()
                        + " size="), c.label() + ": " + error.getMessage());
                }
                var rejects = trace.rejects();
                assertEquals(1, rejects.size(), c.label() + ": " + rejects);
                var key = rejects.keySet().iterator().next();
                assertEquals(c.expectedCheck(), key.check(), c.label());
                assertEquals(c.expectedExit(), key.exitToken(), c.label());
                assertEquals(c.expectedEof(), key.jsonEof(), c.label());
                assertEquals("1B_256B", key.sizeBucket(), c.label());
                assertEquals(1, rejects.get(key), c.label());
            }
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 4})
    void totalChangedAtOffset600WithShowHitsFallsBackToGate1AndFailsOnlyIfGate1AlsoExhaustsRestarts(int sessions) {
        // 1a. Exhausting MAX_LAYER_RESTARTS (3 passes) on TOTAL_CHANGED at offset=600 on gate 3 falls back to gate 1 and completes!
        var cpGate3OnlyChanged = collector(sessions, true, command -> {
            if (!command.contains("show-access-rulebase")) return baseAnswer(command, false);
            int off = offset(command);
            boolean hits = command.endsWith(" show-hits true");
            int reportedTotal = (hits && off == 600) ? 751 : 750;
            return ok(rulebasePage(LAYER_UID, off, Math.min(off + 100, 750), reportedTotal, hits));
        });
        try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
            var snapshots = cpGate3OnlyChanged.collect(run, plainRequest, () -> true);
            assertEquals(1, snapshots.size());
            assertTrue(snapshots.get(0).failures().isEmpty(), () -> "failures=" + snapshots.get(0).failures());
            assertEquals(750, snapshots.get(0).ruleCount());
            assertTrue(snapshots.get(0).sections().stream().flatMap(s -> s.rules().stream()).allMatch(r -> r.hitCounts() == null));
            var key = new PolicyCollectionTrace.RulebaseReject("TOTAL_CHANGED", "0", false, "4K_64K");
            assertEquals(3, trace.rejects().get(key), () -> "rejects=" + trace.rejects());
        }

        // 1b. If TOTAL_CHANGED persists across all 3 gate-3 passes AND all 3 gate-1 fallback passes, unit fails on gate 1.
        var cpTotalChanged = collector(sessions, true, command -> {
            if (!command.contains("show-access-rulebase")) return baseAnswer(command, false);
            int off = offset(command);
            boolean hits = command.endsWith(" show-hits true");
            int reportedTotal = off == 600 ? 751 : 750;
            return ok(rulebasePage(LAYER_UID, off, Math.min(off + 100, 750), reportedTotal, hits));
        });
        try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
            var snapshots = cpTotalChanged.collect(run, plainRequest, () -> true);
            assertEquals(1, snapshots.size());
            var failures = snapshots.get(0).failures();
            assertEquals(1, failures.size());
            String reason = failures.get(0).reason();
            assertFalse(reason.contains("show-hits true"), "TOTAL_CHANGED on gate 3 must fall back to gate 1: " + reason);
            assertTrue(reason.contains("offset=600 limit=100 layerDomainType=domain"), reason);
            assertTrue(reason.contains("check=TOTAL_CHANGED exit=0 eof=false size=4K_64K target="), reason);
            assertTrue(reason.endsWith(": INVALID_OR_INCOMPLETE_RESPONSE"), reason);
            var key = new PolicyCollectionTrace.RulebaseReject("TOTAL_CHANGED", "0", false, "4K_64K");
            assertEquals(6, trace.rejects().get(key), () -> "rejects=" + trace.rejects());
        }

        // 2. A single TOTAL_CHANGED recovers via restart from offset=0, yet still leaves a telemetry count of 1.
        var changedOnce = new AtomicInteger();
        var cpRecovered = collector(sessions, true, command -> {
            if (!command.contains("show-access-rulebase")) return baseAnswer(command, false);
            int off = offset(command);
            int total = (off == 600 && changedOnce.getAndIncrement() == 0) ? 751 : 750;
            return ok(rulebasePage(LAYER_UID, off, Math.min(off + 100, 750), total, true));
        });
        try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
            var snapshots = cpRecovered.collect(run, plainRequest, () -> true);
            assertTrue(snapshots.get(0).failures().isEmpty(), () -> "failures=" + snapshots.get(0).failures());
            assertEquals(750, snapshots.get(0).ruleCount());
            var key = new PolicyCollectionTrace.RulebaseReject("TOTAL_CHANGED", "0", false, "4K_64K");
            assertEquals(1, trace.rejects().get(key));
        }

        // 3. Any non-TOTAL_CHANGED rejection on gate 3 (show-hits true) retries once and falls back to gate 1 (no show-hits).
        var cpFallback = collector(sessions, true, command -> {
            if (!command.contains("show-access-rulebase")) return baseAnswer(command, false);
            int off = offset(command);
            if (off == 600) {
                return new ExecResult.Completed("{\"code\":\"generic_internal_error\",\"message\":\"Timeout was reached\"}", 0);
            }
            return ok(rulebasePage(LAYER_UID, off, Math.min(off + 100, 750), 750, command.endsWith(" show-hits true")));
        });
        try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
            var snapshots = cpFallback.collect(run, plainRequest, () -> true);
            String reason = snapshots.get(0).failures().get(0).reason();
            assertFalse(reason.contains("show-hits true"), "non-TOTAL_CHANGED must fall back to gate 1: " + reason);
            assertTrue(reason.contains("offset=600 limit=100 layerDomainType=domain check=API_ERROR exit=0 eof=false size=1B_256B"), reason);
            assertTrue(reason.endsWith(": INVALID_OR_INCOMPLETE_RESPONSE"), reason);
            var key = new PolicyCollectionTrace.RulebaseReject("API_ERROR", "0", false, "1B_256B");
            assertEquals(4, trace.rejects().get(key));
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 4})
    void vendorDocSectionInlineDictionaryAndConcurrentShiftShapesBehaveDeterministically(int sessions) {
        // 1. Vendor-documented access-section + empty section (when to-offset counts leaf rules) + inline-layer UID + empty child layer omitting dictionary.
        String childUid = "00000000-0000-0000-0000-000000000399";
        String sectionedPage = """
            {
              "uid": "%s",
              "name": "%s",
              "from": 1,
              "to": 2,
              "total": 2,
              "rulebase": [
                {"uid": "sec-empty", "name": "Empty section", "type": "access-section", "from": 0, "to": 0, "rulebase": []},
                {
                  "uid": "sec-1",
                  "name": "Core rules",
                  "type": "access-section",
                  "from": 1,
                  "to": 2,
                  "rulebase": [
                    {
                      "uid": "rule-1",
                      "name": "RULE-SYNTHETIC-01",
                      "type": "access-rule",
                      "rule-number": 1,
                      "enabled": true,
                      "source": ["%s"],
                      "destination": ["%s"],
                      "service": ["%s"],
                      "action": "%s",
                      "track": {"type": "%s"},
                      "inline-layer": "%s",
                      "hits": {"level": "low", "value": 42, "percentage": "12%%",
                               "first-date": {"iso-8601": "2026-12-01T00:00+0000"},
                               "last-date": {"iso-8601": "2026-12-16T08:55+0000"}}
                    },
                    {
                      "uid": "rule-2",
                      "name": "RULE-SYNTHETIC-02",
                      "type": "access-rule",
                      "rule-number": 2,
                      "enabled": true,
                      "source": ["%s"],
                      "destination": ["%s"],
                      "service": ["%s"],
                      "action": "%s"
                    }
                  ]
                }
              ],
              "objects-dictionary": [%s, {"uid": "%s", "name": "OBJ-INLINE-01", "type": "access-layer"}]
            }
            """.formatted(LAYER_UID, LAYER_NAME, HOST_UID, ANY_UID, ANY_UID, ACCEPT_UID, TRACK_UID, childUid,
                ANY_UID, ANY_UID, ANY_UID, ACCEPT_UID, VENDOR_DICTIONARY, childUid);

        var cpValid = collector(sessions, true, command -> {
            if (!command.contains("show-access-rulebase")) return baseAnswer(command, false);
            if (command.contains("'" + childUid + "'")) return ok("{\"uid\":\"" + childUid + "\",\"name\":\"OBJ-INLINE-01\",\"total\":0,\"rulebase\":[]}");
            return ok(sectionedPage);
        });
        var validSnapshots = cpValid.collect(run, plainRequest, () -> true);
        assertTrue(validSnapshots.get(0).failures().isEmpty(), () -> "failures=" + validSnapshots.get(0).failures());
        assertEquals(2, validSnapshots.get(0).ruleCount());

        // 2. If a reply counts an empty access-section header in to-offset (to=3 with 2 leaf rules), NESTED_RULE_COUNT names it.
        String countedSectionHeader = sectionedPage.replace("\"to\": 2,\n  \"total\": 2,", "\"to\": 3,\n  \"total\": 3,");
        var cpNestedCount = collector(sessions, false, command -> command.contains("show-access-rulebase")
            ? ok(countedSectionHeader) : baseAnswer(command, false));
        try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
            var reason = cpNestedCount.collect(run, plainRequest, () -> true).get(0).failures().get(0).reason();
            assertTrue(reason.contains("check=NESTED_RULE_COUNT "), reason);
            assertTrue(trace.rejects().keySet().stream().anyMatch(r -> r.check().equals("NESTED_RULE_COUNT")));
        }

        // 3. Concurrent rule shift keeping total=200 unchanged (rule-99 shifted from page 0 into page 100) -> DUPLICATE_RULE_UID.
        var cpShift = collector(sessions, false, command -> {
            if (!command.contains("show-access-rulebase")) return baseAnswer(command, false);
            int off = offset(command);
            if (off == 0) return ok(rulebasePage(LAYER_UID, 0, 100, 200, false));
            return ok(rulebasePageWithFirstUid(LAYER_UID, 100, 200, 200, "rule-99"));
        });
        try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
            var reason = cpShift.collect(run, plainRequest, () -> true).get(0).failures().get(0).reason();
            assertTrue(reason.contains("offset=100 limit=100 layerDomainType=domain check=DUPLICATE_RULE_UID "), reason);
            assertTrue(trace.rejects().keySet().stream().anyMatch(r -> r.check().equals("DUPLICATE_RULE_UID")));
        }

        // 4. Layer UID mismatch and malformed inline-layer null value name LAYER_UID and INLINE_LAYER_UID.
        var cpWrongLayer = collector(sessions, false, command -> command.contains("show-access-rulebase")
            ? ok(rulebasePage("00000000-0000-0000-0000-000000000999", 0, 1, 1, false)) : baseAnswer(command, false));
        try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
            var reason = cpWrongLayer.collect(run, plainRequest, () -> true).get(0).failures().get(0).reason();
            assertTrue(reason.contains("check=LAYER_UID "), reason);
            assertTrue(trace.rejects().keySet().stream().anyMatch(r -> r.check().equals("LAYER_UID")));
        }

        String badInline = "{\"uid\":\"" + LAYER_UID + "\",\"name\":\"" + LAYER_NAME + "\",\"from\":1,\"to\":1,\"total\":1,"
            + "\"rulebase\":[{\"uid\":\"rule-1\",\"type\":\"access-rule\",\"inline-layer\":null}],\"objects-dictionary\":[]}";
        var cpBadInline = collector(sessions, false, command -> command.contains("show-access-rulebase")
            ? ok(badInline) : baseAnswer(command, false));
        try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
            var reason = cpBadInline.collect(run, plainRequest, () -> true).get(0).failures().get(0).reason();
            assertTrue(reason.contains("check=INLINE_LAYER_UID ") && reason.contains("size=NONE "), reason);
            assertTrue(trace.rejects().keySet().stream().anyMatch(r -> r.check().equals("INLINE_LAYER_UID")));
        }
    }

    @Test
    void shortIntermediatePageSucceedsInSerialButTriggersPageEndInParallel() {
        Function<String, ExecResult> shortAt100 = command -> {
            if (!command.contains("show-access-rulebase")) return baseAnswer(command, false);
            int off = offset(command);
            if (off == 100) return ok(rulebasePage(LAYER_UID, 100, 150, 250, false));
            return ok(rulebasePage(LAYER_UID, off, Math.min(off + 100, 250), 250, false));
        };

        // Serial collector advances offset=to (150) and reads 150..250 cleanly.
        var serialSnapshots = collector(1, false, shortAt100).collect(run, plainRequest, () -> true);
        assertTrue(serialSnapshots.get(0).failures().isEmpty());
        assertEquals(250, serialSnapshots.get(0).ruleCount());

        // Parallel collector enqueues gap [150, 200) with fixed limit 100; vendor reply to=250 > end=200 triggers PAGE_END.
        try (var trace = new PolicyCollectionTrace("run-1", (s, t) -> {})) {
            var parallelSnapshots = collector(4, false, shortAt100).collect(run, plainRequest, () -> true);
            String reason = parallelSnapshots.get(0).failures().get(0).reason();
            assertTrue(reason.contains("offset=150 limit=100 layerDomainType=domain check=PAGE_END exit=0 eof=false"), reason);
            assertTrue(reason.endsWith(": INVALID_OR_INCOMPLETE_RESPONSE"), reason);
            assertTrue(trace.rejects().keySet().stream().anyMatch(r -> r.check().equals("PAGE_END")));
        }
    }

    @Test
    void jobExecutorPersistsSanitizedRejectStepRowAndAnnotatedPartialSnapshotReasonWithoutRawText() throws Exception {
        var leases = mock(JobLeaseRepository.class);
        var attempts = mock(JobStepAttemptRepository.class);
        var runs = mock(DiscoveryRunRepository.class);

        var cp = collector(4, true, command -> {
            if (!command.contains("show-access-rulebase")) return baseAnswer(command, true);
            boolean hits = command.endsWith(" show-hits true");
            if (command.contains("'" + SIBLING_UID + "'")) return ok(rulebasePage(SIBLING_UID, 0, 10, 10, hits));
            int off = offset(command);
            int reportedTotal = off == 600 ? 751 : 750;
            return ok(rulebasePage(LAYER_UID, off, Math.min(off + 100, 750), reportedTotal, hits));
        });

        when(runs.findRun("run-1")).thenReturn(Optional.of(run));
        when(repository.request("job-1")).thenReturn(Optional.of(leasedRequest));
        when(repository.eligible("mds-1", "run-1")).thenReturn(true);
        when(repository.checkpoint(anyString(), anyLong(), any(), anyString())).thenReturn(true);
        when(repository.publishWithWarnings(anyString(), anyLong(), anyList(), anyString(), anyString())).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(leases.heartbeat(anyString(), anyLong(), any())).thenReturn(true);
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("attempt-1");
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), nullable(Long.class), isNull(), isNull()))
            .thenReturn(true);

        var executor = new PolicyCollectionJobExecutor(leases, attempts, runs, repository, cp, gates(true));
        JobOutcome outcome = executor.execute("job-1", 1L, "run-1");
        assertInstanceOf(JobOutcome.Completed.class, outcome);

        var reasonCaptor = ArgumentCaptor.forClass(String.class);
        verify(repository).publishWithWarnings(eq("job-1"), eq(1L), anyList(), anyString(), reasonCaptor.capture());
        String terminalReason = reasonCaptor.getValue();
        assertTrue(terminalReason.startsWith("PARTIAL_SNAPSHOT "), terminalReason);
        assertFalse(terminalReason.contains("show-hits true"), terminalReason);
        assertTrue(terminalReason.contains("offset=600 limit=100 layerDomainType=domain "
            + "check=TOTAL_CHANGED exit=0 eof=false size=4K_64K target="), terminalReason);
        assertTrue(terminalReason.endsWith(": INVALID_OR_INCOMPLETE_RESPONSE"), terminalReason);

        // UI unitFailureCodes contract row (step_index = -1) stays unchanged.
        verify(attempts).insertPreContact(eq("job-1"), eq(1L), eq(-1),
            eq("POLICY_PROGRESS_GAP_INVALID_OR_INCOMPLETE_RESPONSE"), eq("read"), eq(1));
        // Sanitized rejection telemetry row (step_index = -20_000) names check, exit, eof, size bucket, and count (3 gate-3 + 3 gate-1).
        verify(attempts).insertPreContact(eq("job-1"), eq(1L), eq(PolicyCollectionJobExecutor.REJECT_RECORD_STEP),
            eq("POLICY_CP_REJECT_TOTAL_CHANGED_EXIT_0_EOF_FALSE_SIZE_4K_64K_COUNT_6"), eq("read"), eq(1));

        // Masking & raw-evidence law: no domain, package, layer, rule, or IP string appears in persisted step names or terminal_reason.
        var stepNames = ArgumentCaptor.forClass(String.class);
        verify(attempts, atLeastOnce()).insertPreContact(anyString(), anyLong(), anyInt(), stepNames.capture(), anyString(), anyInt());
        for (String persisted : stepNames.getAllValues()) {
            assertNoSensitiveNames(persisted);
        }
        assertNoSensitiveNames(terminalReason);
        assertNotNull(json.readTree("{\"ok\":true}"));
    }

    private static void assertNoSensitiveNames(String text) {
        for (String forbidden : List.of(DOMAIN, PACKAGE_NAME, LAYER_NAME, SIBLING_NAME, "RULE-SYNTHETIC", "192.0.2.")) {
            assertFalse(text.contains(forbidden), "Leaked identifier '" + forbidden + "' in: " + text);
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

    private static ExecResult baseAnswer(String command, boolean withSiblingLayer) {
        if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
        if (command.contains("show-domains")) {
            return ok("{\"total\":1,\"objects\":[{\"uid\":\"" + DOMAIN_UID + "\",\"name\":\"" + DOMAIN + "\"}]}");
        }
        if (command.contains("show-last-published-session")) {
            return ok("{\"uid\":\"00000000-0000-0000-0000-000000000901\",\"publish-time\":{\"posix\":1765875600000}}");
        }
        if (command.contains("show-packages")) {
            String layers = "{\"uid\":\"" + LAYER_UID + "\",\"name\":\"" + LAYER_NAME + "\",\"domain\":{\"domain-type\":\"domain\"}}"
                + (withSiblingLayer ? ",{\"uid\":\"" + SIBLING_UID + "\",\"name\":\"" + SIBLING_NAME + "\",\"domain\":{\"domain-type\":\"domain\"}}" : "");
            return ok("{\"from\":1,\"to\":1,\"total\":1,\"packages\":[{\"uid\":\"" + PACKAGE_UID + "\",\"name\":\"" + PACKAGE_NAME + "\","
                + "\"access-layers\":[" + layers + "],\"installation-targets\":[\"target-01\"]}]}");
        }
        if (command.contains("show-nat-rulebase")) {
            return ok("{\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}");
        }
        throw new AssertionError("Unexpected command: " + command);
    }

    private static String rulebasePage(String layerUid, int offset, int to, int total, boolean withHits) {
        return rulebasePageInternal(layerUid, offset, to, total, withHits, null);
    }

    private static String rulebasePageWithFirstUid(String layerUid, int offset, int to, int total, String firstUid) {
        return rulebasePageInternal(layerUid, offset, to, total, false, firstUid);
    }

    private static String rulebasePageInternal(String layerUid, int offset, int to, int total, boolean withHits, String firstUid) {
        if (total == 0) {
            return "{\"uid\":\"" + layerUid + "\",\"name\":\"" + LAYER_NAME + "\",\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}";
        }
        List<String> rules = new ArrayList<>(Math.max(0, to - offset));
        for (int i = offset; i < to; i++) {
            String uid = (i == offset && firstUid != null) ? firstUid : "rule-" + i;
            String hits = withHits ? ",\"hits\":{\"level\":\"low\",\"value\":" + (i % 17) + "}" : "";
            rules.add("{\"uid\":\"" + uid + "\",\"name\":\"RULE-SYNTHETIC-" + i + "\",\"type\":\"access-rule\","
                + "\"rule-number\":" + (i + 1) + ",\"enabled\":true,\"source\":[\"" + ANY_UID + "\"],"
                + "\"destination\":[\"" + ANY_UID + "\"],\"service\":[\"" + ANY_UID + "\"],"
                + "\"action\":\"" + ACCEPT_UID + "\"" + hits + "}");
        }
        String body = "{\"uid\":\"" + layerUid + "\",\"name\":\"" + LAYER_NAME + "\",\"from\":" + (offset + 1)
            + ",\"to\":" + to + ",\"total\":" + total + ",\"rulebase\":[" + String.join(",", rules) + "],"
            + "\"objects-dictionary\":[" + VENDOR_DICTIONARY + "]}";
        assertTrue(body.getBytes(StandardCharsets.UTF_8).length > 4_096 || (to - offset) < 20);
        return body;
    }
}
