package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiFunction;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.FetchResult;
import com.securityexpert.nexus.ui2.jobs.transport.FetchSpec;
import com.securityexpert.nexus.ui2.jobs.transport.LineSink;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscript;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;

/**
 * The {@code cp_hitcount_retention_measurement} executor against a scripted interactive PTY shell channel: no socket, host or
 * device contact; synthetic names and addresses only (FW-TANGO-04, 192.0.2.x). It proves the domain setting is checked before any
 * session opens, that bare non-PTY {@code exec} is never called for {@code mgmt_cli}, that exactly the one approved literal is sent
 * once on {@link DeviceTransport#execInteractiveStreaming} inside {@link JobTranscriptScope#withoutRecording} with a 16 MiB sink
 * bound and no retry, that at most four attempts run (each further attempt only after readable non-OK prior attempts), and that nothing
 * but the projection is stored.
 */
class CpHitCountRetentionMeasurementJobExecutorTest {
    private static final String DOMAIN = "FW-TANGO-CMA-01";
    private static final String LITERAL = "mgmt_cli -r true -d '" + DOMAIN + "' -f json show-global-properties";
    private static final String ANSWER = "{\"uid\": \"CANARY-VALUE-02\", \"name\": \"FW-TANGO-04\", \"remote-access\": {\"a\": \"192.0.2.77\"},"
            + " \"hit-count\": {\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"6 months\"}}";

    static BiFunction<String, LineSink, StreamedInteractiveResult> deliver(StreamedInteractiveResult.Kind kind, String text) {
        return (command, sink) -> {
            long lines = 0;
            long bytes = 0;
            if (text != null && !text.isEmpty()) {
                for (String line : Arrays.asList(text.split("\n", -1))) {
                    try {
                        sink.line(line);
                    } catch (IOException aborted) {
                        return new StreamedInteractiveResult(StreamedInteractiveResult.Kind.SINK_ABORTED, lines, bytes, 0);
                    }
                    lines++;
                    bytes += line.getBytes(StandardCharsets.UTF_8).length + 1L;
                }
            }
            return new StreamedInteractiveResult(kind, lines, bytes, 0);
        };
    }

    static final class Channel implements DeviceTransport {
        final List<String> commands = new ArrayList<>();
        final List<Duration> timeouts = new ArrayList<>();
        final List<String> pagerMarkers = new ArrayList<>();
        final List<Boolean> transcriptSuppressed = new ArrayList<>();
        BiFunction<String, LineSink, StreamedInteractiveResult> answer = deliver(StreamedInteractiveResult.Kind.COMPLETED, ANSWER);
        boolean connectFails;
        int connects, disconnects;

        @Override public ConnectResult connect(ConnectionTarget target, ConnectSpec spec, Duration timeout) {
            connects++;
            transcriptSuppressed.add(JobTranscriptScope.current() == null);
            JobTranscriptScope.add("ssh", "connect", "CANARY-CONNECT " + target.host());
            return connectFails ? new ConnectResult.AuthenticationFailed("synthetic") : new ConnectResult.Authenticated(() -> "s1");
        }

        @Override public ExecResult exec(TransportSession session, ExecSpec spec, Duration timeout) {
            throw new AssertionError("management read used a bare non-PTY exec channel instead of interactive shell");
        }

        @Override public ExecResult execInteractive(TransportSession session, ExecSpec spec, Duration timeout) {
            throw new AssertionError("unbounded non-streaming execInteractive drops CLI_ERROR text");
        }

        @Override public StreamedInteractiveResult execInteractiveStreaming(TransportSession session, ExecSpec spec,
                Duration timeout, String pagerMarker, LineSink sink) {
            commands.add(spec.command());
            timeouts.add(timeout);
            pagerMarkers.add(pagerMarker);
            transcriptSuppressed.add(JobTranscriptScope.current() == null);
            JobTranscriptScope.add("ssh", "command", spec.command());
            StreamedInteractiveResult result = answer.apply(spec.command(), sink);
            JobTranscriptScope.add("ssh", "answer", "streamed CANARY-VALUE-02");
            return result;
        }

        @Override public FetchResult fetch(TransportSession session, FetchSpec spec, Duration timeout) { throw new AssertionError("fetch"); }
        @Override public XmlApiResult xmlApiCall(ApiTarget target, XmlApiSpec spec, Duration timeout) { throw new AssertionError("xml"); }

        @Override public void disconnect(TransportSession session) {
            disconnects++;
            transcriptSuppressed.add(JobTranscriptScope.current() == null);
            JobTranscriptScope.add("ssh", "disconnect", "CANARY-DISCONNECT");
        }
    }

    static final class Measurements implements SystemLogMeasurementRepository {
        final List<String[]> rows = new ArrayList<>();
        /** Summaries of projections already recorded, newest first. */
        final List<String> existing = new ArrayList<>();
        int lastLimit;

        @Override public boolean record(String jobId, long epoch, String deviceId, String vendor, String source, String summary) {
            rows.add(new String[] {vendor, source, summary});
            return true;
        }

        @Override public List<Measurement> list(Optional<String> d, Optional<String> v, Optional<String> s, int limit) {
            lastLimit = limit;
            List<Measurement> out = new ArrayList<>();
            for (int i = 0; i < existing.size() && i < limit; i++) {
                out.add(new Measurement("m" + i, "device-1", "check_point", CpHitCountRetentionMeasurement.SOURCE, Instant.now(),
                        existing.get(i), "job-" + i));
            }
            return out;
        }
    }

    static final class Harness {
        final JobLeaseRepository leases = mock(JobLeaseRepository.class);
        final JobStepAttemptRepository attempts = mock(JobStepAttemptRepository.class);
        final DeviceRepository devices = mock(DeviceRepository.class);
        final Channel channel = new Channel();
        final Measurements measurements = new Measurements();
        final List<String> ledgered = new ArrayList<>();
        final List<String> outcomes = new ArrayList<>();
        List<GateRow> rows = GateRegistryFixtureLoader.loadFromStream(CpHitCountRetentionMeasurementJobExecutorTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml")).stream().toList();
        String finalState, finalReason;
        boolean priorAttempt;

        Harness() { this("check_point", "management_server"); }

        Harness(String vendor, String role) {
            when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", role, vendor, "manual",
                    Instant.now(), false, DeviceEnrollmentState.ENROLLED, false, "credential-ref")));
            when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                    new EndpointRecord("endpoint-1", "device-1", "ssh_exec", "192.0.2.1", Instant.now())));
            when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
            when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString(), any())).thenAnswer(call -> {
                if (call.getArgument(2) == JobState.EXECUTING) { finalState = call.getArgument(3).toString(); finalReason = call.getArgument(6); }
                else if (call.getArgument(3) == JobState.REJECTED) { finalState = "REJECTED"; finalReason = call.getArgument(6); }
                return true;
            });
            when(attempts.findByJobAndStep(anyString(), anyInt())).thenAnswer(call -> priorAttempt
                    ? java.util.Collections.singletonList(null) : List.of());
            when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt()))
                    .thenAnswer(call -> { ledgered.add(call.getArgument(3)); return "attempt-1"; });
            when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
            when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any())).thenAnswer(call -> {
                outcomes.add(call.getArgument(2) + ":" + call.getArgument(3));
                return true;
            });
        }

        void run(String domainSetting) {
            GateRegistryPort gates = key -> rows.stream().filter(r -> r.key().equals(key)).toList();
            AtomicLong clock = new AtomicLong();
            new CpHitCountRetentionMeasurementJobExecutor(leases, attempts, devices, channel, gates, measurements,
                    new CpHitCountRetentionMeasurement.Settings(domainSetting), () -> clock.addAndGet(3_000_000L))
                    .execute("job-1", 1, "device-1", "192.0.2.1", 22, "credential-ref");
        }
    }

    @Test
    void withoutTheSettingNothingIsContacted() {
        for (String off : new String[] {null, "", "  ", "not a domain id"}) {
            Harness h = new Harness();
            h.run(off);
            assertEquals(0, h.channel.connects, String.valueOf(off));
            assertTrue(h.channel.commands.isEmpty());
            assertEquals("REJECTED", h.finalState);
            assertEquals(off != null && off.contains(" ") && !off.isBlank() ? "CP_RETENTION_MEASUREMENT_SETTING_INVALID"
                    : "CP_RETENTION_MEASUREMENT_NOT_ALLOWED", h.finalReason);
            assertTrue(h.measurements.rows.isEmpty());
        }
    }

    @Test
    void aUuidShapedSettingIsInvalidAndNothingIsContacted() {
        for (String uid : new String[] {"00000000-0000-4000-8000-0000000000d1", "00000000-0000-4000-8000-0000000000D1"}) {
            Harness h = new Harness();
            h.run(uid);
            assertEquals(0, h.channel.connects, uid);
            assertTrue(h.channel.commands.isEmpty());
            assertTrue(h.measurements.rows.isEmpty());
            assertEquals("REJECTED", h.finalState);
            assertEquals("CP_RETENTION_MEASUREMENT_SETTING_INVALID", h.finalReason);
        }
    }

    @Test
    void anEnabledSettingSendsExactlyTheOneApprovedLiteralOnceOnInteractiveShellAndStoresOnlyTheProjection() {
        Harness h = new Harness();
        h.run(DOMAIN);
        assertEquals(List.of(LITERAL), h.channel.commands);
        assertEquals(Arrays.asList((String) null), h.channel.pagerMarkers);
        assertEquals(List.of(Duration.ofSeconds(30)), h.channel.timeouts);
        assertEquals(List.of(true, true, true), h.channel.transcriptSuppressed);
        assertEquals(List.of(CpHitCountRetentionMeasurement.GATE_ID), h.ledgered);
        assertEquals(List.of("MATCHED:null"), h.outcomes);
        assertEquals(1, h.channel.connects);
        assertEquals(1, h.channel.disconnects);
        assertEquals("COMPLETED", h.finalState);
        assertEquals(1, h.measurements.rows.size());
        String[] row = h.measurements.rows.get(0);
        assertEquals("check_point", row[0]);
        assertEquals(CpHitCountRetentionMeasurement.SOURCE, row[1]);
        for (String canary : List.of("CANARY-VALUE-02", "FW-TANGO-04", "192.0.2.77", DOMAIN)) {
            assertFalse(row[2].contains(canary), "the stored projection holds no value: " + canary);
        }
        assertTrue(row[2].contains("\"retentionBucket\":\"SIX_MONTHS\""), row[2]);
        assertTrue(row[2].contains("\"enableHitCount\":\"TRUE\""), row[2]);
    }

    @Test
    void activeJobTranscriptReceivesNothingFromConnectCommandAnswerOrDisconnect() throws Exception {
        Harness h = new Harness();
        JobTranscript transcript = new JobTranscript();
        try (JobTranscriptScope ignored = JobTranscriptScope.open(transcript)) {
            h.run(DOMAIN);
            assertSame(transcript, JobTranscriptScope.current(), "outer transcript scope restored");
        }
        assertEquals(List.of(true, true, true), h.channel.transcriptSuppressed);
        assertEquals(0, transcript.size());
        ByteArrayOutputStream dumped = new ByteArrayOutputStream();
        transcript.writeTo(dumped);
        assertEquals(0, dumped.size());
    }

    @Test
    void anAnswerOverTheSixteenMegabyteBoundAbortsTheStreamAndRecordsTransportErrorWithoutText() {
        Harness h = new Harness();
        String line = "CANARY-VALUE-02 " + "x".repeat(65_500);
        AtomicInteger delivered = new AtomicInteger();
        AtomicInteger aborted = new AtomicInteger();
        h.channel.answer = (command, sink) -> {
            long bytes = 0;
            for (int i = 0; i < 400; i++) {
                try {
                    sink.line(line);
                    delivered.incrementAndGet();
                    bytes += line.length() + 1L;
                } catch (IOException overBound) {
                    aborted.incrementAndGet();
                    return new StreamedInteractiveResult(StreamedInteractiveResult.Kind.SINK_ABORTED, i, bytes, 0);
                }
            }
            return new StreamedInteractiveResult(StreamedInteractiveResult.Kind.COMPLETED, 400, bytes, 0);
        };
        h.run(DOMAIN);
        assertEquals(1, aborted.get(), "sink aborted once MAX_BYTES was exceeded");
        assertTrue(delivered.get() < 300, "stream stopped immediately at the 16 MiB bound");
        assertEquals("COMPLETED", h.finalState);
        assertEquals(List.of("EXPECTATION_UNMET:TRANSPORT_ERROR"), h.outcomes);
        String row = h.measurements.rows.get(0)[2];
        assertTrue(row.contains("\"outcome\":\"TRANSPORT_ERROR\""), row);
        assertTrue(row.contains("\"answerForm\":\"NOT_READ\""), row);
        assertTrue(row.contains("\"sizeBucket\":\">=256KiB\""), row);
        assertFalse(row.contains("CANARY"), row);
    }

    @Test
    void ptyMergedShellOrClishRefusalAndValidJsonWithRefusalWordsProjectAccurately() {
        Harness shellMissingEnv = new Harness();
        shellMissingEnv.channel.answer = deliver(StreamedInteractiveResult.Kind.CLI_ERROR,
                "-bash: mgmt_cli: command not found CANARY-VALUE-02");
        shellMissingEnv.run(DOMAIN);
        String missingRow = shellMissingEnv.measurements.rows.get(0)[2];
        assertTrue(missingRow.contains("\"outcome\":\"UNSUPPORTED_COMMAND\""), missingRow);
        assertTrue(missingRow.contains("\"answerForm\":\"NOT_JSON\""), missingRow);
        assertTrue(missingRow.contains("\"exitStatusClass\":\"ONE\""), missingRow);
        assertTrue(missingRow.contains("\"textClass\":\"NOT_FOUND\""), missingRow);
        assertFalse(missingRow.contains("CANARY"), missingRow);

        Harness clishRefusal = new Harness();
        clishRefusal.channel.answer = deliver(StreamedInteractiveResult.Kind.CLI_ERROR,
                "CLINFR0329  Invalid command:'mgmt_cli -r true -d " + DOMAIN + "' FW-TANGO-04.");
        clishRefusal.run(DOMAIN);
        String clishRow = clishRefusal.measurements.rows.get(0)[2];
        assertTrue(clishRow.contains("\"outcome\":\"UNSUPPORTED_COMMAND\""), clishRow);
        assertTrue(clishRow.contains("\"answerForm\":\"NOT_JSON\""), clishRow);
        assertTrue(clishRow.contains("\"exitStatusClass\":\"ONE\""), clishRow);
        assertTrue(clishRow.contains("\"textClass\":\"SYNTAX\""), clishRow);
        for (String canary : List.of(DOMAIN, "FW-TANGO-04", "CLINFR0329")) {
            assertFalse(clishRow.contains(canary), clishRow);
        }

        Harness validJsonWithRefusalWord = new Harness();
        validJsonWithRefusalWord.channel.answer = deliver(StreamedInteractiveResult.Kind.CLI_ERROR,
                "{\"comments\": \"permission denied banner CANARY-VALUE-02\", \"hit-count\": {\"enable-hit-count\": true,"
                        + " \"keep-hit-count-data-up-to\": \"1 year\"}}");
        validJsonWithRefusalWord.run(DOMAIN);
        String okRow = validJsonWithRefusalWord.measurements.rows.get(0)[2];
        assertTrue(okRow.contains("\"status\":\"MEASURED\""), okRow);
        assertTrue(okRow.contains("\"outcome\":\"OK\""), okRow);
        assertTrue(okRow.contains("\"retentionBucket\":\"ONE_YEAR\""), okRow);
        assertFalse(okRow.contains("CANARY"), okRow);
    }

    @Test
    void aSecondMeasurementAfterAnOkFirstIsRefusedBeforeAnySessionOpens() {
        for (String terminal : List.of("{\"status\":\"MEASURED\",\"outcome\":\"OK\"}", "{}", "not json", "{\"outcome\":\"SOMETHING_ELSE\"}",
                "{\"outcome\":7}")) {
            for (List<String> prior : List.of(
                    List.of(terminal),
                    List.of("{\"outcome\":\"VENDOR_ERROR\"}", terminal),
                    List.of(terminal, "{\"outcome\":\"VENDOR_ERROR\"}"))) {
                Harness h = new Harness();
                h.measurements.existing.addAll(prior);
                h.run(DOMAIN);
                assertEquals(0, h.channel.connects, prior.toString());
                assertEquals("REJECTED", h.finalState);
                assertEquals("CP_RETENTION_MEASUREMENT_ALREADY_RECORDED", h.finalReason,
                        "any OK or unreadable recorded attempt is final: " + prior);
            }
        }
    }

    @Test
    void oneMoreAttemptIsAllowedAfterANonOkFirstAndRecordsItsOwnProjection() {
        Harness h = new Harness();
        h.measurements.existing.add("{\"status\":\"UNKNOWN\",\"outcome\":\"VENDOR_ERROR\",\"elapsedMs\":168,\"sizeBucket\":\"<4KiB\"}");
        h.run(DOMAIN);
        assertEquals(CpHitCountRetentionMeasurement.MAX_ATTEMPTS, h.measurements.lastLimit);
        assertEquals(List.of(LITERAL), h.channel.commands, "the same literal, once, no retry");
        assertEquals("COMPLETED", h.finalState);
        assertEquals(1, h.measurements.rows.size());
        assertTrue(h.measurements.rows.get(0)[2].contains("\"outcome\":\"OK\""));
    }

    @Test
    void aThirdAttemptIsAllowedAfterTwoNonOkAttemptsAndRecordsItsOwnProjection() {
        Harness h = new Harness();
        h.measurements.existing.add("{\"status\":\"UNKNOWN\",\"outcome\":\"VENDOR_ERROR\",\"elapsedMs\":159,\"sizeBucket\":\"<4KiB\","
                + "\"failureShape\":{\"answerForm\":\"EMPTY\",\"exitStatusClass\":\"ZERO\",\"lineCountBucket\":\"0\"}}");
        h.measurements.existing.add("{\"status\":\"UNKNOWN\",\"outcome\":\"VENDOR_ERROR\",\"elapsedMs\":168,\"sizeBucket\":\"<4KiB\"}");
        h.run(DOMAIN);
        assertEquals(4, CpHitCountRetentionMeasurement.MAX_ATTEMPTS);
        assertEquals(CpHitCountRetentionMeasurement.MAX_ATTEMPTS, h.measurements.lastLimit);
        assertEquals(1, h.channel.connects);
        assertEquals(List.of(LITERAL), h.channel.commands, "the same literal, once, no retry");
        assertEquals("COMPLETED", h.finalState);
        assertEquals("CP_RETENTION_MEASUREMENT_RECORDED", h.finalReason);
        assertEquals(1, h.measurements.rows.size());
        assertTrue(h.measurements.rows.get(0)[2].contains("\"outcome\":\"OK\""));
    }

    @Test
    void aFourthAttemptIsAllowedAfterThreeNonOkAttemptsAndRecordsItsOwnProjection() {
        Harness h = new Harness();
        for (int i = 0; i < 3; i++) h.measurements.existing.add("{\"outcome\":\"VENDOR_ERROR\"}");
        h.run(DOMAIN);
        assertEquals(4, CpHitCountRetentionMeasurement.MAX_ATTEMPTS);
        assertEquals(CpHitCountRetentionMeasurement.MAX_ATTEMPTS, h.measurements.lastLimit);
        assertEquals(1, h.channel.connects);
        assertEquals(List.of(LITERAL), h.channel.commands, "the same literal, once, no retry");
        assertEquals("COMPLETED", h.finalState);
        assertEquals(1, h.measurements.rows.size());
    }

    @Test
    void aFifthAttemptIsNeverAllowed() {
        for (String latest : List.of("{\"outcome\":\"VENDOR_ERROR\"}", "{\"status\":\"MEASURED\",\"outcome\":\"OK\"}")) {
            Harness h = new Harness();
            h.measurements.existing.add(latest);
            h.measurements.existing.add("{\"outcome\":\"VENDOR_ERROR\"}");
            h.measurements.existing.add("{\"outcome\":\"VENDOR_ERROR\"}");
            h.measurements.existing.add("{\"outcome\":\"VENDOR_ERROR\"}");
            h.run(DOMAIN);
            assertEquals(0, h.channel.connects);
            assertTrue(h.channel.commands.isEmpty());
            assertTrue(h.measurements.rows.isEmpty());
            assertEquals("REJECTED", h.finalState);
            assertEquals("CP_RETENTION_MEASUREMENT_ATTEMPTS_USED", h.finalReason);
        }
    }

    @Test
    void aSecondAttemptThatIsRefusedAgainStoresTheMaskedFailureShapeOnly() {
        Harness h = new Harness();
        h.measurements.existing.add("{\"outcome\":\"VENDOR_ERROR\"}");
        h.channel.answer = deliver(StreamedInteractiveResult.Kind.CLI_ERROR,
                "{\"code\": \"generic_err_invalid_parameter\", \"message\": "
                        + "\"Domain " + DOMAIN + " of FW-TANGO-04 at 192.0.2.77 CANARY-VALUE-02 was not found\"}");
        h.run(DOMAIN);
        String row = h.measurements.rows.get(0)[2];
        assertTrue(row.contains("\"code\":\"generic_err_invalid_parameter\""), row);
        assertTrue(row.contains("\"messageClass\":\"DOMAIN\""), row);
        assertTrue(row.contains("\"exitStatusClass\":\"ONE\""), row);
        for (String canary : List.of("CANARY-VALUE-02", "FW-TANGO-04", "192.0.2.77", DOMAIN, "not found")) {
            assertFalse(row.contains(canary), "the stored failure shape holds no message text: " + canary);
        }
    }

    @Test
    void aGateThatIsNotTheMeasurementOnlyRowRefusesBeforeAnySessionOpens() {
        Harness h = new Harness();
        h.rows = List.of();
        h.run(DOMAIN);
        assertEquals(0, h.channel.connects);
        assertEquals("CP_RETENTION_MEASUREMENT_GATE_NOT_KNOWN", h.finalReason);
    }

    @Test
    void onlyAnEnrolledCheckPointManagementServerIsATarget() {
        for (Harness h : new Harness[] {new Harness("check_point", "gateway"), new Harness("palo_alto", "management_server"),
                new Harness("cisco_nxos", "management_server")}) {
            h.run(DOMAIN);
            assertEquals(0, h.channel.connects);
            assertEquals("CP_RETENTION_MEASUREMENT_UNAVAILABLE", h.finalReason);
        }
    }

    @Test
    void aFailedConnectionSendsNothingAndDoesNotUseUpTheMeasurement() {
        Harness h = new Harness();
        h.channel.connectFails = true;
        h.run(DOMAIN);
        assertTrue(h.channel.commands.isEmpty());
        assertTrue(h.measurements.rows.isEmpty());
        assertEquals("FAILED", h.finalState);
        assertEquals("CONNECTION_FAILED", h.finalReason);
    }

    @Test
    void aTimeoutIsRecordedAsItsOutcomeAndIsNeverRetried() {
        Harness h = new Harness();
        h.channel.answer = (command, sink) -> new StreamedInteractiveResult(StreamedInteractiveResult.Kind.TIMED_OUT, 0, 0, 0);
        h.run(DOMAIN);
        assertEquals(1, h.channel.commands.size(), "no retry");
        assertEquals(1, h.measurements.rows.size());
        assertTrue(h.measurements.rows.get(0)[2].contains("\"outcome\":\"TIMEOUT\""));
        assertEquals(List.of("EXPECTATION_UNMET:TIMEOUT"), h.outcomes);
        assertEquals("COMPLETED", h.finalState);
    }

    @Test
    void aChannelFailureIsATransportErrorAndAnUnsupportedCommandIsRecordedAsSuch() {
        Harness h = new Harness();
        h.channel.answer = (command, sink) -> new StreamedInteractiveResult(StreamedInteractiveResult.Kind.SESSION_LOST, 0, 0, 0);
        h.run(DOMAIN);
        assertTrue(h.measurements.rows.get(0)[2].contains("\"outcome\":\"TRANSPORT_ERROR\""));
        assertFalse(h.measurements.rows.get(0)[2].contains("CANARY"));
        Harness unsupported = new Harness();
        unsupported.channel.answer = deliver(StreamedInteractiveResult.Kind.CLI_ERROR, "Unrecognized command CANARY-VALUE-02");
        unsupported.run(DOMAIN);
        assertTrue(unsupported.measurements.rows.get(0)[2].contains("\"outcome\":\"UNSUPPORTED_COMMAND\""));
        assertFalse(unsupported.measurements.rows.get(0)[2].contains("CANARY"));
    }

    @Test
    void aPriorAttemptIsNeverReplayed() {
        Harness h = new Harness();
        h.priorAttempt = true;
        h.run(DOMAIN);
        assertTrue(h.channel.commands.isEmpty());
        assertEquals("OUTCOME_UNKNOWN", h.finalState);
        assertEquals("PRIOR_ATTEMPT_NOT_REPLAYED", h.finalReason);
    }
}
