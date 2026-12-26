package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.Row;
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
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The {@code nexus_command_measurement} executor against a scripted NX-OS shell: no socket, host or device contact; synthetic
 * names and addresses only (FW-TANGO-04, 192.0.2.x, 198.51.100.x). It proves the per-row setting is checked before any session
 * opens, that only the enabled literals are sent, once each, in the approved order, with the pager answered in session and no
 * terminal setting, that a timeout or refusal ends only its row, and that nothing but the projection is stored.
 */
class NexusCommandMeasurementJobExecutorTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final List<String> RAW = List.of("FW-TANGO-04", "192.0.2.", "198.51.100.", "CANARY");

    /** One scripted answer: lines streamed to the sink, how the shell ended the command, the pager prompts answered. */
    record Answer(Kind kind, List<String> lines, int pages) {
        static Answer ok(String text, int pages) { return new Answer(Kind.COMPLETED, List.of(text.split("\n", -1)), pages); }
    }

    static final class Shell implements DeviceTransport {
        final List<String> commands = new ArrayList<>();
        final List<String> markers = new ArrayList<>();
        final List<Duration> timeouts = new ArrayList<>();
        Function<String, Answer> answer = command -> Answer.ok("{}", 0);
        boolean connectFails;
        ConnectResult refusal = new ConnectResult.AuthenticationFailed("synthetic");
        int connects, disconnects;

        @Override public ConnectResult connect(ConnectionTarget target, ConnectSpec spec, Duration timeout) {
            connects++;
            return connectFails ? refusal : new ConnectResult.Authenticated(() -> "s1");
        }

        @Override public StreamedInteractiveResult execInteractiveStreaming(TransportSession session, ExecSpec spec,
                Duration timeout, String pagerMarker, LineSink sink) {
            commands.add(spec.command());
            markers.add(pagerMarker);
            timeouts.add(timeout);
            Answer scripted = answer.apply(spec.command());
            long bytes = 0;
            for (String line : scripted.lines()) {
                try {
                    sink.line(line);
                } catch (IOException refused) {
                    return new StreamedInteractiveResult(Kind.SINK_ABORTED, 0, bytes, scripted.pages());
                }
                bytes += line.length() + 1;
            }
            return new StreamedInteractiveResult(scripted.kind(), scripted.lines().size(), bytes, scripted.pages());
        }

        @Override public ExecResult exec(TransportSession session, ExecSpec spec, Duration timeout) {
            throw new AssertionError("only the persistent interactive shell is used");
        }

        @Override public ExecResult execInteractive(TransportSession session, ExecSpec spec, Duration timeout) {
            throw new AssertionError("the streaming form keeps the answer out of the transcript");
        }

        @Override public FetchResult fetch(TransportSession session, FetchSpec spec, Duration timeout) { throw new AssertionError("fetch"); }
        @Override public XmlApiResult xmlApiCall(ApiTarget target, XmlApiSpec spec, Duration timeout) { throw new AssertionError("xml"); }
        @Override public void disconnect(TransportSession session) { disconnects++; }
    }

    static final class Measurements implements SystemLogMeasurementRepository {
        final List<String[]> rows = new ArrayList<>();

        @Override public boolean record(String jobId, long epoch, String deviceId, String vendor, String source, String summary) {
            rows.add(new String[] {vendor, source, summary});
            return true;
        }

        @Override public List<Measurement> list(Optional<String> d, Optional<String> v, Optional<String> s, int limit) {
            return List.of();
        }
    }

    static final class Harness {
        final JobLeaseRepository leases = mock(JobLeaseRepository.class);
        final JobStepAttemptRepository attempts = mock(JobStepAttemptRepository.class);
        final DeviceRepository devices = mock(DeviceRepository.class);
        final Shell shell = new Shell();
        final Measurements measurements = new Measurements();
        final List<String> ledgered = new ArrayList<>();
        final List<String> outcomes = new ArrayList<>();
        List<GateRow> rows = fixture();
        String finalState, finalReason;
        boolean priorAttempt;

        Harness() { this("cisco_nxos", DeviceEnrollmentState.ENROLLED); }

        Harness(String vendor, DeviceEnrollmentState state) {
            when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", vendor, "manual",
                    Instant.now(), false, state, false, "credential-ref")));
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
            AtomicInteger ids = new AtomicInteger();
            when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt()))
                    .thenAnswer(call -> { ledgered.add(call.getArgument(3)); return "attempt-" + ids.incrementAndGet(); });
            when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
            when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any())).thenAnswer(call -> {
                outcomes.add(call.getArgument(2) + ":" + call.getArgument(3));
                return true;
            });
        }

        void run(String allowed) { run(allowed, null); }

        void run(String allowed, String identity) {
            GateRegistryPort gates = key -> rows.stream().filter(r -> r.key().equals(key)).toList();
            AtomicLong clock = new AtomicLong();
            new NexusCommandMeasurementJobExecutor(leases, attempts, devices, shell, gates, measurements,
                    new NexusCommandMeasurement.Settings(allowed, identity), () -> clock.addAndGet(3_000_000L))
                    .execute("job-1", 1, "device-1", "192.0.2.1", 22, "credential-ref");
        }

        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> projections() throws Exception {
            Map<String, Map<String, Object>> bySource = new HashMap<>();
            for (String[] row : measurements.rows) {
                assertEquals("cisco_nxos", row[0]);
                for (String raw : RAW) assertFalse(row[2].contains(raw), "the stored projection holds no value: " + raw);
                Map<String, Object> projection = JSON.readValue(row[2], Map.class);
                for (String key : List.of("entry", "logs", "lines", "messages", "opaque", "raw"))
                    assertFalse(projection.containsKey(key), "V151 refuses the raw-body key " + key);
                bySource.put(row[1], projection);
            }
            return bySource;
        }
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(NexusCommandMeasurementJobExecutorTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml")).stream().toList();
    }

    private static final String FEATURE = "{\n  \"TABLE_cfcFeatureCtrlTable\": {\n    \"ROW_cfcFeatureCtrlTable\": [\n"
            + "      {\"cfcFeatureCtrlName2\": \"hsrp_engine\", \"cfcFeatureCtrlOpStatus2\": \"enabled\"},\n"
            + "      {\"cfcFeatureCtrlName2\": \"vpc\", \"cfcFeatureCtrlOpStatus2\": \"enabled\"}\n    ]\n  }\n}";
    private static final String VERSION = "{\"host_name\": \"FW-TANGO-04\", \"proc_board_id\": \"CANARYBOARD01\", "
            + "\"kickstart_ver_str\": \"9.3(99) synthetic\"}";
    private static final String HSRP = "Vlan10  10  110 P Active  local  198.51.100.2  192.0.2.1";

    // ------------------------------------------------------------------ the setting, before any session

    @Test
    void theSettingOffRefusesBeforeTheSessionOpens() {
        for (String off : new String[] {null, "", "  "}) {
            var h = new Harness();
            h.run(off);
            assertEquals("REJECTED", h.finalState);
            assertEquals("NEXUS_MEASUREMENT_NOT_ALLOWED", h.finalReason);
            assertEquals(0, h.shell.connects, "no session is opened");
            assertEquals(List.of(), h.shell.commands);
            assertEquals(List.of(), h.measurements.rows);
        }
        var h = new Harness();
        h.run("N1,terminal length 0");
        assertEquals("REJECTED", h.finalState);
        assertEquals("NEXUS_MEASUREMENT_SETTING_INVALID", h.finalReason, "an unknown token refuses the whole setting");
        assertEquals(0, h.shell.connects);
    }

    @Test
    void aMissingOrNonMeasurementGateRefusesBeforeTheSessionOpens() {
        var h = new Harness();
        h.rows = h.rows.stream().filter(r -> !r.gateId().equals(Row.N1.gateId())).toList();
        h.run("N10,N1");
        assertEquals("REJECTED", h.finalState);
        assertEquals("NEXUS_MEASUREMENT_GATE_NOT_KNOWN", h.finalReason);
        assertEquals(0, h.shell.connects);
    }

    @Test
    void onlyAnEnrolledOrDraftNexusThatIsNotDisabledIsMeasured() {
        var disabled = new Harness("cisco_nxos", DeviceEnrollmentState.DRAFT);
        when(disabled.devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", "cisco_nxos",
                "manual", Instant.now(), false, DeviceEnrollmentState.DRAFT, true, "credential-ref")));
        for (var target : List.of(disabled, new Harness("cisco_nxos", DeviceEnrollmentState.UNREACHABLE),
                new Harness("cisco_asa", DeviceEnrollmentState.DRAFT), new Harness("cisco_asa",
                DeviceEnrollmentState.ENROLLED))) {
            target.run("N10");
            assertEquals("REJECTED", target.finalState);
            assertEquals("NEXUS_MEASUREMENT_UNAVAILABLE", target.finalReason);
            assertEquals(0, target.shell.connects);
        }
    }

    /** PO 2026-12-23: a topology source stays DRAFT (it has no confirm job); its own measurement runs. */
    @Test
    void aDraftNexusIsMeasuredAndStaysAsItWas() {
        var h = new Harness("cisco_nxos", DeviceEnrollmentState.DRAFT);
        h.run("N10");
        assertEquals("COMPLETED", h.finalState);
        assertEquals("NEXUS_MEASUREMENT_RECORDED", h.finalReason);
        assertEquals(List.of(Row.N10.literal()), h.shell.commands);
        assertEquals(1, h.measurements.rows.size());
        verify(h.devices, atLeastOnce()).find("device-1");
        verify(h.devices, atLeastOnce()).findEndpointByDeviceId("device-1");
        verifyNoMoreInteractions(h.devices); // the device row is only read: never enrolled, no identity written
    }

    // ------------------------------------------------------------------ the session

    @Test
    void theEnabledRowsAreSentOnceEachInTheApprovedOrderWithThePagerAnsweredInSession() throws Exception {
        var h = new Harness();
        h.shell.answer = command -> command.equals(Row.N10.literal()) ? Answer.ok(FEATURE, 0)
                : command.equals(Row.N1.literal()) ? Answer.ok(VERSION, 0)
                : Answer.ok(HSRP + "\n" + HSRP, 3);
        h.run("N7,N1,N10", "device-1:N1:" + NexusMeasurementProjection.sha256("CANARYBOARD01"));
        assertEquals(List.of(Row.N10.literal(), Row.N1.literal(), Row.N7.literal()), h.shell.commands,
                "the approved order (N10, N1, ..., N7), each literal exactly once, nothing else");
        assertEquals(List.of("--More--", "--More--", "--More--"), h.shell.markers, "the shell answers the NX-OS pager");
        assertEquals(List.of(Duration.ofSeconds(30), Duration.ofSeconds(30), Duration.ofSeconds(30)), h.shell.timeouts);
        for (String command : h.shell.commands) {
            assertTrue(NexusCommandMeasurement.rowForLiteral(command).isPresent(), command);
            assertFalse(command.contains("terminal"), "no terminal setting is changed");
        }
        assertEquals(List.of(Row.N10.gateId(), Row.N1.gateId(), Row.N7.gateId()), h.ledgered, "every send is ledgered first");
        assertEquals(1, h.shell.connects, "one session per device per job");
        assertEquals(1, h.shell.disconnects);
        assertEquals("COMPLETED", h.finalState);
        assertEquals("NEXUS_MEASUREMENT_RECORDED", h.finalReason);

        var projections = h.projections();
        assertEquals(3, projections.size());
        Map<String, Object> n7 = projections.get(Row.N7.source());
        assertEquals("OK", n7.get("outcome"));
        assertEquals(3, n7.get("pagerPrompts"));
        assertEquals(2, n7.get("lineCount"));
        assertEquals(3, ((Number) n7.get("elapsedMs")).intValue(), "elapsed from the job's clock");
        Map<String, Object> n1 = projections.get(Row.N1.source());
        assertEquals("MATCH", n1.get("identity"));
        assertEquals("MEASURED", n1.get("rowState"));
        assertEquals("OK", projections.get(Row.N10.source()).get("outcome"));
    }

    @Test
    void aTimeoutOrARefusalEndsOnlyItsRowAndNothingIsRetried() throws Exception {
        var h = new Harness();
        h.shell.answer = command -> command.equals(Row.N10.literal()) ? new Answer(Kind.TIMED_OUT, List.of("{\"TABLE_cfc"), 1)
                : command.equals(Row.N3.literal()) ? new Answer(Kind.CLI_ERROR, List.of("% Invalid command at '^' marker."), 0)
                : command.equals(Row.N4.literal()) ? Answer.ok("VRF-Name  VRF-ID  State  Reason", 0)
                : Answer.ok(VERSION, 0);
        h.run("N10,N1,N3,N4");
        assertEquals(List.of(Row.N10.literal(), Row.N1.literal(), Row.N3.literal(), Row.N4.literal()), h.shell.commands,
                "each literal once, the session continues after a timeout and a refusal");
        assertEquals(4, h.ledgered.size(), "one attempt per row, never a second");
        assertEquals(List.of("EXPECTATION_UNMET:TIMEOUT", "MATCHED:null", "EXPECTATION_UNMET:REFUSED", "EXPECTATION_UNMET:NOT_JSON"),
                h.outcomes);
        var projections = h.projections();
        assertEquals("TIMEOUT", projections.get(Row.N10.source()).get("outcome"));
        assertEquals("REFUSED", projections.get(Row.N3.source()).get("outcome"));
        assertEquals("NOT_JSON", projections.get(Row.N4.source()).get("outcome"));
        assertEquals("NOT_EVALUABLE", projections.get(Row.N1.source()).get("identity"), "no locally supplied value configured");
        assertEquals("COMPLETED", h.finalState);
    }

    @Test
    void aLostSessionStopsTheJobAndTheRestIsRecordedNotSent() throws Exception {
        var h = new Harness();
        h.shell.answer = command -> command.equals(Row.N1.literal()) ? new Answer(Kind.SESSION_LOST, List.of(), 0) : Answer.ok("{}", 0);
        h.run("N10,N1,N2,N4");
        assertEquals(List.of(Row.N10.literal(), Row.N1.literal()), h.shell.commands, "nothing is sent after a lost session");
        assertEquals("FAILED", h.finalState);
        assertEquals("SESSION_LOST", h.finalReason);
        var projections = h.projections();
        assertEquals("CHANNEL_FAILED", projections.get(Row.N1.source()).get("outcome"));
        assertEquals("NOT_SENT", projections.get(Row.N2.source()).get("rowState"));
        assertEquals("NOT_SENT", projections.get(Row.N4.source()).get("rowState"));
    }

    @Test
    void aFailedConnectionSendsNothing() throws Exception {
        var h = new Harness();
        h.shell.connectFails = true;
        h.run("N10,N1");
        assertEquals(List.of(), h.shell.commands);
        assertEquals("FAILED", h.finalState);
        assertEquals("CONNECTION_FAILED", h.finalReason);
        assertEquals("NOT_SENT", h.projections().get(Row.N10.source()).get("rowState"));
    }

    /** PO 2026-12-23: the row and the job name why, as a closed code; the transport's own text is never passed on. */
    @Test
    void theConnectionFailureIsReportedAsAClosedReason() throws Exception {
        Map<ConnectResult, String> expected = new java.util.LinkedHashMap<>();
        expected.put(new ConnectResult.HostKeyRejected("TRUST_ENTRY_MISSING"), "TRUST_ENTRY_MISSING");
        expected.put(new ConnectResult.HostKeyRejected("TRUST_ENROLLMENT_FAILED"), "HOST_KEY_NOT_RECORDED");
        expected.put(new ConnectResult.HostKeyRejected("HOST_KEY_MISMATCH"), "HOST_KEY_MISMATCH");
        expected.put(new ConnectResult.HostKeyRejected("host_key_mismatch: CANARY"), "HOST_KEY_MISMATCH");
        expected.put(new ConnectResult.HostKeyRejected("reject HostKey: 192.0.2.1"), "HOST_KEY_REJECTED");
        expected.put(new ConnectResult.AuthenticationFailed("AUTH_FAILED"), "AUTH_FAILED");
        expected.put(new ConnectResult.AuthenticationFailed("NOT_EVALUABLE"), "CONNECTION_FAILED");
        expected.put(new ConnectResult.TimedOut("TCP_CONNECT_FAILED"), "TCP_CONNECT_FAILED");
        expected.put(new ConnectResult.ConnectionClosed("CONNECTION_CLOSED_BEFORE_LOGIN"), "CONNECTION_CLOSED_BEFORE_LOGIN");
        expected.put(new ConnectResult.ConnectionClosed("CONNECTION_CLOSED_BEFORE_PASSWORD"),
                "CONNECTION_CLOSED_BEFORE_PASSWORD");
        expected.put(new ConnectResult.TimedOut("SSH_CONNECT_TIMEOUT"), "SSH_CONNECT_TIMEOUT");
        expected.put(new ConnectResult.TimedOut(), "SSH_CONNECT_TIMEOUT");
        for (var entry : expected.entrySet()) {
            var h = new Harness();
            h.shell.connectFails = true;
            h.shell.refusal = entry.getKey();
            h.run("N10");
            assertEquals("FAILED", h.finalState);
            assertEquals(entry.getValue(), h.finalReason, entry.getKey().toString());
            assertEquals(entry.getValue(), h.projections().get(Row.N10.source()).get("reason"));
            assertEquals(List.of(), h.shell.commands);
        }
    }

    @Test
    void aRecordedAttemptIsNeverReplayed() {
        var h = new Harness();
        h.priorAttempt = true;
        h.run("N10");
        assertEquals(List.of(), h.shell.commands);
        assertEquals(0, h.shell.connects);
        assertEquals("OUTCOME_UNKNOWN", h.finalState);
        assertEquals("PRIOR_ATTEMPT_NOT_REPLAYED", h.finalReason);
    }

    @Test
    void aSecretBearingAnswerWithdrawsTheRowAndStoresNoValue() throws Exception {
        var h = new Harness();
        h.shell.answer = command -> Answer.ok(HSRP + "\n  Authentication text \"CANARY" + "auth" + "value\"", 0);
        h.run("N7");
        Map<String, Object> n7 = h.projections().get(Row.N7.source());
        assertEquals("WITHDRAWN", n7.get("rowState"));
        assertEquals(true, ((Map<?, ?>) n7.get("secretPresence")).get("auth"));
    }
}
