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
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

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
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The {@code cp_hitcount_retention_measurement} executor against a scripted exec channel: no socket, host or device contact; synthetic
 * names and addresses only (FW-TANGO-04, 192.0.2.x). It proves the domain setting is checked before any session opens, that exactly the
 * one approved literal is sent once with no retry, that at most two attempts run (the second only after a non-OK first), and that nothing but the projection is stored.
 */
class CpHitCountRetentionMeasurementJobExecutorTest {
    private static final String DOMAIN = "00000000-0000-4000-8000-0000000000d1";
    private static final String LITERAL = "mgmt_cli -r true -d '" + DOMAIN + "' -f json show-global-properties";
    private static final String ANSWER = "{\"uid\": \"CANARY-VALUE-02\", \"name\": \"FW-TANGO-04\", \"remote-access\": {\"a\": \"192.0.2.77\"},"
            + " \"hit-count\": {\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"6 months\"}}";

    static final class Channel implements DeviceTransport {
        final List<String> commands = new ArrayList<>();
        final List<Integer> limits = new ArrayList<>();
        final List<Duration> timeouts = new ArrayList<>();
        Function<String, ExecResult> answer = command -> new ExecResult.Completed(ANSWER, 0);
        boolean connectFails;
        int connects, disconnects;

        @Override public ConnectResult connect(ConnectionTarget target, ConnectSpec spec, Duration timeout) {
            connects++;
            return connectFails ? new ConnectResult.AuthenticationFailed("synthetic") : new ConnectResult.Authenticated(() -> "s1");
        }

        @Override public ExecResult exec(TransportSession session, ExecSpec spec, Duration timeout) {
            commands.add(spec.command());
            limits.add(spec.outputLimitBytes());
            timeouts.add(timeout);
            return answer.apply(spec.command());
        }

        @Override public ExecResult execInteractive(TransportSession session, ExecSpec spec, Duration timeout) { throw new AssertionError("interactive"); }
        @Override public FetchResult fetch(TransportSession session, FetchSpec spec, Duration timeout) { throw new AssertionError("fetch"); }
        @Override public XmlApiResult xmlApiCall(ApiTarget target, XmlApiSpec spec, Duration timeout) { throw new AssertionError("xml"); }
        @Override public void disconnect(TransportSession session) { disconnects++; }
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
    void anEnabledSettingSendsExactlyTheOneApprovedLiteralOnceAndStoresOnlyTheProjection() throws Exception {
        Harness h = new Harness();
        h.run(DOMAIN);
        assertEquals(List.of(LITERAL), h.channel.commands);
        assertEquals(List.of(CpHitCountRetentionMeasurement.MAX_BYTES), h.channel.limits, "a bounded, transcript-free exec");
        assertEquals(List.of(Duration.ofSeconds(30)), h.channel.timeouts);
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
    void aSecondMeasurementAfterAnOkFirstIsRefusedBeforeAnySessionOpens() {
        for (String first : List.of("{\"status\":\"MEASURED\",\"outcome\":\"OK\"}", "{}", "not json", "{\"outcome\":\"SOMETHING_ELSE\"}",
                "{\"outcome\":7}")) {
            Harness h = new Harness();
            h.measurements.existing.add(first);
            h.run(DOMAIN);
            assertEquals(0, h.channel.connects, first);
            assertEquals("REJECTED", h.finalState);
            assertEquals("CP_RETENTION_MEASUREMENT_ALREADY_RECORDED", h.finalReason, "an OK or unreadable first attempt is final: " + first);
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
    void aThirdAttemptIsNeverAllowed() {
        Harness h = new Harness();
        h.measurements.existing.add("{\"outcome\":\"VENDOR_ERROR\"}");
        h.measurements.existing.add("{\"outcome\":\"VENDOR_ERROR\"}");
        h.run(DOMAIN);
        assertEquals(0, h.channel.connects);
        assertEquals("REJECTED", h.finalState);
        assertEquals("CP_RETENTION_MEASUREMENT_ATTEMPTS_USED", h.finalReason);
    }

    @Test
    void aSecondAttemptThatIsRefusedAgainStoresTheMaskedFailureShapeOnly() {
        Harness h = new Harness();
        h.measurements.existing.add("{\"outcome\":\"VENDOR_ERROR\"}");
        h.channel.answer = command -> new ExecResult.Completed("{\"code\": \"generic_err_invalid_parameter\", \"message\": "
                + "\"Domain " + DOMAIN + " of FW-TANGO-04 at 192.0.2.77 CANARY-VALUE-02 was not found\"}", 1);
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
        h.channel.answer = command -> new ExecResult.TimedOut();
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
        h.channel.answer = command -> new ExecResult.ChannelFailed("CANARY-VALUE-02");
        h.run(DOMAIN);
        assertTrue(h.measurements.rows.get(0)[2].contains("\"outcome\":\"TRANSPORT_ERROR\""));
        assertFalse(h.measurements.rows.get(0)[2].contains("CANARY"));
        Harness unsupported = new Harness();
        unsupported.channel.answer = command -> new ExecResult.Completed("Unrecognized command CANARY-VALUE-02", 1);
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
