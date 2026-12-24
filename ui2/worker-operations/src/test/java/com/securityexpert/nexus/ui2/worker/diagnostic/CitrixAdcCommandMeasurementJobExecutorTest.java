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

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.JobCancellationScope;

/**
 * The {@code citrix_adc_command_measurement} executor against a scripted NITRO channel: no socket, host or device contact;
 * synthetic names and addresses only. It proves the issue order and spacing, that the logout is sent after a ledger failure,
 * a cancellation and an interrupt, that a DRAFT unit is measured, and that only key names and counts are projected.
 */
class CitrixAdcCommandMeasurementJobExecutorTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String ALL = "N0a,N15,N5,N6,N7,N9,N11a,N11b,N12a,N12b,N12c,N12d,N13a,N13b,N0b";

    private static String cookie() {
        return "CANARY" + "tok" + Integer.toHexString(0xbeef);
    }

    private static CitrixAdcRestChannel.Exchange answer(int status, String body, char[] sessionCookie) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return new CitrixAdcRestChannel.Exchange.Answered(status, bytes, bytes.length, false, sessionCookie == null ? null
                : new CitrixAdcLoginSession(sessionCookie, CitrixAdcLoginSession.Form.COOKIE, List.of(), List.of()));
    }

    private static final class Channel implements CitrixAdcRestChannel {
        final List<String> sent = new ArrayList<>();
        final List<String> cookies = new ArrayList<>();
        final List<Exchange.Answered> answers = new ArrayList<>();
        Function<String, Exchange> read = literal -> answer(200, "{\"errorcode\":0}", null);
        boolean logoutCancellable = true;

        @Override public boolean available() { return true; }

        @Override public Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes) {
            sent.add("POST " + path);
            return keep(answer(201, "{\"errorcode\":0,\"sessionid\":\"" + cookie() + "\"}", cookie().toCharArray()));
        }

        @Override public Exchange get(Target target, String pathAndQuery, char[] sessionCookie, Duration timeout, int maxBytes) {
            sent.add("GET " + pathAndQuery);
            cookies.add(new String(sessionCookie));
            return keep(read.apply("GET " + pathAndQuery));
        }

        @Override public Exchange logout(Target target, String path, char[] sessionCookie, Duration timeout, int maxBytes) {
            sent.add("POST " + path);
            cookies.add(new String(sessionCookie));
            logoutCancellable = JobCancellationScope.requested().getAsBoolean();
            return keep(answer(201, "", null));
        }

        private Exchange keep(Exchange exchange) {
            if (exchange instanceof Exchange.Answered a) answers.add(a);
            return exchange;
        }
    }

    private static final class Harness {
        final JobLeaseRepository leases = mock(JobLeaseRepository.class);
        final JobStepAttemptRepository attempts = mock(JobStepAttemptRepository.class);
        final DeviceRepository devices = mock(DeviceRepository.class);
        final Channel channel = new Channel();
        final List<String[]> stored = new ArrayList<>();
        final List<String> ledgered = new ArrayList<>();
        final List<Long> sleeps = new ArrayList<>();
        final AtomicLong clock = new AtomicLong();
        String failOutcomeForStep;
        CitrixAdcCommandMeasurementJobExecutor.Sleeper sleeper = millis -> sleeps.add(millis);
        String finalState, finalReason;

        Harness() {
            when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", "citrix_adc", "manual",
                    Instant.now(), false, DeviceEnrollmentState.DRAFT, false, "credential-ref")));
            when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                    new EndpointRecord("endpoint-1", "device-1", "https", "192.0.2.1", Instant.now())));
            when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
            when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString(), any())).thenAnswer(call -> {
                finalState = ((JobState) call.getArgument(3)).toString();
                finalReason = call.getArgument(6);
                return true;
            });
            when(attempts.findByJobAndStep(anyString(), anyInt())).thenReturn(List.of());
            when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenAnswer(call -> {
                ledgered.add(call.getArgument(3));
                return call.getArgument(3);
            });
            when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
            when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any()))
                    .thenAnswer(call -> !call.getArgument(0).equals(failOutcomeForStep));
        }

        Harness run(String allowed) {
            List<GateRow> rows = GateRegistryFixtureLoader.loadFromStream(CitrixAdcCommandMeasurementJobExecutorTest.class
                    .getClassLoader().getResourceAsStream("capabilities/gate_registry_fixture.yaml")).stream().toList();
            GateRegistryPort gates = key -> rows.stream().filter(r -> r.key().equals(key)).toList();
            SystemLogMeasurementRepository measurements = new SystemLogMeasurementRepository() {
                @Override public boolean record(String jobId, long epoch, String deviceId, String vendor, String source,
                        String summary) {
                    stored.add(new String[] {vendor, source, summary});
                    return true;
                }

                @Override public List<Measurement> list(Optional<String> d, Optional<String> v, Optional<String> s, int limit) {
                    return List.of();
                }
            };
            new CitrixAdcCommandMeasurementJobExecutor(leases, attempts, devices, channel, gates, measurements,
                    new CitrixAdcCommandMeasurement.Settings(allowed), () -> clock.addAndGet(1_000_000L), sleeper)
                    .execute("job-1", 1, "device-1", "192.0.2.1", 443, "credential-ref");
            return this;
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> row(Row row) throws Exception {
            for (String[] entry : stored) if (entry[1].equals(row.source())) return JSON.readValue(entry[2], Map.class);
            return null;
        }
    }

    private static List<String> literals(Row... rows) {
        return java.util.Arrays.stream(rows).map(Row::literal).toList();
    }

    @Test
    void allRowsAreSentOnceInTheProposalsOrderOnOneSessionAndTheAnswersAreWiped() {
        Harness h = new Harness().run(ALL);
        assertEquals("COMPLETED", h.finalState, h.finalReason);
        assertEquals(literals(Row.values()), h.channel.sent);
        assertEquals(14, h.channel.cookies.size(), "thirteen reads and the logout");
        assertTrue(h.channel.cookies.stream().allMatch(cookie()::equals));
        assertEquals(14, h.sleeps.size(), "at most two requests per second");
        assertTrue(h.sleeps.stream().allMatch(ms -> ms > 0 && ms <= CitrixAdcCommandMeasurement.MIN_REQUEST_SPACING_MS));
        assertEquals(15, h.stored.size());
        assertEquals(15, h.ledgered.size());
        for (String[] entry : h.stored) {
            assertEquals("citrix_adc", entry[0]);
            assertFalse(entry[2].contains("CANARY"), "neither the cookie nor the session id is stored");
        }
        for (var answered : h.channel.answers) {
            for (byte b : answered.body()) assertEquals(0, b, "the answer is wiped");
            if (answered.sessionCookie() != null) for (char c : answered.sessionCookie()) assertEquals('\0', c);
        }
    }

    @Test
    void theLogoutIsSentWhenTheLedgerFailsMidRun() throws Exception {
        Harness h = new Harness();
        h.failOutcomeForStep = Row.N5.gateId();
        h.run("N0a,N5,N9,N0b");
        assertEquals(literals(Row.N0A, Row.N5, Row.N0B), h.channel.sent);
        assertEquals("OUTCOME_UNKNOWN", h.finalState);
        assertEquals("ATTEMPT_RECORD_FAILED", h.finalReason);
        assertEquals("OK", h.row(Row.N0B).get("outcome"));
    }

    @Test
    void theLogoutIsSentOutsideACancellation() {
        Harness h = new Harness();
        AtomicBoolean cancelled = new AtomicBoolean();
        h.channel.read = literal -> {
            cancelled.set(true);
            return answer(200, "{\"errorcode\":0}", null);
        };
        try (JobCancellationScope scope = new JobCancellationScope(cancelled::get)) {
            h.run("N0a,N5,N0b");
        }
        assertFalse(h.channel.logoutCancellable);
        assertEquals(literals(Row.N0A, Row.N5, Row.N0B), h.channel.sent);
    }

    @Test
    void theLogoutIsSentAfterAnInterruptAndTheInterruptIsKept() {
        Harness h = new Harness();
        h.sleeper = millis -> {
            throw new InterruptedException();
        };
        try {
            h.run("N0a,N5,N0b");
            assertEquals(literals(Row.N0A, Row.N0B), h.channel.sent);
            assertEquals("FAILED", h.finalState);
            assertEquals("INTERRUPTED", h.finalReason);
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void onlyKeyNamesAndCountsAreProjectedAndASecretShapedNameWithdrawsTheRow() throws Exception {
        Harness h = new Harness();
        h.channel.read = literal -> literal.contains("/lbvserver?")
                ? answer(200, "{\"errorcode\":0,\"lbvserver\":[{\"name\":\"CANARY-vs\",\"bypassaaaa\":\"NO\"},"
                        + "{\"name\":\"CANARY-vs2\",\"port\":443,\"extra_name_x\":{\"deeper\":\"CANARY\"}}]}", null)
                : literal.contains("/server?") ? answer(200, "{\"errorcode\":0,\"server\":[{\"password\":\"CANARY\"}]}", null)
                : literal.contains("/nsip?") ? answer(400, "{\"errorcode\":1090,\"message\":\"CANARY\"}", null)
                : answer(200, "not json CANARY", null);
        h.run("N0a,N15,N5,N9,N12d,N0b");
        assertEquals("COMPLETED", h.finalState, h.finalReason);
        Map<String, Object> n9 = h.row(Row.N9);
        assertEquals("OK", n9.get("outcome"));
        assertEquals("MEASURED", n9.get("rowState"), "the documented bypassaaaa setting is not a secret");
        assertEquals(2, n9.get("itemCount"));
        Map<?, ?> names = (Map<?, ?>) n9.get("keyNames");
        assertEquals(List.of("name", "port"), names.get("documentedPresent"));
        assertTrue(((List<?>) names.get("undocumentedNames")).contains("extra_name_x"));
        Map<String, Object> server = h.row(Row.N12D);
        assertEquals("WITHDRAWN", server.get("rowState"));
        Map<String, Object> nsip = h.row(Row.N5);
        assertEquals("QUERY_FORM_REJECTED", nsip.get("outcome"));
        assertEquals(1090, nsip.get("errorCode"));
        assertEquals("NOT_JSON", h.row(Row.N15).get("outcome"));
        for (String[] entry : h.stored) assertFalse(entry[2].contains("CANARY"), "no value is stored: " + entry[1]);
    }

    @Test
    void anotherVendorIsRejectedBeforeAnyContact() {
        Harness h = new Harness();
        when(h.devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", "f5_bigip", "manual",
                Instant.now(), false, DeviceEnrollmentState.DRAFT, false, "credential-ref")));
        h.run(ALL);
        assertEquals("REJECTED", h.finalState);
        assertEquals("CITRIX_MEASUREMENT_UNAVAILABLE", h.finalReason);
        assertTrue(h.channel.sent.isEmpty());
    }
}
