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

import java.nio.charset.StandardCharsets;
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
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The {@code f5_bigip_command_measurement} executor against a scripted iControl REST channel: no socket, host or device contact;
 * synthetic names and addresses only (FW-TANGO-04, 192.0.2.x, 198.51.100.x). It proves the setting and the channel are checked
 * before any contact, that this build's channel sends nothing, that only the enabled literals are sent, once each, in the approved
 * order, F0a first, its one token on every read, at most 2 requests per second, that a failed session start sends no read, and that
 * nothing but the projection is stored.
 */
class F5BigIpCommandMeasurementJobExecutorTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final List<String> RAW = List.of("FW-TANGO-04", "192.0.2.", "198.51.100.", "CANARY");

    private static String syntheticToken() {
        return "CANARY" + "tok" + Integer.toHexString(0xbeef);
    }

    private static F5RestChannel.Exchange answer(int status, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return new F5RestChannel.Exchange.Answered(status, bytes, bytes.length, false);
    }

    static final class Channel implements F5RestChannel {
        final List<String> sent = new ArrayList<>();
        final List<String> tokens = new ArrayList<>();
        final List<Duration> timeouts = new ArrayList<>();
        final List<Integer> caps = new ArrayList<>();
        final List<Exchange.Answered> answers = new ArrayList<>();
        boolean available = true;
        final String token = syntheticToken();
        Function<String, Exchange> answer = literal -> answer(200, "{\"items\":[]}");
        Exchange login = null;

        @Override public boolean available() { return available; }

        @Override public Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes) {
            sent.add("POST " + path);
            timeouts.add(timeout);
            caps.add(maxBytes);
            Exchange exchange = login != null ? login : answer(200, "{\"token\":{\"token\":\"" + token + "\",\"timeout\":1200,"
                    + "\"partition\":\"[All]\",\"address\":\"192.0.2.250\"},\"username\":\"FW-TANGO-04-reader\"}");
            if (exchange instanceof Exchange.Answered a) answers.add(a);
            return exchange;
        }

        @Override public Exchange get(Target target, String pathAndQuery, char[] token, Duration timeout, int maxBytes) {
            sent.add("GET " + pathAndQuery);
            tokens.add(new String(token));
            timeouts.add(timeout);
            caps.add(maxBytes);
            Exchange exchange = answer.apply("GET " + pathAndQuery);
            if (exchange instanceof Exchange.Answered a) answers.add(a);
            return exchange;
        }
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
        final Channel channel = new Channel();
        final Measurements measurements = new Measurements();
        final List<String> ledgered = new ArrayList<>();
        final List<String> outcomes = new ArrayList<>();
        final List<Long> sleeps = new ArrayList<>();
        final AtomicLong clock = new AtomicLong();
        long tickNanos = 3_000_000L;
        List<GateRow> rows = fixture();
        String finalState, finalReason;
        boolean priorAttempt;

        Harness() { this("f5_bigip", DeviceEnrollmentState.ENROLLED, "https"); }

        Harness(String vendor, DeviceEnrollmentState state, String transport) {
            when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", vendor, "manual",
                    Instant.now(), false, state, false, "credential-ref")));
            when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                    new EndpointRecord("endpoint-1", "device-1", transport, "192.0.2.1", Instant.now())));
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

        void run(String allowed) { run(allowed, channel); }

        void run(String allowed, F5RestChannel withChannel) {
            GateRegistryPort gates = key -> rows.stream().filter(r -> r.key().equals(key)).toList();
            new F5BigIpCommandMeasurementJobExecutor(leases, attempts, devices, withChannel, gates, measurements,
                    new F5BigIpCommandMeasurement.Settings(allowed), () -> clock.addAndGet(tickNanos),
                    millis -> { sleeps.add(millis); clock.addAndGet(millis * 1_000_000L); })
                    .execute("job-1", 1, "device-1", "192.0.2.1", 443, "credential-ref");
        }

        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> projections() throws Exception {
            Map<String, Map<String, Object>> bySource = new HashMap<>();
            for (String[] row : measurements.rows) {
                assertEquals("f5_bigip", row[0]);
                for (String raw : RAW) assertFalse(row[2].contains(raw), "the stored projection holds no value: " + raw);
                assertFalse(row[2].contains(channel.token), "the token is never stored");
                Map<String, Object> projection = JSON.readValue(row[2], Map.class);
                for (String key : List.of("entry", "logs", "lines", "messages", "opaque", "raw"))
                    assertFalse(projection.containsKey(key), "V151 refuses the raw-body key " + key);
                bySource.put(row[1], projection);
            }
            return bySource;
        }
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(F5BigIpCommandMeasurementJobExecutorTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml")).stream().toList();
    }

    private static final String SELF = "{\"items\":[{\"name\":\"FW-TANGO-04-self\",\"partition\":\"Common\","
            + "\"fullPath\":\"/Common/FW-TANGO-04-self\",\"address\":\"192.0.2.10/24\",\"vlan\":\"/Common/v1\","
            + "\"floating\":\"disabled\",\"trafficGroup\":\"/Common/traffic-group-local-only\"}]}";

    // ------------------------------------------------------------------ before any contact

    @Test
    void theSettingOffRefusesBeforeAnyContact() {
        for (String off : new String[] {null, "", "  "}) {
            var h = new Harness();
            h.run(off);
            assertEquals("REJECTED", h.finalState);
            assertEquals("F5_MEASUREMENT_NOT_ALLOWED", h.finalReason);
            assertEquals(List.of(), h.channel.sent);
            assertEquals(List.of(), h.measurements.rows);
        }
        for (String invalid : List.of("F0a,DELETE /mgmt/shared/authz/tokens", "F1,F3")) {
            var h = new Harness();
            h.run(invalid);
            assertEquals("REJECTED", h.finalState);
            assertEquals("F5_MEASUREMENT_SETTING_INVALID", h.finalReason, invalid);
            assertEquals(List.of(), h.channel.sent);
        }
    }

    @Test
    void thisBuildsChannelIsNotAvailableAndNothingIsSent() {
        var h = new Harness();
        h.run("F0a,F3,F1", F5RestChannel.NOT_AVAILABLE);
        assertEquals("REJECTED", h.finalState);
        assertEquals("F5_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE", h.finalReason, "2026-11-14 Q4: no bank-CA channel, no contact");
        assertEquals(List.of(), h.ledgered);
        assertEquals(List.of(), h.measurements.rows);
        var unavailable = new Harness();
        unavailable.channel.available = false;
        unavailable.run("F0a");
        assertEquals("F5_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE", unavailable.finalReason);
        assertEquals(List.of(), unavailable.channel.sent);
    }

    @Test
    void aMissingOrNonMeasurementGateRefusesBeforeAnyContact() {
        var h = new Harness();
        h.rows = h.rows.stream().filter(r -> !r.gateId().equals(Row.F3.gateId())).toList();
        h.run("F0a,F3");
        assertEquals("REJECTED", h.finalState);
        assertEquals("F5_MEASUREMENT_GATE_NOT_KNOWN", h.finalReason);
        assertEquals(List.of(), h.channel.sent);
    }

    @Test
    void onlyAnEnrolledOrDraftF5OverHttpsThatIsNotDisabledIsMeasured() {
        var disabled = new Harness("f5_bigip", DeviceEnrollmentState.DRAFT, "https");
        when(disabled.devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", "f5_bigip",
                "manual", Instant.now(), false, DeviceEnrollmentState.DRAFT, true, "credential-ref")));
        for (var target : List.of(disabled, new Harness("f5_bigip", DeviceEnrollmentState.UNREACHABLE, "https"),
                new Harness("cisco_nxos", DeviceEnrollmentState.DRAFT, "https"),
                new Harness("cisco_nxos", DeviceEnrollmentState.ENROLLED, "https"),
                new Harness("f5_bigip", DeviceEnrollmentState.ENROLLED, "ssh_exec"))) {
            target.run("F0a");
            assertEquals("REJECTED", target.finalState);
            assertEquals("F5_MEASUREMENT_UNAVAILABLE", target.finalReason);
            assertEquals(List.of(), target.channel.sent);
        }
    }

    /** PO 2026-12-23: DRAFT is a target; the certificate rule (2026-11-14 Q4) is unchanged. */
    @Test
    void aDraftF5IsMeasuredAndStaysAsItWasAndStillNeedsTheBankCaChannel() {
        var refused = new Harness("f5_bigip", DeviceEnrollmentState.DRAFT, "https");
        refused.run("F0a", F5RestChannel.NOT_AVAILABLE);
        assertEquals("F5_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE", refused.finalReason);
        assertEquals(List.of(), refused.ledgered);
        var h = new Harness("f5_bigip", DeviceEnrollmentState.DRAFT, "https");
        h.run("F0a");
        assertEquals("COMPLETED", h.finalState);
        assertEquals("F5_MEASUREMENT_RECORDED", h.finalReason);
        verify(h.devices, atLeastOnce()).find("device-1");
        verify(h.devices, atLeastOnce()).findEndpointByDeviceId("device-1");
        verifyNoMoreInteractions(h.devices); // the device row is only read: never enrolled, no identity written
    }

    // ------------------------------------------------------------------ the run

    @Test
    void theEnabledRowsAreSentOnceEachInTheApprovedOrderWithTheOneToken() throws Exception {
        var h = new Harness();
        h.channel.answer = literal -> literal.equals(Row.F1.literal()) ? answer(200, SELF) : answer(200, "{\"items\":[]}");
        h.run("F4,F1,F0a,F3");
        assertEquals(List.of(Row.F0A.literal(), Row.F3.literal(), Row.F1.literal(), Row.F4.literal()), h.channel.sent,
                "the approved order (F0a, F3, F1, ..., F4), each literal exactly once, byte for byte, nothing else");
        assertEquals(List.of(h.channel.token, h.channel.token, h.channel.token), h.channel.tokens, "one token for every read");
        assertEquals(List.of(Row.F0A.gateId(), Row.F3.gateId(), Row.F1.gateId(), Row.F4.gateId()), h.ledgered,
                "every request is ledgered first");
        for (Duration timeout : h.channel.timeouts) assertEquals(Duration.ofSeconds(30), timeout);
        for (int cap : h.channel.caps) assertEquals(16 * 1024 * 1024, cap);
        for (var answered : h.channel.answers)
            for (byte b : answered.body()) assertEquals(0, b, "every answer is wiped after its projection");
        assertEquals(3, h.sleeps.size(), "at most 2 requests per second: a pause before every request after the first");
        for (long sleep : h.sleeps) assertTrue(sleep > 0 && sleep <= 500, String.valueOf(sleep));
        assertEquals("COMPLETED", h.finalState);
        assertEquals("F5_MEASUREMENT_RECORDED", h.finalReason);

        var projections = h.projections();
        assertEquals(4, projections.size());
        Map<String, Object> f0a = projections.get(Row.F0A.source());
        assertEquals("OK", f0a.get("outcome"));
        assertEquals(1200, f0a.get("tokenTimeoutSeconds"));
        assertEquals("ALL_MARKER", f0a.get("tokenPartitionClass"));
        Map<String, Object> f1 = projections.get(Row.F1.source());
        assertEquals("OK", f1.get("outcome"));
        assertEquals(1, f1.get("itemCount"));
        assertEquals(3, ((Number) f1.get("elapsedMs")).intValue(), "elapsed from the job's clock");
        assertEquals(List.of("MATCHED:null", "MATCHED:null", "MATCHED:null", "MATCHED:null"), h.outcomes);
    }

    @Test
    void aFailedSessionStartSendsNoRead() throws Exception {
        for (var failure : List.of(answer(401, "{}"), answer(200, "not json"),
                new F5RestChannel.Exchange.Failed(F5RestChannel.Failure.TLS_REFUSED),
                new F5RestChannel.Exchange.Failed(F5RestChannel.Failure.TIMEOUT))) {
            var h = new Harness();
            h.channel.login = failure;
            h.run("F0a,F3,F1");
            assertEquals(List.of(Row.F0A.literal()), h.channel.sent, "no read without a token");
            assertEquals("FAILED", h.finalState);
            String expected = failure instanceof F5RestChannel.Exchange.Failed f ? f.failure().name()
                    : ((F5RestChannel.Exchange.Answered) failure).status() == 401 ? "AUTH_FAILED" : "SESSION_START_FAILED";
            assertEquals(expected, h.finalReason);
            var projections = h.projections();
            assertEquals(expected, projections.get(Row.F0A.source()).get("outcome"));
            assertEquals("NOT_SENT", projections.get(Row.F3.source()).get("rowState"));
            assertEquals("NOT_SENT", projections.get(Row.F1.source()).get("rowState"));
        }
        var h = new Harness();
        h.channel.login = answer(200, "{\"token\":{\"token\":\"" + syntheticToken() + "\"},\"pass" + "word\":\"x\"}");
        h.run("F0a,F3");
        assertEquals(List.of(Row.F0A.literal()), h.channel.sent);
        assertEquals("SESSION_START_WITHDRAWN", h.finalReason);
        assertEquals("WITHDRAWN", h.projections().get(Row.F0A.source()).get("rowState"));
    }

    @Test
    void aReadFailureEndsOnlyItsRowAndNothingIsRetried() throws Exception {
        var h = new Harness();
        h.channel.answer = literal -> literal.equals(Row.F3.literal()) ? answer(400, "{\"code\":400}")
                : literal.equals(Row.F1.literal()) ? new F5RestChannel.Exchange.Failed(F5RestChannel.Failure.TIMEOUT)
                : literal.equals(Row.F2.literal()) ? answer(200, "<html>")
                : answer(200, "{\"items\":[],\"nextLink\":\"https://localhost/next\"}");
        h.run("F0a,F3,F1,F2,F4");
        assertEquals(List.of(Row.F0A.literal(), Row.F3.literal(), Row.F1.literal(), Row.F2.literal(), Row.F4.literal()),
                h.channel.sent, "each literal once; the run continues after a refusal, a timeout and an unreadable answer");
        assertEquals(5, h.ledgered.size(), "one attempt per row, never a second");
        assertEquals(List.of("MATCHED:null", "EXPECTATION_UNMET:QUERY_FORM_REJECTED", "EXPECTATION_UNMET:TIMEOUT",
                "EXPECTATION_UNMET:NOT_JSON", "EXPECTATION_UNMET:TRUNCATED"), h.outcomes);
        assertEquals("COMPLETED", h.finalState);
        assertEquals("TRUNCATED", h.projections().get(Row.F4.source()).get("outcome"), "nextLink: not used in part");
    }

    @Test
    void aChannelExceptionIsAChannelFailureOfThatRowOnly() throws Exception {
        var h = new Harness();
        h.channel.answer = literal -> {
            if (literal.equals(Row.F3.literal())) throw new IllegalStateException("synthetic channel fault");
            return answer(200, "{\"items\":[]}");
        };
        h.run("F0a,F3,F1");
        assertEquals("CHANNEL_FAILED", h.projections().get(Row.F3.source()).get("outcome"));
        assertEquals("OK", h.projections().get(Row.F1.source()).get("outcome"));
        assertEquals("COMPLETED", h.finalState);
    }

    @Test
    void theRunCeilingStopsTheRunAndTheRestIsRecordedNotSent() throws Exception {
        var h = new Harness();
        h.tickNanos = 4L * 60L * 1_000_000_000L; // every clock read advances four minutes
        h.run("F0a,F3,F1,F2,F7,F6");
        assertTrue(h.channel.sent.size() < 6, h.channel.sent.toString());
        assertEquals(Row.F0A.literal(), h.channel.sent.get(0));
        assertEquals("FAILED", h.finalState);
        assertEquals("RUN_CEILING_REACHED", h.finalReason);
        assertEquals("NOT_SENT", h.projections().get(Row.F6.source()).get("rowState"));
    }

    @Test
    void aRecordedAttemptIsNeverReplayed() {
        var h = new Harness();
        h.priorAttempt = true;
        h.run("F0a");
        assertEquals(List.of(), h.channel.sent);
        assertEquals("OUTCOME_UNKNOWN", h.finalState);
        assertEquals("PRIOR_ATTEMPT_NOT_REPLAYED", h.finalReason);
    }

    @Test
    void aSecretShapedKeyWithdrawsTheReadAndStoresNoValue() throws Exception {
        var h = new Harness();
        h.channel.answer = literal -> answer(200, "{\"items\":[{\"name\":\"FW-TANGO-04\",\"community" + "String\":\"CANARY\"}]}");
        h.run("F0a,F1");
        Map<String, Object> f1 = h.projections().get(Row.F1.source());
        assertEquals("WITHDRAWN", f1.get("rowState"));
        assertEquals(true, ((Map<?, ?>) f1.get("secretPresence")).get("community"));
        assertEquals(List.of("MATCHED:null", "EXPECTATION_UNMET:OK"), h.outcomes, "a withdrawn row is not a match");
    }
}
