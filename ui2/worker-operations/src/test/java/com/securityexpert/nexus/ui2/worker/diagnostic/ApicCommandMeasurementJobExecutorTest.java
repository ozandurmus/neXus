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
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The {@code apic_command_measurement} executor against a scripted APIC REST channel: no socket, host or device contact; synthetic
 * names and addresses only (FW-TANGO-04, 192.0.2.x, 198.51.100.x). It proves the setting and the channel are checked before any
 * contact, that this build's channel sends nothing, that only the enabled literals are sent, page by page, once each, in the
 * approved order, A0a first and A0b last, the one token on every request, at most 2 requests per second, that a failed session
 * start sends no read, that unexpected content stops the run, and that nothing but the projection is stored.
 */
class ApicCommandMeasurementJobExecutorTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final List<String> RAW = List.of("FW-TANGO-04", "192.0.2.", "198.51.100.", "CANARY", "uni/tn-");

    private static String syntheticToken(String suffix) {
        return "CANARY" + "tok" + Integer.toHexString(0xbeef) + suffix;
    }

    static ApicRestChannel.Exchange answer(int status, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return new ApicRestChannel.Exchange.Answered(status, bytes, bytes.length, false, status == 200);
    }

    static String loginAnswer(String token, String timeout) {
        return "{\"totalCount\":\"1\",\"imdata\":[{\"aaaLogin\":{\"attributes\":{\"token\":\"" + token + "\","
                + "\"refreshTimeoutSeconds\":\"" + timeout + "\",\"userName\":\"FW-TANGO-04-reader\"},"
                + "\"children\":[{\"aaaUserDomain\":{\"attributes\":{\"name\":\"all\",\"rolesR\":\"admin\"}}}]}}]}";
    }

    /** {@code count} objects of {@code cls}, total {@code total}. */
    static String page(String cls, int count, int total) {
        StringBuilder body = new StringBuilder("{\"totalCount\":\"" + total + "\",\"imdata\":[");
        for (int i = 0; i < count; i++) {
            if (i > 0) body.append(',');
            body.append("{\"").append(cls).append("\":{\"attributes\":{\"dn\":\"uni/tn-FW-TANGO-04/x-").append(i)
                    .append("\",\"name\":\"FW-TANGO-04\"}}}");
        }
        return body.append("]}").toString();
    }

    static final class Channel implements ApicRestChannel {
        final List<String> sent = new ArrayList<>();
        final List<String> tokens = new ArrayList<>();
        final List<Duration> timeouts = new ArrayList<>();
        final List<Integer> caps = new ArrayList<>();
        final List<Exchange.Answered> answers = new ArrayList<>();
        boolean available = true;
        final String token = syntheticToken("a");
        final String refreshedToken = syntheticToken("b");
        Function<String, Exchange> answer = target -> answer(200, "{\"totalCount\":\"0\",\"imdata\":[]}");
        Exchange login = null;
        Exchange refresh = null;
        String loginTimeout = "600";

        private Exchange keep(Exchange exchange) {
            if (exchange instanceof Exchange.Answered a) answers.add(a);
            return exchange;
        }

        @Override public boolean available() { return available; }

        @Override public Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes) {
            sent.add("POST " + path);
            timeouts.add(timeout);
            caps.add(maxBytes);
            return keep(login != null ? login : answer(200, loginAnswer(token, loginTimeout)));
        }

        @Override public Exchange refresh(Target target, String path, char[] current, Duration timeout, int maxBytes) {
            sent.add("GET " + path);
            tokens.add(new String(current));
            timeouts.add(timeout);
            return keep(refresh != null ? refresh : answer(200, loginAnswer(refreshedToken, loginTimeout)));
        }

        @Override public Exchange get(Target target, String requestTarget, char[] current, Duration timeout, int maxBytes) {
            sent.add("GET " + requestTarget);
            tokens.add(new String(current));
            timeouts.add(timeout);
            caps.add(maxBytes);
            return keep(answer.apply(requestTarget));
        }

        @Override public Exchange logout(Target target, String path, String credentialReferenceId, char[] current, Duration timeout,
                int maxBytes) {
            sent.add("POST " + path);
            tokens.add(new String(current));
            return keep(answer(200, "{\"totalCount\":\"0\",\"imdata\":[]}"));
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

        Harness() { this("cisco_apic", "management_server", DeviceEnrollmentState.ENROLLED, "https"); }

        Harness(String vendor, String role, DeviceEnrollmentState state, String transport) {
            when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", role, vendor, "manual",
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

        void run(String allowed, ApicRestChannel withChannel) {
            GateRegistryPort gates = key -> rows.stream().filter(r -> r.key().equals(key)).toList();
            new ApicCommandMeasurementJobExecutor(leases, attempts, devices, withChannel, gates, measurements,
                    new ApicCommandMeasurement.Settings(allowed), () -> clock.addAndGet(tickNanos),
                    millis -> { sleeps.add(millis); clock.addAndGet(millis * 1_000_000L); })
                    .execute("job-1", 1, "device-1", "192.0.2.1", 443, "credential-ref");
        }

        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> projections() throws Exception {
            Map<String, Map<String, Object>> bySource = new HashMap<>();
            for (String[] row : measurements.rows) {
                assertEquals("cisco_apic", row[0]);
                for (String raw : RAW) assertFalse(row[2].contains(raw), "the stored projection holds no value: " + raw);
                assertFalse(row[2].contains(channel.token) || row[2].contains(channel.refreshedToken), "the token is never stored");
                Map<String, Object> projection = JSON.readValue(row[2], Map.class);
                assertTrue(List.of("MEASURED", "UNKNOWN").contains(projection.get("status")), "V151 typed status");
                for (String key : List.of("entry", "logs", "lines", "messages", "opaque", "raw"))
                    assertFalse(projection.containsKey(key), "V151 refuses the raw-body key " + key);
                assertFalse(bySource.containsKey(row[1]), "one record per source per job (V151 UNIQUE)");
                bySource.put(row[1], projection);
            }
            return bySource;
        }
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(ApicCommandMeasurementJobExecutorTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml")).stream().toList();
    }

    // ------------------------------------------------------------------ before any contact

    @Test
    void theSettingOffRefusesBeforeAnyContact() {
        for (String off : new String[] {null, "", "  "}) {
            var h = new Harness();
            h.run(off);
            assertEquals("REJECTED", h.finalState);
            assertEquals("APIC_MEASUREMENT_NOT_ALLOWED", h.finalReason);
            assertEquals(List.of(), h.channel.sent);
            assertEquals(List.of(), h.measurements.rows);
        }
        for (String invalid : List.of("A0a,POST /api/mo/uni.json", "A1,A15", "A0b")) {
            var h = new Harness();
            h.run(invalid);
            assertEquals("REJECTED", h.finalState);
            assertEquals("APIC_MEASUREMENT_SETTING_INVALID", h.finalReason, invalid);
            assertEquals(List.of(), h.channel.sent);
        }
    }

    @Test
    void thisBuildsChannelIsNotAvailableAndNothingIsSent() {
        var h = new Harness();
        h.run("A0a,A15,A1,A0b", ApicRestChannel.NOT_AVAILABLE);
        assertEquals("REJECTED", h.finalState);
        assertEquals("APIC_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE", h.finalReason, "2026-11-14 Q4: no bank-CA channel, no contact");
        assertEquals(List.of(), h.ledgered);
        assertEquals(List.of(), h.measurements.rows);
        var unavailable = new Harness();
        unavailable.channel.available = false;
        unavailable.run("A0a");
        assertEquals("APIC_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE", unavailable.finalReason);
        assertEquals(List.of(), unavailable.channel.sent);
    }

    @Test
    void aMissingOrNonMeasurementGateRefusesBeforeAnyContact() {
        for (Row missing : List.of(Row.A1, Row.A0B, Row.A0C)) {
            var h = new Harness();
            h.rows = h.rows.stream().filter(r -> !r.gateId().equals(missing.gateId())).toList();
            h.run("A0a,A0c,A1,A0b");
            assertEquals("REJECTED", h.finalState);
            assertEquals("APIC_MEASUREMENT_GATE_NOT_KNOWN", h.finalReason, missing.name());
            assertEquals(List.of(), h.channel.sent);
        }
    }

    @Test
    void onlyAnEnrolledOrDraftApicManagementServerOverHttpsThatIsNotDisabledIsMeasured() {
        var disabled = new Harness("cisco_apic", "management_server", DeviceEnrollmentState.DRAFT, "https");
        when(disabled.devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "management_server",
                "cisco_apic", "manual", Instant.now(), false, DeviceEnrollmentState.DRAFT, true, "credential-ref")));
        for (var target : List.of(disabled,
                new Harness("cisco_apic", "management_server", DeviceEnrollmentState.UNREACHABLE, "https"),
                new Harness("cisco_nxos", "management_server", DeviceEnrollmentState.DRAFT, "https"),
                new Harness("cisco_nxos", "management_server", DeviceEnrollmentState.ENROLLED, "https"),
                new Harness("cisco_apic", "gateway", DeviceEnrollmentState.ENROLLED, "https"),
                new Harness("cisco_apic", "management_server", DeviceEnrollmentState.ENROLLED, "ssh_exec"))) {
            target.run("A0a");
            assertEquals("REJECTED", target.finalState);
            assertEquals("APIC_MEASUREMENT_UNAVAILABLE", target.finalReason);
            assertEquals(List.of(), target.channel.sent);
        }
    }

    /** PO 2026-12-23: DRAFT is a target; the certificate rule (2026-11-14 Q4) is unchanged. */
    @Test
    void aDraftApicIsMeasuredAndStaysAsItWasAndStillNeedsTheBankCaChannel() {
        var refused = new Harness("cisco_apic", "management_server", DeviceEnrollmentState.DRAFT, "https");
        refused.run("A0a", ApicRestChannel.NOT_AVAILABLE);
        assertEquals("APIC_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE", refused.finalReason);
        assertEquals(List.of(), refused.ledgered);
        var h = new Harness("cisco_apic", "management_server", DeviceEnrollmentState.DRAFT, "https");
        h.run("A0a");
        assertEquals("COMPLETED", h.finalState);
        assertEquals("APIC_MEASUREMENT_RECORDED", h.finalReason);
        verify(h.devices, atLeastOnce()).find("device-1");
        verify(h.devices, atLeastOnce()).findEndpointByDeviceId("device-1");
        verifyNoMoreInteractions(h.devices); // the device row is only read: never enrolled, no identity written
    }

    // ------------------------------------------------------------------ the run

    @Test
    void theEnabledRowsAreSentOnceEachInTheApprovedOrderWithTheOneTokenAndTheSessionEndsLast() throws Exception {
        var h = new Harness();
        h.channel.answer = target -> target.startsWith("/api/class/fvCtx.json") ? answer(200, page("fvCtx", 2, 2))
                : target.startsWith("/api/class/fvESg.json") ? answer(200, countAnswer("0"))
                : answer(200, "{\"totalCount\":\"0\",\"imdata\":[]}");
        h.run("A0b,A9,A1,A0a,A15");
        assertEquals(List.of("POST /api/aaaLogin.json", "GET " + Row.A15.requestTarget(0), "GET " + Row.A1.requestTarget(0),
                "GET " + Row.A9.requestTarget(0), "POST /api/aaaLogout.json"), h.channel.sent,
                "the approved order (A0a, A15, A1, A9, then A0b), page 0 only, each request once, nothing else");
        assertEquals("GET /api/class/fvCtx.json?order-by=fvCtx.dn%7Casc&page=0&page-size=500", h.channel.sent.get(2));
        assertEquals(List.of(h.channel.token, h.channel.token, h.channel.token, h.channel.token), h.channel.tokens,
                "one token on every request after A0a");
        assertEquals(List.of(Row.A0A.gateId(), Row.A15.gateId(), Row.A1.gateId(), Row.A9.gateId(), Row.A0B.gateId()), h.ledgered,
                "every request is ledgered first");
        for (Duration timeout : h.channel.timeouts) assertEquals(Duration.ofSeconds(30), timeout);
        for (int cap : h.channel.caps) assertEquals(16 * 1024 * 1024, cap);
        for (var answered : h.channel.answers)
            for (byte b : answered.body()) assertEquals(0, b, "every answer is wiped after its projection");
        assertEquals(4, h.sleeps.size(), "at most 2 requests per second: a pause before every request after the first");
        for (long sleep : h.sleeps) assertTrue(sleep > 0 && sleep <= 500, String.valueOf(sleep));
        assertEquals("COMPLETED", h.finalState);
        assertEquals("APIC_MEASUREMENT_RECORDED", h.finalReason);

        var projections = h.projections();
        assertEquals(5, projections.size());
        Map<String, Object> a0a = projections.get(Row.A0A.source());
        assertEquals("OK", a0a.get("outcome"));
        assertEquals(600, a0a.get("refreshTimeoutSeconds"));
        assertEquals(true, a0a.get("sessionCookiePresent"));
        Map<String, Object> a1 = projections.get(Row.A1.source());
        assertEquals("OK", a1.get("outcome"));
        assertEquals(1, a1.get("pageCount"));
        assertEquals(2, a1.get("totalCount"));
        assertEquals(Map.of("fvCtx", 2), a1.get("objectCountByClass"));
        assertEquals(Map.of("fvCtx", List.of("dn", "name")), a1.get("propertyNamesByClass"), "names only, never a value");
        assertEquals(true, projections.get(Row.A15.source()).get("countShape"));
        assertEquals(0, projections.get(Row.A15.source()).get("countValue"));
        Map<String, Object> a0b = projections.get(Row.A0B.source());
        assertEquals("OK", a0b.get("outcome"));
        assertEquals(0, a0b.get("refreshCount"));
        assertTrue(((Number) a0b.get("runWallMs")).longValue() > 0);
        assertEquals(List.of("MATCHED:null", "MATCHED:null", "MATCHED:null", "MATCHED:null", "MATCHED:null"), h.outcomes);
    }

    @Test
    void aClassIsReadPageByPageUntilTheTotalIsReachedAndAChangedTotalIsInconsistent() throws Exception {
        var h = new Harness();
        h.channel.answer = target -> target.contains("page=0&") ? answer(200, page("vzEntry", 500, 1100))
                : target.contains("page=1&") ? answer(200, page("vzEntry", 500, 1100))
                : answer(200, page("vzEntry", 100, 1100));
        h.run("A0a,A9");
        assertEquals(List.of("POST /api/aaaLogin.json", "GET " + Row.A9.requestTarget(0), "GET " + Row.A9.requestTarget(1),
                "GET " + Row.A9.requestTarget(2)), h.channel.sent, "pages 0, 1, 2: the total of 1100 is reached");
        Map<String, Object> a9 = h.projections().get(Row.A9.source());
        assertEquals("OK", a9.get("outcome"));
        assertEquals(3, a9.get("pageCount"));
        assertEquals(Map.of("vzEntry", 1100), a9.get("objectCountByClass"));
        assertEquals(4, h.ledgered.size(), "every page is its own ledgered request");

        var changed = new Harness();
        changed.channel.answer = target -> !target.startsWith("/api/class/vzEntry.json")
                ? answer(200, "{\"totalCount\":\"0\",\"imdata\":[]}")
                : target.contains("page=0&") ? answer(200, page("vzEntry", 500, 1100)) : answer(200, page("vzEntry", 500, 1101));
        changed.run("A0a,A9,A1");
        assertEquals(4, changed.channel.sent.size(), "A1 once, then A9 stops at the changed total");
        assertEquals("INCONSISTENT", changed.projections().get(Row.A9.source()).get("outcome"));
        assertEquals("COMPLETED", changed.finalState);
    }

    @Test
    void moreThanTwoHundredPagesIsTruncated() throws Exception {
        var h = new Harness();
        h.tickNanos = 1_000L;
        h.channel.answer = target -> answer(200, page("vzEntry", 500, 1_000_000));
        h.run("A0a,A9");
        assertEquals(1 + ApicCommandMeasurement.MAX_PAGES, h.channel.sent.size(), "never a page 200");
        Map<String, Object> a9 = h.projections().get(Row.A9.source());
        assertEquals("TRUNCATED", a9.get("outcome"));
        assertEquals(200, a9.get("pageCount"));
    }

    @Test
    void aFailedSessionStartSendsNothingElse() throws Exception {
        for (var failure : List.of(answer(401, "{}"), answer(403, "{}"), answer(200, "not json"),
                answer(200, "{\"totalCount\":\"0\",\"imdata\":[]}"),
                new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.TLS_REFUSED),
                new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.TIMEOUT))) {
            var h = new Harness();
            h.channel.login = failure;
            h.run("A0a,A0c,A15,A1,A0b");
            assertEquals(List.of("POST /api/aaaLogin.json"), h.channel.sent, "no read and no logout without a session");
            assertEquals("FAILED", h.finalState);
            String expected = failure instanceof ApicRestChannel.Exchange.Failed f ? f.failure().name()
                    : List.of(401, 403).contains(((ApicRestChannel.Exchange.Answered) failure).status()) ? "AUTH_FAILED"
                    : "SESSION_START_FAILED";
            assertEquals(expected, h.finalReason);
            var projections = h.projections();
            assertEquals(expected, projections.get(Row.A0A.source()).get("outcome"));
            for (Row row : List.of(Row.A15, Row.A1, Row.A0B, Row.A0C))
                assertEquals("NOT_ISSUED", projections.get(row.source()).get("rowState"), row.name());
        }
        var h = new Harness();
        h.channel.login = answer(200, "{\"totalCount\":\"1\",\"imdata\":[{\"aaaLogin\":{\"attributes\":{\"token\":\""
                + syntheticToken("c") + "\",\"session" + "Key\":\"x\"}}}]}");
        h.run("A0a,A15,A0b");
        assertEquals(List.of("POST /api/aaaLogin.json"), h.channel.sent);
        assertEquals("SESSION_START_WITHDRAWN", h.finalReason);
        assertEquals("WITHDRAWN", h.projections().get(Row.A0A.source()).get("rowState"));
    }

    @Test
    void unexpectedContentDiscardsTheRowStopsTheRunAndStillEndsTheSession() throws Exception {
        for (String body : List.of(
                "{\"totalCount\":\"1\",\"imdata\":[{\"fvCEp\":{\"attributes\":{\"count\":\"3\"}}}]}",
                "{\"totalCount\":\"1\",\"imdata\":[{\"fvESg\":{\"attributes\":{\"count\":\"3\",\"shared" + "Key\":\"\"}}}]}")) {
            var h = new Harness();
            h.channel.answer = target -> answer(200, body);
            h.run("A0a,A15,A1,A2,A0b");
            assertEquals(List.of("POST /api/aaaLogin.json", "GET " + Row.A15.requestTarget(0), "POST /api/aaaLogout.json"),
                    h.channel.sent, "A1 and A2 are not issued; A0b still ends the session");
            assertEquals("FAILED", h.finalState);
            assertEquals("UNEXPECTED_CONTENT", h.finalReason);
            var projections = h.projections();
            Map<String, Object> a15 = projections.get(Row.A15.source());
            assertEquals("UNEXPECTED_CONTENT", a15.get("outcome"));
            assertEquals("WITHDRAWN", a15.get("rowState"));
            assertFalse(a15.containsKey("countValue"), "discarded unparsed");
            assertFalse(a15.containsKey("propertyNamesByClass"));
            assertEquals("NOT_ISSUED", projections.get(Row.A1.source()).get("rowState"));
            assertEquals("UNEXPECTED_CONTENT", projections.get(Row.A2.source()).get("reason"));
            assertEquals("OK", projections.get(Row.A0B.source()).get("outcome"));
        }
    }

    private static final List<Row> COUNT_ROWS = List.of(Row.A15, Row.C1, Row.C2, Row.C3, Row.C4, Row.C5, Row.C6, Row.C7, Row.C8,
            Row.C9, Row.C10, Row.C11, Row.C12, Row.C13);
    private static final String COUNT_RUN = "A0a,A15,C1,C2,C3,C4,C5,C6,C7,C8,C9,C10,C11,C12,C13,A0b";

    private static String countAnswer(String count) {
        return "{\"totalCount\":\"1\",\"imdata\":[{\"moCount\":{\"attributes\":{\"childAction\":\"\",\"count\":\"" + count
                + "\",\"dn\":\"\",\"status\":\"\"}}}]}";
    }

    @Test
    void theCountRunSendsExactlyTheFourteenNamedRequestsAndKeepsOnlyTheNumber() throws Exception {
        var h = new Harness();
        h.channel.answer = target -> answer(200, countAnswer(target.startsWith("/api/class/fvRsProtBy.json") ? "7" : "0"));
        h.run(COUNT_RUN);
        List<String> expected = new java.util.ArrayList<>(List.of("POST /api/aaaLogin.json"));
        for (Row row : COUNT_ROWS) expected.add(row.literal());
        expected.add("POST /api/aaaLogout.json");
        assertEquals(expected, h.channel.sent, "only the named rows, each once, byte for byte");
        assertEquals("COMPLETED", h.finalState);
        var projections = h.projections();
        assertEquals(16, projections.size());
        for (Row row : COUNT_ROWS) {
            Map<String, Object> projection = projections.get(row.source());
            assertEquals("OK", projection.get("outcome"), row.name());
            assertEquals(200, projection.get("httpStatus"), row.name());
            assertTrue(projection.containsKey("elapsedMs"), row.name());
            assertEquals(true, projection.get("countShape"), row.name());
            assertEquals(row == Row.C1 ? 7 : 0, projection.get("countValue"), row.name());
            assertFalse(projection.containsKey("propertyNamesByClass"), row.name());
        }
    }

    @Test
    void anyOtherShapeIsShapeNotKnownAndNeverZeroAndTheRunContinues() throws Exception {
        for (String body : List.of(
                "{\"totalCount\":\"0\",\"imdata\":[]}",
                "{\"totalCount\":\"1\",\"imdata\":[]}",
                "{\"imdata\":[{\"moCount\":{\"attributes\":{\"count\":\"0\"}}}]}",
                "{\"totalCount\":\"2\",\"imdata\":[{\"moCount\":{\"attributes\":{\"count\":\"0\"}}},"
                        + "{\"moCount\":{\"attributes\":{\"count\":\"0\"}}}]}",
                "{\"totalCount\":\"1\",\"imdata\":[{\"moCount\":{\"attributes\":{}}}]}",
                countAnswer(""), countAnswer("many"), countAnswer("-1"),
                "{\"totalCount\":\"1\",\"imdata\":[{\"fvRsProtBy\":{\"attributes\":{\"count\":\"0\"}}}]}")) {
            var h = new Harness();
            h.channel.answer = target -> answer(200, target.startsWith("/api/class/fvRsProtBy.json") ? body : countAnswer("0"));
            h.run("A0a,C1,C2,A0b");
            Map<String, Object> c1 = h.projections().get(Row.C1.source());
            assertEquals("SHAPE_NOT_KNOWN", c1.get("outcome"), body);
            assertEquals(false, c1.get("countShape"), body);
            assertFalse(c1.containsKey("countValue"), body);
            assertEquals("OK", h.projections().get(Row.C2.source()).get("outcome"), body);
            assertEquals("COMPLETED", h.finalState, body);
        }
    }

    @Test
    void aRefusedOrTimedOutCountCarriesNoNumber() throws Exception {
        var h = new Harness();
        h.channel.answer = target -> target.startsWith("/api/class/fvRsProtBy.json") ? answer(403, "{}")
                : target.startsWith("/api/class/fvRsConsIf.json")
                        ? new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.TIMEOUT)
                        : answer(200, countAnswer("2"));
        h.run("A0a,C1,C2,C3,A0b");
        var projections = h.projections();
        assertEquals("HTTP_4XX", projections.get(Row.C1.source()).get("outcome"));
        assertEquals(403, projections.get(Row.C1.source()).get("httpStatus"));
        assertEquals("TIMEOUT", projections.get(Row.C2.source()).get("outcome"));
        for (Row row : List.of(Row.C1, Row.C2)) {
            assertEquals(false, projections.get(row.source()).get("countShape"), row.name());
            assertFalse(projections.get(row.source()).containsKey("countValue"), row.name());
        }
        assertEquals(2, projections.get(Row.C3.source()).get("countValue"));
        assertEquals(5, h.channel.sent.size(), "each request once");
    }

    @Test
    void aReadFailureEndsOnlyItsRowAndNothingIsRetried() throws Exception {
        var h = new Harness();
        h.channel.answer = target -> target.startsWith("/api/class/fvESg.json") ? answer(400, "{}")
                : target.startsWith("/api/class/fvCtx.json") ? new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.TIMEOUT)
                : target.startsWith("/api/class/fvBD.json") ? answer(200, "<html>")
                : target.startsWith("/api/class/fvAEPg.json") ? answer(503, "{}")
                : answer(200, "{\"totalCount\":\"0\",\"imdata\":[]}");
        h.run("A0a,A15,A1,A2,A3,A4");
        assertEquals(6, h.channel.sent.size(), "each request once; the run continues after a refusal, a timeout and an unreadable answer");
        assertEquals(List.of("MATCHED:null", "EXPECTATION_UNMET:HTTP_4XX", "EXPECTATION_UNMET:TIMEOUT", "EXPECTATION_UNMET:NOT_JSON",
                "EXPECTATION_UNMET:HTTP_5XX", "MATCHED:null"), h.outcomes);
        assertEquals("COMPLETED", h.finalState);
        var projections = h.projections();
        assertEquals(400, projections.get(Row.A15.source()).get("httpStatus"));
        assertEquals("OK", projections.get(Row.A4.source()).get("outcome"));
    }

    @Test
    void aChannelExceptionIsAChannelFailureOfThatRowOnly() throws Exception {
        var h = new Harness();
        h.channel.answer = target -> {
            if (target.startsWith("/api/class/fvESg.json")) throw new IllegalStateException("synthetic channel fault");
            return answer(200, "{\"totalCount\":\"0\",\"imdata\":[]}");
        };
        h.run("A0a,A15,A1");
        assertEquals("CHANNEL_FAILED", h.projections().get(Row.A15.source()).get("outcome"));
        assertEquals("OK", h.projections().get(Row.A1.source()).get("outcome"));
        assertEquals("COMPLETED", h.finalState);
    }

    @Test
    void withA0cTheSessionIsRefreshedAtHalfItsTimeoutAndTheNewTokenIsUsed() throws Exception {
        var h = new Harness();
        h.channel.loginTimeout = "2";
        h.tickNanos = 400_000_000L; // every clock read advances 0.4 s: half of 2 s passes within a few reads
        h.run("A0a,A0c,A15,A1,A2,A0b");
        assertTrue(h.channel.sent.contains("GET /api/aaaRefresh.json"), h.channel.sent.toString());
        int refresh = h.channel.sent.indexOf("GET /api/aaaRefresh.json");
        assertEquals(h.channel.token, h.channel.tokens.get(refresh - 1), "the refresh carries the current token");
        assertEquals(h.channel.refreshedToken, h.channel.tokens.get(h.channel.tokens.size() - 1), "later requests carry the new one");
        var projections = h.projections();
        Map<String, Object> a0c = projections.get(Row.A0C.source());
        assertEquals("OK", a0c.get("outcome"));
        assertTrue(((Number) a0c.get("refreshCount")).intValue() >= 1);
        assertEquals("COMPLETED", h.finalState);
    }

    @Test
    void aFailedRefreshStopsTheReadsAndStillEndsTheSession() throws Exception {
        var h = new Harness();
        h.channel.loginTimeout = "2";
        h.tickNanos = 400_000_000L;
        h.channel.refresh = answer(401, "{}");
        h.run("A0a,A0c,A15,A1,A2,A3,A0b");
        assertEquals("POST /api/aaaLogout.json", h.channel.sent.get(h.channel.sent.size() - 1), "A0b still issued");
        assertEquals("FAILED", h.finalState);
        assertEquals("SESSION_EXPIRED", h.finalReason);
        var projections = h.projections();
        assertEquals("SESSION_EXPIRED", projections.get(Row.A0C.source()).get("outcome"));
        assertEquals("NOT_ISSUED", projections.get(Row.A3.source()).get("rowState"));
    }

    @Test
    void withoutA0cTheRunEndsBeforeTheSessionTimeout() throws Exception {
        var h = new Harness();
        h.channel.loginTimeout = "61";
        h.tickNanos = 400_000_000L;
        h.run("A0a,A15,A1,A2,A3,A4,A5,A6,A0b");
        assertFalse(h.channel.sent.contains("GET /api/aaaRefresh.json"), "AQ-3 option b: no refresh literal");
        assertEquals("FAILED", h.finalState);
        assertEquals("RUN_CEILING_REACHED", h.finalReason, "61 s timeout minus 60 s margin");
        assertEquals("NOT_ISSUED", h.projections().get(Row.A6.source()).get("rowState"));
    }

    @Test
    void theFifteenMinuteCeilingStopsTheRun() throws Exception {
        var h = new Harness();
        h.tickNanos = 4L * 60L * 1_000_000_000L; // every clock read advances four minutes
        h.channel.loginTimeout = "100000";
        h.run("A0a,A15,A1,A2,A3,A4");
        assertTrue(h.channel.sent.size() < 6, h.channel.sent.toString());
        assertEquals("FAILED", h.finalState);
        assertEquals("RUN_CEILING_REACHED", h.finalReason);
        assertEquals("NOT_ISSUED", h.projections().get(Row.A4.source()).get("rowState"));
    }

    @Test
    void aRecordedAttemptIsNeverReplayed() {
        var h = new Harness();
        h.priorAttempt = true;
        h.run("A0a");
        assertEquals(List.of(), h.channel.sent);
        assertEquals("OUTCOME_UNKNOWN", h.finalState);
        assertEquals("PRIOR_ATTEMPT_NOT_REPLAYED", h.finalReason);
    }
}
