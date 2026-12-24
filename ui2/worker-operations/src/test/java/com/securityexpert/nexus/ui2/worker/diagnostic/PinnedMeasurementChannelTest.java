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

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Decision;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.transport.TestEndpointAdmission;
import com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver;

/**
 * The F5, APIC and Citrix ADC measurement jobs over the real pinned HTTPS channels against a loopback TLS stub (no device contact): the
 * certificate is pinned before a credential leaves, the same certificate is accepted again, a changed one is refused before the
 * request, the requests arrive byte for byte and only those the setting names, nothing is redirected or retried, and no secret
 * reaches a log or a stored row. The pin store is an in-memory stand-in with the existing repository's answers.
 */
class PinnedMeasurementChannelTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    /** Built at run time; it carries the characters JSON must escape. */
    private static final String PASSWORD = "CANARY" + "\"\\" + Integer.toHexString(0xfeed);
    private static final String TOKEN = "CANARY" + "tok" + Integer.toHexString(0xbeef);
    private static final String USER = "FW-TANGO-04-reader";

    private static SSLContext first;
    private static SSLContext second;

    private TestEndpointAdmission admission;
    private LoopbackTlsStub stub;
    /** endpoint -> pinned fingerprint; the answers of HttpsCertificateTrustRepository.observe with strict off. */
    private final Map<String, String> pins = new HashMap<>();
    private final List<String> decisions = new CopyOnWriteArrayList<>();

    private final HttpsDeviceClient.CertificateObserver trust = (target, certificate) -> {
        String pinned = pins.putIfAbsent(target.host() + ":" + target.port(), certificate.fingerprintSha256());
        Decision decision = pinned == null ? Decision.FIRST_USE
                : pinned.equals(certificate.fingerprintSha256()) ? Decision.MATCH : Decision.WARN;
        decisions.add(decision + " after " + stub.requests.size());
        return decision;
    };
    private final PanCredentialResolver credentials = reference -> new PanCredentialMaterial(USER, PASSWORD.toCharArray());

    private final ByteArrayOutputStream captured = new ByteArrayOutputStream();
    private PrintStream out;
    private PrintStream err;
    private Handler handler;
    private Level level;

    @BeforeAll
    static void certificates(@TempDir Path directory) throws Exception {
        first = LoopbackTlsStub.certificate(directory);
        second = LoopbackTlsStub.certificate(directory);
    }

    @AfterAll
    static void forget() {
        first = null;
        second = null;
    }

    @BeforeEach
    void open() throws Exception {
        admission = new TestEndpointAdmission();
        stub = new LoopbackTlsStub(first, request -> LoopbackTlsStub.Response.json("{}"));
        out = System.out;
        err = System.err;
        PrintStream capture = new PrintStream(captured, true);
        System.setOut(capture);
        System.setErr(capture);
        handler = new Handler() {
            @Override public void publish(LogRecord record) {
                capture.println(record.getMessage() + " " + java.util.Arrays.toString(record.getParameters()) + " "
                        + record.getThrown());
            }
            @Override public void flush() { }
            @Override public void close() { }
        };
        handler.setLevel(Level.ALL);
        Logger root = Logger.getLogger("");
        level = root.getLevel();
        root.setLevel(Level.ALL);
        root.addHandler(handler);
    }

    @AfterEach
    void close() throws Exception {
        Logger root = Logger.getLogger("");
        root.removeHandler(handler);
        root.setLevel(level);
        System.setOut(out);
        System.setErr(err);
        String logged = captured.toString(StandardCharsets.UTF_8);
        stub.close();
        admission.close();
        assertFalse(logged.contains("CANARY"), "no password or token in any log or output");
    }

    // ------------------------------------------------------------------ the jobs

    private static final class Job {
        final Map<String, Map<String, Object>> rows = new HashMap<>();
        final List<String> stored = new ArrayList<>();
        String state;
        String reason;
    }

    private interface Executor {
        void execute(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
                GateRegistryPort gates, SystemLogMeasurementRepository measurements);
    }

    private static Job job(String vendor, String role, Executor executor) {
        Job job = new Job();
        var leases = mock(JobLeaseRepository.class);
        var attempts = mock(JobStepAttemptRepository.class);
        var devices = mock(DeviceRepository.class);
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", role, vendor, "manual", Instant.now(),
                false, DeviceEnrollmentState.DRAFT, false, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", "https", "192.0.2.1", Instant.now())));
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString(), any())).thenAnswer(call -> {
            JobState to = call.getArgument(3);
            job.state = to.toString();
            job.reason = call.getArgument(6);
            return true;
        });
        when(attempts.findByJobAndStep(anyString(), anyInt())).thenReturn(List.of());
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("attempt");
        when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any())).thenReturn(true);
        List<GateRow> gateRows = GateRegistryFixtureLoader.loadFromStream(PinnedMeasurementChannelTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml")).stream().toList();
        GateRegistryPort gates = key -> gateRows.stream().filter(r -> r.key().equals(key)).toList();
        SystemLogMeasurementRepository measurements = new SystemLogMeasurementRepository() {
            @SuppressWarnings("unchecked")
            @Override public boolean record(String jobId, long epoch, String deviceId, String rowVendor, String source,
                    String summary) {
                job.stored.add(summary);
                try {
                    job.rows.put(source, JSON.readValue(summary, Map.class));
                } catch (java.io.IOException unreadable) {
                    throw new IllegalStateException(unreadable);
                }
                return true;
            }

            @Override public List<Measurement> list(Optional<String> d, Optional<String> v, Optional<String> s, int limit) {
                return List.of();
            }
        };
        executor.execute(leases, attempts, devices, gates, measurements);
        for (String summary : job.stored) assertFalse(summary.contains("CANARY"), "no secret is stored");
        return job;
    }

    private Job f5(String allowed) {
        return job("f5_bigip", "gateway", (leases, attempts, devices, gates, measurements) ->
                new F5BigIpCommandMeasurementJobExecutor(leases, attempts, devices, new PinnedF5RestChannel(trust, credentials),
                        gates, measurements, new F5BigIpCommandMeasurement.Settings(allowed))
                        .execute("job-1", 1, "device-1", stub.host(), stub.port(), "credential-ref"));
    }

    private Job apic(String allowed) {
        return job("cisco_apic", "management_server", (leases, attempts, devices, gates, measurements) ->
                new ApicCommandMeasurementJobExecutor(leases, attempts, devices, new PinnedApicRestChannel(trust, credentials),
                        gates, measurements, new ApicCommandMeasurement.Settings(allowed))
                        .execute("job-1", 1, "device-1", stub.host(), stub.port(), "credential-ref"));
    }

    private Job citrix(String allowed) {
        return job("citrix_adc", "gateway", (leases, attempts, devices, gates, measurements) ->
                new CitrixAdcCommandMeasurementJobExecutor(leases, attempts, devices,
                        new PinnedCitrixAdcRestChannel(trust, credentials), gates, measurements,
                        new CitrixAdcCommandMeasurement.Settings(allowed))
                        .execute("job-1", 1, "device-1", stub.host(), stub.port(), "credential-ref"));
    }

    private static LoopbackTlsStub.Response status(int status, Map<String, String> headers, String body) {
        return new LoopbackTlsStub.Response(status, headers, body, body.getBytes(StandardCharsets.UTF_8).length);
    }

    private static LoopbackTlsStub.Response citrixAnswer(LoopbackTlsStub.Request request) {
        if (request.line().contains("/config/login")) {
            return status(201, Map.of("Set-Cookie", "NITRO_AUTH_TOKEN=" + TOKEN + "; path=/nitro/v1"),
                    "{\"errorcode\":0,\"message\":\"Done\",\"severity\":\"NONE\"}");
        }
        if (request.line().contains("/config/logout")) return status(201, Map.of(), "");
        return LoopbackTlsStub.Response.json("{\"errorcode\":0,\"message\":\"Done\",\"severity\":\"NONE\","
                + "\"lbvserver\":[{\"name\":\"FW-TANGO-04-vs\",\"ipv46\":\"192.0.2.80\",\"port\":443}]}");
    }

    @Test
    void citrixSendsTheNamedLiteralsOnlyAndLogsOut() throws Exception {
        stub.answer = PinnedMeasurementChannelTest::citrixAnswer;
        Job run = citrix("N0a,N9,N0b");
        assertEquals("COMPLETED", run.state, String.valueOf(run.reason));
        assertEquals("CITRIX_MEASUREMENT_RECORDED", run.reason);
        assertEquals(List.of("POST /nitro/v1/config/login HTTP/1.1",
                "GET /nitro/v1/config/lbvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,m,curstate,"
                        + "backupvserver,listenpolicy,netprofile HTTP/1.1",
                "POST /nitro/v1/config/logout HTTP/1.1"), lines(), "byte for byte, the named rows only");
        assertEquals("FIRST_USE after 0", decisions.get(0));
        var login = stub.requests.get(0);
        assertEquals(Map.of("login", Map.of("username", USER, "password", PASSWORD)), JSON.readValue(login.body(), Map.class));
        assertEquals("application/json", login.headers().get("content-type"));
        assertFalse(login.headers().containsKey("authorization"));
        assertFalse(login.headers().containsKey("cookie"));
        for (var later : stub.requests.subList(1, 3)) {
            assertEquals("NITRO_AUTH_TOKEN=" + TOKEN, later.headers().get("cookie"));
        }
        assertEquals("{\"logout\":{}}", stub.requests.get(2).body());
        assertEquals("application/json", stub.requests.get(2).headers().get("content-type"));
        assertEquals("OK", run.rows.get("citrix_measure_n9").get("outcome"));
        assertEquals(1, run.rows.get("citrix_measure_n9").get("itemCount"));
        assertEquals("OK", run.rows.get("citrix_measure_n0b").get("outcome"));
        assertEquals(3, run.rows.size(), "no row for anything the setting does not name");
        for (String stored : run.stored) {
            assertFalse(stored.contains("FW-TANGO-04") || stored.contains("192.0.2."), "no value of the answer is stored");
        }
    }

    @Test
    void citrixTakesTheSessionFromTheBodyWhenNoCookieIsSetAndTheCookieWinsWhenBothAre() throws Exception {
        String bodyValue = "##" + TOKEN + "body";
        stub.answer = request -> request.line().contains("/config/login")
                ? status(201, Map.of(), "{\"errorcode\":0,\"sessionid\":\"" + bodyValue + "\"}") : citrixAnswer(request);
        Job fromBody = citrix("N0a,N9,N0b");
        assertEquals("COMPLETED", fromBody.state, String.valueOf(fromBody.reason));
        assertEquals(3, stub.requests.size());
        for (var later : stub.requests.subList(1, 3)) {
            assertEquals("NITRO_AUTH_TOKEN=" + bodyValue, later.headers().get("cookie"), "sent as it came");
        }
        assertEquals("BODY", fromBody.rows.get("citrix_measure_n0a").get("sessionForm"));
        for (String stored : fromBody.stored) assertFalse(stored.contains(TOKEN));

        stub.requests.clear();
        stub.answer = request -> request.line().contains("/config/login")
                ? status(201, Map.of("Set-Cookie", "NITRO_AUTH_TOKEN=" + TOKEN + "; path=/nitro/v1"),
                        "{\"errorcode\":0,\"sessionid\":\"" + bodyValue + "\"}") : citrixAnswer(request);
        Job both = citrix("N0a,N9,N0b");
        assertEquals("COOKIE", both.rows.get("citrix_measure_n0a").get("sessionForm"));
        assertEquals("NITRO_AUTH_TOKEN=" + TOKEN, stub.requests.get(1).headers().get("cookie"));
    }

    @Test
    void citrixStartsNoSessionWithoutOneAndSaysSoInItsOwnWord() throws Exception {
        stub.answer = request -> status(201, Map.of("Set-Cookie", "other_cookie=" + TOKEN),
                "{\"errorcode\":0,\"token\":\"" + TOKEN + "\"}");
        Job none = citrix("N0a,N9,N0b");
        assertEquals("LOGIN_ACCEPTED_NO_SESSION", none.reason);
        assertEquals(1, stub.requests.size(), "no read, no logout, no second attempt");
        var login = none.rows.get("citrix_measure_n0a");
        assertEquals("NONE", login.get("sessionForm"));
        assertEquals(List.of("other_cookie"), login.get("cookieNames"));
        assertEquals(List.of("errorcode", "token"), login.get("bodyKeyNames"));
        for (String stored : none.stored) assertFalse(stored.contains(TOKEN), "names only");

        stub.requests.clear();
        stub.answer = request -> status(201, Map.of(), "{\"errorcode\":3816,\"sessionid\":\"" + TOKEN + "\"}");
        Job challenged = citrix("N0a,N9,N0b");
        assertEquals("SESSION_START_FAILED", challenged.reason);
        assertEquals(1, stub.requests.size(), "a second-factor challenge is never continued");
    }

    @Test
    void citrixLogsOutAfterAFailedReadADroppedConnectionAndARefusedSessionThatSetACookie() {
        stub.answer = request -> request.line().startsWith("GET ") ? status(500, Map.of(), "{}") : citrixAnswer(request);
        Job failed = citrix("N0a,N9,N0b");
        assertEquals("HTTP_5XX", failed.rows.get("citrix_measure_n9").get("outcome"));
        assertEquals("POST /nitro/v1/config/logout HTTP/1.1", lines().get(2));
        assertEquals(3, stub.requests.size());

        stub.requests.clear();
        stub.answer = request -> request.line().startsWith("GET ") ? null : citrixAnswer(request);
        Job dropped = citrix("N0a,N9,N0b");
        assertEquals("CHANNEL_FAILED", dropped.rows.get("citrix_measure_n9").get("outcome"));
        assertEquals(3, stub.requests.size(), "login, the one read, logout: each once");

        stub.requests.clear();
        stub.answer = request -> request.line().contains("/config/login")
                ? status(201, Map.of("Set-Cookie", "NITRO_AUTH_TOKEN=" + TOKEN), "{\"errorcode\":354}") : citrixAnswer(request);
        Job refused = citrix("N0a,N9,N0b");
        assertEquals("FAILED", refused.state);
        assertEquals("SESSION_START_FAILED", refused.reason);
        assertEquals(List.of("POST /nitro/v1/config/login HTTP/1.1", "POST /nitro/v1/config/logout HTTP/1.1"), lines());
        assertEquals("NOT_SENT", refused.rows.get("citrix_measure_n9").get("rowState"));

        stub.requests.clear();
        stub.answer = request -> status(401, Map.of(), "{\"errorcode\":354}");
        Job unauthorized = citrix("N0a,N9,N0b");
        assertEquals("AUTH_FAILED", unauthorized.reason);
        assertEquals(1, stub.requests.size(), "no session, so nothing to log out and no second attempt");
        assertEquals("NOT_SENT", unauthorized.rows.get("citrix_measure_n0b").get("rowState"));
    }

    @Test
    void citrixRefusesAChangedCertificateBeforeTheLoginAndOpensNoConnectionWithAnEmptySetting() {
        assertEquals("CITRIX_MEASUREMENT_NOT_ALLOWED", citrix("").reason);
        assertEquals("CITRIX_MEASUREMENT_SETTING_INVALID", citrix("N0a,N9").reason);
        assertTrue(decisions.isEmpty() && stub.requests.isEmpty());

        stub.answer = PinnedMeasurementChannelTest::citrixAnswer;
        citrix("N0a,N0b");
        int sent = stub.requests.size();
        stub.present(second);
        Job changed = citrix("N0a,N9,N0b");
        assertEquals("FAILED", changed.state);
        assertEquals("CERTIFICATE_CHANGED", changed.reason);
        assertEquals(sent, stub.requests.size(), "refused in the handshake: no login, no credential, no logout");
        assertEquals(false, changed.rows.get("citrix_measure_n0a").get("commandSent"));
        assertEquals("NOT_SENT", changed.rows.get("citrix_measure_n9").get("rowState"));
        assertEquals("NOT_SENT", changed.rows.get("citrix_measure_n0b").get("rowState"));
    }

    private static LoopbackTlsStub.Response f5Answer(LoopbackTlsStub.Request request) {
        return LoopbackTlsStub.Response.json(request.line().startsWith("POST ")
                ? "{\"token\":{\"token\":\"" + TOKEN + "\",\"timeout\":1200}}" : "{\"items\":[]}");
    }

    private static LoopbackTlsStub.Response apicAnswer(LoopbackTlsStub.Request request) {
        if (request.line().contains("aaaLogin")) {
            // The real login answer carries a yes/no password-change flag (public APIC 4.0(3d) sample).
            return LoopbackTlsStub.Response.json("{\"totalCount\":\"1\",\"imdata\":[{\"aaaLogin\":{\"attributes\":{\"token\":\""
                    + TOKEN + "\",\"refreshTimeoutSeconds\":\"600\",\"changePass" + "word\":\"no\"}}}]}");
        }
        if (request.line().contains("fvCtx")) {
            // Every fvCtx carries its owner tag (Cisco model reference).
            return LoopbackTlsStub.Response.json("{\"totalCount\":\"1\",\"imdata\":[{\"fvCtx\":{\"attributes\":{"
                    + "\"dn\":\"uni/tn-FW-TANGO-04/ctx-a\",\"ownerKey\":\"\",\"ownerTag\":\"\",\"pcEnfPref\":\"enforced\"}}}]}");
        }
        return LoopbackTlsStub.Response.json("{\"totalCount\":\"0\",\"imdata\":[]}");
    }

    private List<String> lines() {
        return stub.requests.stream().map(LoopbackTlsStub.Request::line).toList();
    }

    @Test
    void f5PinsFirstSendsTheNamedLiteralsOnlyAndRefusesAChangedCertificateBeforeTheLogin() throws Exception {
        stub.answer = PinnedMeasurementChannelTest::f5Answer;
        Job run = f5("F0a,F3,F1");
        assertEquals("COMPLETED", run.state);
        assertEquals("F5_MEASUREMENT_RECORDED", run.reason);
        List<String> expected = List.of(
                "POST /mgmt/shared/authn/login HTTP/1.1",
                "GET /mgmt/tm/net/route-domain?$select=name,partition,fullPath,id,parent,strict,vlans HTTP/1.1",
                "GET /mgmt/tm/net/self?$select=name,partition,fullPath,address,vlan,floating,trafficGroup HTTP/1.1");
        assertEquals(expected, lines(), "byte for byte, the named rows only");
        assertEquals(List.of("FIRST_USE after 0", "MATCH after 1", "MATCH after 2"), decisions,
                "the pin is written in the first handshake, before the server has read any request");
        var login = stub.requests.get(0);
        assertEquals(Map.of("username", USER, "password", PASSWORD, "loginProviderName", "tmos"),
                JSON.readValue(login.body(), Map.class), "the template, escaped");
        assertEquals("application/json", login.headers().get("content-type"));
        assertFalse(login.headers().containsKey("authorization"));
        assertEquals(TOKEN, stub.requests.get(1).headers().get("x-f5-auth-token"));

        Job again = f5("F0a");
        assertEquals("COMPLETED", again.state, "the same certificate is accepted again");
        assertEquals(4, stub.requests.size());

        stub.present(second);
        Job changed = f5("F0a,F3,F1");
        assertEquals("FAILED", changed.state);
        assertEquals("CERTIFICATE_CHANGED", changed.reason);
        assertEquals(4, stub.requests.size(), "refused in the handshake: no login, no credential");
        Map<String, Object> f0a = changed.rows.get("f5_measure_f0a");
        assertEquals("TLS_REFUSED", f0a.get("outcome"));
        assertEquals("CERTIFICATE_CHANGED", f0a.get("reason"));
        assertEquals(false, f0a.get("commandSent"));
        assertEquals("NOT_SENT", changed.rows.get("f5_measure_f3").get("rowState"));
        assertEquals("NOT_SENT", changed.rows.get("f5_measure_f1").get("rowState"));
    }

    @Test
    void f5StopsWhenTheCertificateChangesBetweenTwoRequests() {
        stub.answer = request -> {
            stub.present(second);
            return f5Answer(request);
        };
        Job run = f5("F0a,F3,F1");
        assertEquals("CERTIFICATE_CHANGED", run.reason);
        assertEquals(1, stub.requests.size(), "the token never reaches the changed endpoint");
        assertEquals("NOT_SENT", run.rows.get("f5_measure_f1").get("rowState"));
    }

    @Test
    void anEmptySettingOpensNoConnection() {
        Job run = f5("");
        assertEquals("F5_MEASUREMENT_NOT_ALLOWED", run.reason);
        assertEquals("APIC_MEASUREMENT_NOT_ALLOWED", apic("").reason);
        assertTrue(decisions.isEmpty() && stub.requests.isEmpty());
    }

    @Test
    void aRedirectIsNotFollowedAndADroppedConnectionIsNotRetried() {
        stub.answer = request -> new LoopbackTlsStub.Response(302, Map.of("Location", "/elsewhere"), "", 0);
        assertEquals("SESSION_START_FAILED", f5("F0a,F3").reason);
        assertEquals(1, stub.requests.size());

        stub.answer = request -> request.line().startsWith("POST ") ? f5Answer(request) : null;
        Job dropped = f5("F0a,F3");
        assertEquals(3, stub.requests.size(), "the login and the one read, each once");
        assertEquals("CHANNEL_FAILED", dropped.rows.get("f5_measure_f3").get("outcome"));
    }

    @Test
    void apicCompletesOnDocumentedOwnerTagAndLoginFlagAndSendsItsLiterals() throws Exception {
        stub.answer = PinnedMeasurementChannelTest::apicAnswer;
        Job run = apic("A0a,A1,A0b");
        assertEquals("COMPLETED", run.state, String.valueOf(run.reason));
        assertEquals(List.of("POST /api/aaaLogin.json HTTP/1.1",
                "GET /api/class/fvCtx.json?order-by=fvCtx.dn%7Casc&page=0&page-size=500 HTTP/1.1",
                "POST /api/aaaLogout.json HTTP/1.1"), lines());
        assertEquals("FIRST_USE after 0", decisions.get(0));
        assertEquals(Map.of("aaaUser", Map.of("attributes", Map.of("name", USER, "p" + "wd", PASSWORD))),
                JSON.readValue(stub.requests.get(0).body(), Map.class));
        assertEquals("APIC-cookie=" + TOKEN, stub.requests.get(1).headers().get("cookie"));
        assertEquals(Map.of("aaaUser", Map.of("attributes", Map.of("name", USER))),
                JSON.readValue(stub.requests.get(2).body(), Map.class), "the logout carries the name only");
        assertEquals("OK", run.rows.get("apic_measure_a1").get("outcome"));
    }

    @Test
    void apicRefusesAChangedCertificateBeforeTheLoginAndDropsTheSessionOnAChangeInTheRun() {
        stub.answer = PinnedMeasurementChannelTest::apicAnswer;
        apic("A0a");
        stub.present(second);
        Job changed = apic("A0a,A1,A0b");
        assertEquals("FAILED", changed.state);
        assertEquals("CERTIFICATE_CHANGED", changed.reason);
        assertEquals(1, stub.requests.size(), "no second login");
        assertEquals(false, changed.rows.get("apic_measure_a0a").get("commandSent"));
        assertEquals("NOT_ISSUED", changed.rows.get("apic_measure_a1").get("rowState"));

        stub.present(first);
        stub.answer = request -> {
            stub.present(second);
            return apicAnswer(request);
        };
        Job midway = apic("A0a,A1,A2,A0b");
        assertEquals("CERTIFICATE_CHANGED", midway.reason);
        assertEquals(2, stub.requests.size(), "only the login: no read and no logout carry the token");
        assertEquals("CERTIFICATE_CHANGED", midway.rows.get("apic_measure_a1").get("reason"));
        assertEquals(false, midway.rows.get("apic_measure_a1").get("commandSent"));
        assertEquals("NOT_ISSUED", midway.rows.get("apic_measure_a2").get("rowState"));
        assertEquals("NOT_ISSUED", midway.rows.get("apic_measure_a0b").get("rowState"));
    }

    // ------------------------------------------------------------------ the channel's bounds

    @Test
    void theAnswerIsBoundedInSizeAndTimeAndABadTokenNeverSurfaces() {
        var channel = new PinnedF5RestChannel(trust, credentials);
        var target = new F5RestChannel.Target(stub.host(), stub.port());
        stub.answer = request -> LoopbackTlsStub.Response.json("{\"items\":[]}");
        var over = (F5RestChannel.Exchange.Answered) channel.get(target, "/a", TOKEN.toCharArray(), Duration.ofSeconds(10), 4);
        assertTrue(over.overCap());
        assertEquals(0, over.body().length);

        stub.answer = request -> new LoopbackTlsStub.Response(200, Map.of(), "{", 100);
        assertEquals(new F5RestChannel.Exchange.Failed(F5RestChannel.Failure.TIMEOUT),
                channel.get(target, "/a", TOKEN.toCharArray(), Duration.ofSeconds(3), 1024));

        int sent = stub.requests.size();
        assertEquals(new F5RestChannel.Exchange.Failed(F5RestChannel.Failure.CHANNEL_FAILED),
                channel.get(target, "/a", (TOKEN + "\r\nX: y").toCharArray(), Duration.ofSeconds(3), 1024),
                "a header value the client refuses would be quoted in its exception text: it does not leave the channel");
        assertEquals(sent, stub.requests.size());
    }
}
