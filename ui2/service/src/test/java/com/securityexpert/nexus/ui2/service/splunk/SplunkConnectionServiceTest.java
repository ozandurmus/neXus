package com.securityexpert.nexus.ui2.service.splunk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialAdministration;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialRecord;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkConnectionLog;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSettingsStore;
import com.securityexpert.nexus.ui2.platform.CredentialStoreCipher;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.CredentialKind;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.SnmpSettings;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

/**
 * The Splunk card end to end: the real credential store and the real HTTPS client against a server on the loopback address
 * that speaks TLS 1.2 only; the certificate is made at run time by the JDK's keytool.
 */
class SplunkConnectionServiceTest {

    private static final String HOST = "127.0.0.1";
    private static final String USER = "svc-synthetic";

    @TempDir
    static Path directory;
    private static HttpsServer server;
    private static String url;
    private static final List<String> REQUESTS = new CopyOnWriteArrayList<>();
    private static volatile int status = 200;
    private static volatile String body = "";
    private static volatile String contentType = "application/json; charset=UTF-8";

    private static Instant now = Instant.parse("2026-12-27T08:00:00Z");

    private static Instant tick() {
        now = now.plusSeconds(1);
        return now;
    }

    @BeforeAll
    static void start() throws Exception {
        Path pin = Files.writeString(directory.resolve("pin"), UUID.randomUUID().toString());
        Path store = directory.resolve("server.p12");
        Process keytool = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "server", "-dname", "CN=FW-TANGO-04", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "2", "-storetype", "PKCS12", "-keystore", store.toString(), "-storepass:file", pin.toString())
                .redirectErrorStream(true).redirectOutput(directory.resolve("keytool.log").toFile()).start();
        assertTrue(keytool.waitFor(60, TimeUnit.SECONDS) && keytool.exitValue() == 0);
        char[] secret = Files.readString(pin).toCharArray();
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keys.load(in, secret);
        }
        KeyManagerFactory managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, secret);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(managers.getKeyManagers(), null, null);
        server = HttpsServer.create(new InetSocketAddress(HOST, 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context) {
            @Override public void configure(HttpsParameters parameters) {
                SSLParameters ssl = getSSLContext().getDefaultSSLParameters();
                ssl.setProtocols(new String[] {"TLSv1.2"});
                parameters.setSSLParameters(ssl);
            }
        });
        server.createContext("/", exchange -> {
            REQUESTS.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " "
                    + exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] answer = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", contentType);
            if (status == 302) exchange.getResponseHeaders().set("Location", url + "/elsewhere");
            exchange.sendResponseHeaders(status, answer.length == 0 ? -1 : answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        url = "https://" + HOST + ":" + server.getAddress().getPort();
    }

    @AfterAll
    static void stop() {
        server.stop(0);
    }

    private static String context(String username) {
        return "{\"entry\":[{\"name\":\"context\",\"content\":{\"username\":\"" + username + "\",\"roles\":[\"user\"]}}]}";
    }

    @BeforeEach
    void reset() {
        REQUESTS.clear();
        status = 200;
        contentType = "application/json; charset=UTF-8";
        body = context(USER);
    }

    /** The credential tables in memory, behind the real credential store. */
    static final class Records implements CredentialRepository {
        final Map<String, CredentialRecord> rows = new LinkedHashMap<>();
        final Map<String, String> references = new LinkedHashMap<>();

        @Override public String create(String credentialId, String referenceId, String displayName, CredentialKind kind,
                String username, byte[] secret, byte[] passphrase, String keyId, boolean cp, boolean pan, String actor,
                SnmpSettings snmp) {
            Instant at = tick();
            rows.put(credentialId, new CredentialRecord(credentialId, displayName, kind, username, secret, passphrase, keyId,
                    cp, pan, actor, at, at, snmp));
            references.put(credentialId, referenceId);
            return credentialId;
        }

        @Override public Optional<CredentialRecord> findById(String credentialId) {
            return Optional.ofNullable(rows.get(credentialId));
        }

        @Override public List<CredentialRecord> findAll() {
            return new ArrayList<>(rows.values());
        }

        @Override public Optional<String> findCredentialReferenceId(String credentialId) {
            return Optional.ofNullable(references.get(credentialId));
        }

        @Override public void replaceSecret(String credentialId, byte[] secret, byte[] passphrase, String keyId, String actor,
                String username, SnmpSettings snmp) {
            CredentialRecord r = rows.get(credentialId);
            rows.put(credentialId, new CredentialRecord(credentialId, r.displayName(), r.kind(), username, secret, passphrase,
                    keyId, r.allowsCheckPoint(), r.allowsPaloAlto(), r.createdByActorFingerprint(), r.createdAt(), tick(), snmp));
        }

        @Override public boolean isCredentialReferenceInUse(String credentialReferenceId) {
            return false;
        }

        @Override public void delete(String credentialId, String credentialReferenceId, String actor) {
            rows.remove(credentialId);
            references.remove(credentialId);
        }
    }

    static final class Log implements SplunkConnectionLog {
        final List<Entry> entries = new ArrayList<>();

        @Override public void record(String actor, Event event) {
            entries.add(new Entry(event, tick()));
        }

        @Override public Optional<Entry> latest() {
            return entries.isEmpty() ? Optional.empty() : Optional.of(entries.get(entries.size() - 1));
        }

        @Override public Optional<Instant> latestRefusal() {
            return entries.stream().filter(e -> e.event() == Event.LOGIN_REFUSED).map(Entry::at).reduce((a, b) -> b);
        }
    }

    /** The pinning rule of the repository: nothing is trusted until a person accepts the certificate that was seen. */
    static final class Certificates implements SplunkConnection.Certificates {
        final List<HttpsCertificateTrustRepository.Certificate> accepted = new ArrayList<>();
        final List<HttpsCertificateTrustRepository.Certificate> pending = new ArrayList<>();

        @Override public List<HttpsCertificateTrustRepository.Entry> entries(String host, int port) {
            List<HttpsCertificateTrustRepository.Entry> entries = new ArrayList<>();
            accepted.forEach(one -> entries.add(new HttpsCertificateTrustRepository.Entry("active-" + entries.size(), one, "ACTIVE")));
            for (int i = 0; i < pending.size(); i++) {
                entries.add(new HttpsCertificateTrustRepository.Entry("pending-" + (i + 1), pending.get(i), "PENDING"));
            }
            return entries;
        }

        @Override public HttpsCertificateTrustRepository.Acceptance observe(String host, int port,
                HttpsCertificateTrustRepository.Certificate certificate, String actor) {
            if (accepted.stream().anyMatch(one -> one.fingerprintSha256().equals(certificate.fingerprintSha256()))) {
                return HttpsCertificateTrustRepository.Acceptance.ACCEPTED;
            }
            if (!pending.contains(certificate)) pending.add(certificate);
            return accepted.isEmpty() ? HttpsCertificateTrustRepository.Acceptance.NOT_ACCEPTED
                    : HttpsCertificateTrustRepository.Acceptance.CHANGED;
        }

        @Override public boolean accept(String host, int port, String pendingId, String actor) {
            int index = Integer.parseInt(pendingId.substring("pending-".length())) - 1;
            if (index < 0 || index >= pending.size()) return false;
            accepted.add(pending.remove(index));
            return true;
        }
    }

    private final Records records = new Records();
    private final Log log = new Log();
    private final Certificates certificates = new Certificates();
    private SplunkSettingsStore.Settings row;
    private final SplunkSettingsStore settings = new SplunkSettingsStore() {
        @Override public Optional<Settings> settings() {
            return Optional.ofNullable(row);
        }

        @Override public void save(String actor, Settings saved) {
            row = saved;
        }
    };
    private final CredentialStoreCipher cipher = cipher();
    private final SplunkLogins logins = new SplunkLogins(new CredentialAdministration(records, cipher, "key-1"), records,
            cipher);
    private final SplunkConnection connection = new SplunkConnection(settings, log, certificates, logins, new SplunkClient());
    private final SplunkConnectionService service = new SplunkConnectionService(settings, log, certificates, logins,
            connection);
    private final String token = (UUID.randomUUID() + "." + UUID.randomUUID()).replace("-", "");

    static CredentialStoreCipher cipher() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return CredentialStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key));
    }

    private Map<String, Object> save(String address, String secret, boolean enabled) {
        return service.save("actor", address, USER, secret.toCharArray(), "", "", enabled);
    }

    private void accept() {
        service.test("actor");
        service.accept("actor", "pending-1");
        REQUESTS.clear();
    }

    @SuppressWarnings("unchecked")
    private static Object result(Map<String, Object> answer, String field) {
        return ((Map<String, Object>) answer.get("test")).get(field);
    }

    private String storedToken() {
        assertEquals(1, records.rows.size());
        return cipher.decrypt(records.rows.values().iterator().next().encryptedSecret());
    }

    private static String json(Object answer) {
        try {
            return new ObjectMapper().writeValueAsString(answer);
        } catch (IOException impossible) {
            throw new AssertionError(impossible);
        }
    }

    @Test
    void saveStoresTheTokenInTheCredentialStoreAndNeverAnswersIt() {
        Map<String, Object> answer = save("splunk.example/en-GB/app", " " + token + "\n", false);
        assertEquals("https://splunk.example:8089", answer.get("url"));
        assertEquals("checkpoint", answer.get("index"));
        assertEquals("cp_log", answer.get("sourceType"));
        assertEquals(USER, answer.get("userName"));
        assertEquals("OFF", answer.get("state"));
        assertNotNull(answer.get("tokenSetAt"));
        assertEquals(CredentialKind.API_PASSWORD, records.rows.values().iterator().next().kind());
        assertEquals(token, storedToken(), "the white space of a paste is cut");
        assertFalse(json(answer).contains(token));
        assertFalse(json(answer).contains(row.credentialReferenceId()));

        save("splunk.example", "", true);
        assertEquals(token, storedToken(), "an empty token keeps the stored one");
        save("splunk.example", "x" + token, true);
        assertEquals("x" + token, storedToken(), "the card's own credential is rewritten, not doubled");
    }

    @Test
    void aTokenOf8192CharactersIsKeptWholeAndAnUnsendableOneIsRefused() {
        String longest = token.repeat(8192 / token.length() + 1).substring(0, 8192);
        save("splunk.example", longest, true);
        assertEquals(longest, storedToken());
        for (String bad : List.of(longest + "a", "two " + token, token + "\nInjected: 1", "\u00fc" + token)) {
            var refused = assertThrows(SplunkConnectionService.Refusal.class, () -> save("splunk.example", bad, true));
            assertEquals("TOKEN_INVALID", refused.body().get("error"));
            assertFalse(json(refused.body()).contains(token));
        }
        assertEquals(longest, storedToken());
    }

    @Test
    void addressIndexAndSourceTypeAreChecked() {
        for (String bad : List.of("", "http://splunk.example", "https://someone@splunk.example", "https://splunk.example:70000",
                "https://two words")) {
            assertThrows(SplunkConnectionService.Refusal.class, () -> save(bad, token, false), bad);
        }
        for (String bad : List.of("*", "cp*", "a b", "x | delete", "index=\"a\"", "a".repeat(129))) {
            assertThrows(SplunkConnectionService.Refusal.class,
                    () -> service.save("actor", "splunk.example", USER, token.toCharArray(), bad, "", false), bad);
            assertThrows(SplunkConnectionService.Refusal.class,
                    () -> service.save("actor", "splunk.example", USER, token.toCharArray(), "", bad, false), bad);
        }
        assertThrows(SplunkConnectionService.Refusal.class,
                () -> service.save("actor", "splunk.example", " ", token.toCharArray(), "", "", false));
        assertThrows(SplunkConnectionService.Refusal.class, () -> save("splunk.example", "", true), "on without a token");
        assertNull(row);
        service.save("actor", "splunk.example:9089", USER, token.toCharArray(), "cp.index-1", "cp:log", false);
        assertEquals(9089, row.port());
        assertEquals("cp.index-1", row.cpIndex());
        assertEquals("cp:log", row.cpSourceType());
    }

    @Test
    void noTokenIsSentBeforeThePersonAcceptsTheCertificate() {
        save(url, token, true);
        Map<String, Object> answer = service.test("actor");
        assertEquals("CERTIFICATE_NOT_ACCEPTED", result(answer, "result"));
        assertTrue(REQUESTS.isEmpty(), "no request byte, so no token, reached the server");
        assertEquals("FW-TANGO-04", certificates(answer, "pendingCertificates").get(0).get("subject"));

        service.accept("actor", "pending-1");
        answer = service.test("actor");
        assertEquals("WORKING", result(answer, "result"));
        assertEquals(true, result(answer, "userMatches"));
        assertEquals("WORKING", answer.get("state"));
        assertEquals(List.of("GET /services/authentication/current-context?output_mode=json Bearer " + token), REQUESTS);
        assertFalse(json(answer).contains(token));

        REQUESTS.clear();
        // Another server behind the same address: its certificate waits beside the accepted one, and both are good after.
        var shown = certificates.accepted.set(0, new HttpsCertificateTrustRepository.Certificate("b".repeat(64),
                "FW-JULIET-06", "FW-JULIET-06", Instant.parse("2030-01-01T00:00:00Z")));
        answer = service.test("actor");
        assertEquals("CERTIFICATE_CHANGED", result(answer, "result"));
        assertTrue(REQUESTS.isEmpty());
        assertEquals(shown.fingerprintSha256(), certificates(answer, "pendingCertificates").get(0).get("fingerprintSha256"));
        answer = service.accept("actor", "pending-1");
        assertEquals(List.of("b".repeat(64), shown.fingerprintSha256()),
                certificates(answer, "acceptedCertificates").stream().map(one -> one.get("fingerprintSha256")).toList());
        assertEquals(List.of(), certificates(answer, "pendingCertificates"));
        assertEquals("WORKING", result(service.test("actor"), "result"));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> certificates(Map<String, Object> view, String which) {
        return (List<Map<String, Object>>) view.get(which);
    }

    @Test
    void anotherUserNameStillWorksAndIsSaidSo() {
        save(url, token, true);
        accept();
        body = context("someone-else");
        Map<String, Object> answer = service.test("actor");
        assertEquals("WORKING", result(answer, "result"));
        assertEquals(false, result(answer, "userMatches"));
        assertEquals("WORKING", answer.get("state"));
        assertEquals(false, ((Map<?, ?>) answer.get("lastTest")).get("userMatches"));
        assertFalse(json(answer).contains("someone-else"));
    }

    @Test
    void aRefusedTokenIsSentOnceUntilATokenIsSavedAgain() throws Exception {
        save(url, token, true);
        accept();
        status = 401;
        Map<String, Object> answer = service.test("actor");
        assertEquals("LOGIN_REFUSED", result(answer, "result"));
        assertEquals(true, result(answer, "sent"));
        assertEquals("FAILING", answer.get("state"));
        status = 200;
        answer = service.test("actor");
        assertEquals("LOGIN_REFUSED", result(answer, "result"));
        assertEquals(false, result(answer, "sent"));
        save("localhost:" + server.getAddress().getPort(), "", true);
        assertEquals(false, result(service.test("actor"), "sent"), "another address does not free a refused token");
        assertEquals(SplunkConnection.Status.LOGIN_REFUSED,
                connection.send("actor", "/services/search/jobs/export", new byte[0], Duration.ofSeconds(20), 100).status());
        assertEquals(1, REQUESTS.size(), "nor does the next sender get it out");
        assertEquals(1, log.entries.stream().filter(e -> e.event() == SplunkConnectionLog.Event.LOGIN_REFUSED).count());

        save(url, token + "x", true);
        assertEquals("WORKING", result(service.test("actor"), "result"));
        assertEquals(2, REQUESTS.size());
    }

    @Test
    void everyOtherAnswerIsNamedAndNoRedirectIsFollowed() {
        save(url, token, true);
        accept();
        status = 403;
        assertEquals("NO_PERMISSION", result(service.test("actor"), "result"));
        for (int code : List.of(302, 404, 500)) {
            status = code;
            assertEquals("UNEXPECTED_ANSWER", result(service.test("actor"), "result"), String.valueOf(code));
        }
        assertEquals(4, REQUESTS.size(), "the redirect was not followed");
        status = 200;
        for (String other : List.of("{}", "{\"entry\":[]}", "{\"entry\":[{\"content\":{\"username\":\"\"}}]}", "<html/>")) {
            body = other;
            assertEquals("UNEXPECTED_ANSWER", result(service.test("actor"), "result"), other);
        }
        body = context(USER);
        contentType = "text/html";
        assertEquals("UNEXPECTED_ANSWER", result(service.test("actor"), "result"));
    }

    @Test
    void theNextLaneSendsNothingWhileOffAndReadsNoMoreThanItsBound() throws Exception {
        save(url, token, false);
        accept();
        assertEquals(SplunkConnection.Status.OFF,
                connection.send("actor", "/services/x", null, Duration.ofSeconds(20), 10).status());
        assertTrue(REQUESTS.isEmpty());
        save(url, "", true);
        var answer = connection.send("actor", "/services/x", "a=1".getBytes(StandardCharsets.UTF_8), Duration.ofSeconds(20), 10);
        assertEquals(SplunkConnection.Status.ANSWERED, answer.status());
        assertEquals(10, answer.body().length);
        assertTrue(answer.truncated());
        assertEquals(List.of("POST /services/x Bearer " + token), REQUESTS);
    }

    @Test
    void nothingListeningIsNotReachable() throws IOException {
        int closed;
        try (ServerSocket socket = new ServerSocket()) {
            socket.bind(new InetSocketAddress(HOST, 0));
            closed = socket.getLocalPort();
        }
        save(HOST + ":" + closed, token, true);
        assertEquals("UNREACHABLE", result(service.test("actor"), "result"));
    }

    @Test
    void aReplayViewerIsRefusedWhateverItsRolesSay() {
        var card = mock(SplunkConnectionService.class);
        var rbac = mock(RbacEvaluator.class);
        var controller = new SplunkConnectionController(card, new ActionRegistry(false), rbac);
        var request = new MockHttpServletRequest("GET", "/api/v2/config/splunk");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        assertEquals(403, controller.settings(request).getStatusCode().value());
        assertEquals(403, controller.test(request).getStatusCode().value());
        verifyNoInteractions(card, rbac);
    }
}
