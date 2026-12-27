package com.securityexpert.nexus.ui2.service.splunk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import java.io.InputStream;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.credential.CredentialAdministration;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSearchLog;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSettingsStore;
import com.securityexpert.nexus.ui2.platform.CredentialStoreCipher;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

/**
 * The search job and its bounds against a server on the loopback address that answers like Splunk's REST interface; the
 * certificate is made at run time by the JDK's keytool. Synthetic data only.
 */
class SplunkSearchServiceTest {

    private static final String HOST = "127.0.0.1";
    private static final String SEARCH = "index=checkpoint src=192.0.2.10 | stats count by dest";

    @TempDir
    static Path directory;
    private static HttpsServer server;
    private static final List<String> REQUESTS = new CopyOnWriteArrayList<>();
    private static final List<String> FORMS = new CopyOnWriteArrayList<>();
    private static volatile int createStatus;
    private static volatile String createBody;
    private static volatile String jobContent;
    /** The CSV pages of the results, by offset. */
    private static volatile Map<Integer, String> pages;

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
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        server.createContext("/", exchange -> {
            String method = exchange.getRequestMethod();
            String path = exchange.getRequestURI().getPath();
            String query = String.valueOf(exchange.getRequestURI().getQuery());
            REQUESTS.add(method + " " + path);
            String form = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            int status = 200;
            String type = "application/json";
            String body = "{}";
            if (method.equals("POST")) {
                FORMS.add(URLDecoder.decode(form, StandardCharsets.UTF_8));
                status = createStatus;
                body = createBody;
            } else if (path.endsWith("/results")) {
                int offset = Integer.parseInt(query.replaceAll(".*offset=(\\d+).*", "$1"));
                type = "text/csv";
                body = pages.getOrDefault(offset, "");
            } else if (method.equals("GET")) {
                body = "{\"entry\":[{\"content\":" + jobContent + "}]}";
            }
            byte[] answer = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", type);
            exchange.sendResponseHeaders(status, answer.length == 0 ? -1 : answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
    }

    @AfterAll
    static void stop() {
        server.stop(0);
    }

    private static String done(int resultCount) {
        return "{\"isDone\":true,\"isFailed\":false,\"dispatchState\":\"DONE\",\"resultCount\":" + resultCount + "}";
    }

    @BeforeEach
    void reset() {
        REQUESTS.clear();
        FORMS.clear();
        createStatus = 201;
        createBody = "{\"sid\":\"1700000000.7\"}";
        jobContent = done(3);
        // A server that gives fewer rows per page than asked for, with other columns on the second page.
        pages = Map.of(0, "dest,count\n198.51.100.2,9\n\"=cmd,\"\"x\"\"\",10\n", 2, "count,note,dest\n2,\"two\nlines\",\n");
    }

    private final SplunkConnectionServiceTest.Certificates certificates = new SplunkConnectionServiceTest.Certificates();
    private final List<String> audit = new CopyOnWriteArrayList<>();
    private final SplunkSearchLog searchLog = (actor, result, period, length, rows) ->
            audit.add(actor + " " + result + " " + period + " " + length + " " + rows);
    private final String token = (UUID.randomUUID() + "." + UUID.randomUUID()).replace("-", "");
    private final SplunkConnection connection = connection();

    private SplunkConnection connection() {
        var records = new SplunkConnectionServiceTest.Records();
        CredentialStoreCipher cipher = SplunkConnectionServiceTest.cipher();
        var logins = new SplunkLogins(new CredentialAdministration(records, cipher, "key-1"), records, cipher);
        String reference = logins.save("actor", null, "svc-synthetic", token.toCharArray());
        var settings = new SplunkSettingsStore() {
            @Override public Optional<Settings> settings() {
                return Optional.of(new Settings(HOST, server.getAddress().getPort(), true, "svc-synthetic", "checkpoint",
                        "cp_log", reference));
            }

            @Override public void save(String actor, Settings saved) {
                throw new UnsupportedOperationException();
            }
        };
        var made = new SplunkConnection(settings, new SplunkConnectionServiceTest.Log(), certificates, logins,
                new SplunkClient());
        try {
            made.send("actor", "/services/x", null, Duration.ofSeconds(20), 10);
        } catch (InterruptedException interrupted) {
            throw new AssertionError(interrupted);
        }
        certificates.accept(HOST, server.getAddress().getPort(), "pending-1", "actor");
        return made;
    }

    private SplunkSearchService service(int rows, Duration held) {
        var limits = new SplunkSearchJob.Limits(Duration.ofSeconds(60), rows, 1024 * 1024, Duration.ofMillis(20),
                Duration.ofMillis(50));
        return new SplunkSearchService(connection, searchLog, limits, held);
    }

    private static Map<String, Object> finished(SplunkSearchService service, String actor, Map<String, Object> started)
            throws InterruptedException {
        for (int i = 0; i < 600; i++) {
            Map<String, Object> view = service.read(actor, (String) started.get("id"), null, false);
            if (!"RUNNING".equals(view.get("state"))) return view;
            Thread.sleep(20);
        }
        throw new AssertionError("the search did not end");
    }

    private void awaitRequest(String request) throws InterruptedException {
        for (int i = 0; i < 600 && !REQUESTS.contains(request); i++) Thread.sleep(20);
        assertTrue(REQUESTS.contains(request), REQUESTS.toString());
    }

    private void awaitAudit(int rows) throws InterruptedException {
        for (int i = 0; i < 600 && audit.size() < rows; i++) Thread.sleep(20);
        assertEquals(rows, audit.size(), audit.toString());
    }

    @Test
    void oneJobIsCreatedReadInPagesAndDeleted() throws Exception {
        try (var service = service(100, Duration.ofMinutes(10))) {
            REQUESTS.clear();
            Map<String, Object> view = finished(service, "actor", service.start("actor", SEARCH, "7d", null, null));
            assertEquals("DONE", view.get("state"));
            assertEquals(List.of("dest", "count", "note"), view.get("columns"));
            assertEquals(3, view.get("totalRows"));
            assertEquals(Boolean.TRUE, view.get("whole"));
            assertEquals(List.of(), view.get("notes"));
            awaitRequest("DELETE /services/search/jobs/1700000000.7");
            assertEquals(List.of("POST /services/search/jobs", "GET /services/search/jobs/1700000000.7",
                    "GET /services/search/v2/jobs/1700000000.7/results",
                    "GET /services/search/v2/jobs/1700000000.7/results",
                    "DELETE /services/search/jobs/1700000000.7"), REQUESTS);
            assertTrue(FORMS.get(0).contains("search=search " + SEARCH + "&earliest_time=-7d&latest_time=now"), FORMS.get(0));

            // All rows are sorted before the first ones are shown; empty cells stay at the end.
            @SuppressWarnings("unchecked")
            var sorted = (List<List<String>>) service.read("actor", (String) view.get("id"), 1, false).get("rows");
            assertEquals(List.of("2", "9", "10"), sorted.stream().map(r -> r.get(1)).toList());
            @SuppressWarnings("unchecked")
            var reversed = (List<List<String>>) service.read("actor", (String) view.get("id"), 0, true).get("rows");
            assertEquals("", reversed.get(2).get(0));

            var csv = new StringWriter();
            service.download("actor", (String) view.get("id")).write(csv);
            assertEquals("dest,count,note\r\n198.51.100.2,9,\r\n\"'=cmd,\"\"x\"\"\",10,\r\n,2,\"two\nlines\"\r\n",
                    csv.toString());

            // Another person cannot read it, and the audit rows hold no search text.
            assertThrows(SplunkSearchService.Refusal.class,
                    () -> service.read("other", (String) view.get("id"), null, false));
            awaitAudit(2);
            assertEquals(List.of("actor STARTED 7d " + SEARCH.length() + " null",
                    "actor DONE 7d " + SEARCH.length() + " 3"), audit);
            assertFalse(view.toString().contains(token));
        }
    }

    @Test
    void aDifferenceInTheCountAndTheRowBoundAreSaid() throws Exception {
        jobContent = done(5);
        try (var service = service(100, Duration.ofMinutes(10))) {
            Map<String, Object> view = finished(service, "actor", service.start("actor", SEARCH, "24h", null, null));
            assertEquals(Boolean.FALSE, view.get("whole"));
            assertEquals(List.of("The result is cut: 3 of 5 rows were read."), view.get("notes"));
        }
        jobContent = done(3);
        try (var service = service(2, Duration.ofMinutes(10))) {
            Map<String, Object> view = finished(service, "actor", service.start("actor", SEARCH, "range",
                    "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"));
            assertEquals(2, view.get("totalRows"));
            assertTrue(view.get("notes").toString().contains("Only the first 2 rows are kept"), view.toString());
        }
    }

    @Test
    void splunksOwnWordsAreShownWithoutItsAddressAndAFailedJobIsDeleted() throws Exception {
        try (var service = service(100, Duration.ofMinutes(10))) {
            createStatus = 400;
            createBody = "{\"messages\":[{\"type\":\"FATAL\",\"text\":\"Unknown term at https://" + HOST
                    + ":8089/x and " + HOST + " " + token + "\"}]}";
            Map<String, Object> view = finished(service, "actor", service.start("actor", SEARCH, "24h", null, null));
            assertEquals("FAILED", view.get("state"));
            assertEquals("Splunk: Unknown term at (address) and (address) ***", view.get("message"));

            createStatus = 201;
            createBody = "{\"sid\":\"1700000000.7\"}";
            jobContent = "{\"isDone\":true,\"isFailed\":true,\"messages\":[{\"type\":\"ERROR\",\"text\":\"disk full\"}]}";
            REQUESTS.clear();
            view = finished(service, "actor", service.start("actor", SEARCH, "24h", null, null));
            assertEquals("Splunk: disk full", view.get("message"));
            awaitRequest("DELETE /services/search/jobs/1700000000.7");
        }
    }

    @Test
    void cancelDeletesTheJobAndThePersonAndTotalBoundsHold() throws Exception {
        jobContent = "{\"isDone\":false,\"dispatchState\":\"RUNNING\"}";
        try (var service = service(100, Duration.ofMinutes(10))) {
            String first = (String) service.start("actor", SEARCH, "24h", null, null).get("id");
            assertEquals("ALREADY_RUNNING", assertThrows(SplunkSearchService.Refusal.class,
                    () -> service.start("actor", SEARCH, "24h", null, null)).body().get("error"));
            String second = (String) service.start("second", SEARCH, "24h", null, null).get("id");
            assertEquals("BUSY", assertThrows(SplunkSearchService.Refusal.class,
                    () -> service.start("third", SEARCH, "24h", null, null)).body().get("error"));
            awaitRequest("GET /services/search/jobs/1700000000.7");
            assertEquals("CANCELLED", service.cancel("actor", first).get("state"));
            service.cancel("second", second);
            awaitRequest("DELETE /services/search/jobs/1700000000.7");
            awaitAudit(4);
            assertEquals(2, audit.stream().filter(row -> row.contains(" CANCELLED ")).count(), audit.toString());
        }
    }

    @Test
    void aRefusedSearchSendsNothingAndAResultIsDroppedAfterItsTime() throws Exception {
        try (var service = service(100, Duration.ofMillis(300))) {
            REQUESTS.clear();
            var refused = assertThrows(SplunkSearchService.Refusal.class,
                    () -> service.start("actor", "index=a | delete", "24h", null, null));
            assertEquals("SEARCH_REFUSED", refused.body().get("error"));
            assertTrue(REQUESTS.isEmpty());
            assertEquals(List.of("actor REFUSED 24h 16 null"), audit);
            assertEquals("PERIOD_INVALID", assertThrows(SplunkSearchService.Refusal.class,
                    () -> service.start("actor", SEARCH, "range", "2026-12-02T00:00:00Z", "2026-12-01T00:00:00Z"))
                    .body().get("error"));

            Map<String, Object> view = finished(service, "actor", service.start("actor", SEARCH, "24h", null, null));
            Thread.sleep(800);
            assertEquals("RESULT_GONE", assertThrows(SplunkSearchService.Refusal.class,
                    () -> service.read("actor", (String) view.get("id"), null, false)).body().get("error"));
        }
    }

    @Test
    void aReplayViewerIsRefusedOnEveryRoute() {
        var search = mock(SplunkSearchService.class);
        var rbac = mock(RbacEvaluator.class);
        var controller = new SplunkSearchController(search, new ActionRegistry(false), rbac);
        var request = new MockHttpServletRequest("GET", SplunkSearchController.BASE);
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        var statuses = new ArrayList<Integer>();
        statuses.add(controller.current(request).getStatusCode().value());
        statuses.add(controller.start(new SplunkSearchController.StartRequest(SEARCH, "24h", null, null), request)
                .getStatusCode().value());
        statuses.add(controller.read("id", null, null, request).getStatusCode().value());
        statuses.add(controller.cancel("id", request).getStatusCode().value());
        statuses.add(controller.download("id", request).getStatusCode().value());
        assertEquals(List.of(403, 403, 403, 403, 403), statuses);
        verifyNoInteractions(search, rbac);
    }
}
