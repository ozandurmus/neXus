package com.securityexpert.nexus.ui2.service.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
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

import com.securityexpert.nexus.ui2.persistence.accesspath.TufinConnectionLog.Event;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Acceptance;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

/** The test request over real TLS on the loopback address; the certificate is made at run time by the JDK's keytool. */
class PinnedTufinProbeTest {

    @TempDir
    static Path directory;
    private static HttpsServer server;
    private static final List<String> REQUESTS = new CopyOnWriteArrayList<>();
    private static volatile int status = 200;
    private static volatile String body = "";

    private final String password = UUID.randomUUID().toString();
    private final List<HttpsCertificateTrustRepository.Certificate> seen = new ArrayList<>();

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
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(managers.getKeyManagers(), null, null);
        server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        server.createContext("/", exchange -> {
            REQUESTS.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " "
                    + exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] answer = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            if (status == 401) exchange.getResponseHeaders().set("WWW-Authenticate", "Basic realm=\"synthetic\"");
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

    @BeforeEach
    void reset() {
        REQUESTS.clear();
        status = 200;
        body = "{\"devices\":{\"count\":2,\"total\":12,\"device\":[{},{}]}}";
    }

    private TufinProbe.Result ask(int port, Acceptance verdict) throws InterruptedException {
        return new PinnedTufinProbe(Duration.ofSeconds(20)).devices(InetAddress.getLoopbackAddress().getHostAddress(), port,
                "synthetic-reader", password.toCharArray(), certificate -> {
                    seen.add(certificate);
                    return verdict;
                });
    }

    private TufinProbe.Result ask(Acceptance verdict) throws InterruptedException {
        return ask(server.getAddress().getPort(), verdict);
    }

    @Test
    void anUnacceptedOrChangedCertificateEndsTheHandshakeBeforeAnyRequest() throws Exception {
        assertEquals(Event.CERTIFICATE_NOT_ACCEPTED, ask(Acceptance.NOT_ACCEPTED).event());
        assertEquals(Event.CERTIFICATE_CHANGED, ask(Acceptance.CHANGED).event());
        assertTrue(REQUESTS.isEmpty(), "no request byte, so no login, reached the server");
        assertEquals("FW-TANGO-04", seen.get(0).subjectCn());
        assertEquals(64, seen.get(0).fingerprintSha256().length());
    }

    @Test
    void anAcceptedCertificateSendsTheOneRequestAndReadsTheCount() throws Exception {
        TufinProbe.Result result = ask(Acceptance.ACCEPTED);
        assertEquals(Event.WORKING, result.event());
        assertEquals(12, result.devices());
        String basic = Base64.getEncoder()
                .encodeToString(("synthetic-reader:" + password).getBytes(StandardCharsets.UTF_8));
        assertEquals(List.of("GET /securetrack/api/devices Basic " + basic), REQUESTS);
    }

    @Test
    void aRefusedLoginAndAMissingPermissionAreAskedOnce() throws Exception {
        status = 401;
        assertEquals(Event.LOGIN_REFUSED, ask(Acceptance.ACCEPTED).event());
        assertEquals(1, REQUESTS.size());
        status = 403;
        assertEquals(Event.NO_PERMISSION, ask(Acceptance.ACCEPTED).event());
        status = 500;
        assertEquals(Event.UNEXPECTED_ANSWER, ask(Acceptance.ACCEPTED).event());
        assertEquals(3, REQUESTS.size());
    }

    @Test
    void anAnswerThatIsNotADeviceListIsNotWorking() throws Exception {
        body = "<html>sign in</html>";
        assertEquals(Event.UNEXPECTED_ANSWER, ask(Acceptance.ACCEPTED).event());
        assertEquals(3, PinnedTufinProbe.read("{\"devices\":{\"device\":[{},{},{}]}}".getBytes(StandardCharsets.UTF_8)).devices());
        assertNull(PinnedTufinProbe.read("{\"devices\":{}}".getBytes(StandardCharsets.UTF_8)).devices());
    }

    @Test
    void nothingListeningIsNotReachable() throws IOException, InterruptedException {
        int closed;
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            closed = socket.getLocalPort();
        }
        assertEquals(Event.UNREACHABLE, ask(closed, Acceptance.ACCEPTED).event());
    }
}
