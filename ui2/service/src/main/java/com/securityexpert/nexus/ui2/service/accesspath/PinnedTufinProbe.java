package com.securityexpert.nexus.ui2.service.accesspath;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinConnectionLog.Event;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.service.tls.PinnedLeafTrustManager;

/**
 * {@code GET /securetrack/api/devices} on the accepted certificate of the configured endpoint. One request: a refused login is
 * never sent again, no redirect is followed, nothing is logged, and neither the header nor the answer leaves this class. Only
 * the number of devices is read from the answer.
 */
final class PinnedTufinProbe implements TufinProbe {

    static final String PATH = "/securetrack/api/devices";
    static final Duration TIMEOUT = Duration.ofSeconds(30);
    static final int MAX_BYTES = 10 * 1024 * 1024;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final Duration timeout;

    PinnedTufinProbe() {
        this(TIMEOUT);
    }

    PinnedTufinProbe(Duration timeout) {
        this.timeout = timeout;
    }

    @Override
    public Result devices(String host, int port, String username, char[] password, Trust trust) throws InterruptedException {
        AtomicReference<HttpsCertificateTrustRepository.Acceptance> verdict = new AtomicReference<>();
        try {
            SSLContext ssl = SSLContext.getInstance("TLSv1.3");
            ssl.init(null, new TrustManager[] {new PinnedLeafTrustManager(trust::check, verdict)}, new SecureRandom());
            SSLParameters parameters = new SSLParameters();
            // The accepted leaf certificate is the trust: the server may be addressed by IP.
            parameters.setEndpointIdentificationAlgorithm("");
            try (HttpClient client = HttpClient.newBuilder().sslContext(ssl).sslParameters(parameters)
                    .version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER)
                    .connectTimeout(Duration.ofSeconds(10)).build()) {
                HttpRequest request = HttpRequest
                        .newBuilder(URI.create("https://" + host + (port == 443 ? "" : ":" + port) + PATH))
                        .timeout(timeout).header("Accept", "application/json")
                        .header("Authorization", basic(username, password)).GET().build();
                // The request timeout ends at the headers; a body that stalls is cut off by closing the client.
                CompletableFuture<Void> deadline = new CompletableFuture<>();
                deadline.orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS).whenComplete((done, expired) -> {
                    if (expired != null) client.shutdownNow();
                });
                try {
                    HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
                    try (InputStream in = response.body()) {
                        if (response.statusCode() != 200) client.shutdownNow();
                        return answer(response, in, client);
                    }
                } finally {
                    deadline.complete(null);
                }
            }
        } catch (IOException | GeneralSecurityException | RuntimeException failed) {
            // The exception and its text stay here: a header value can be quoted in one.
            if (verdict.get() == HttpsCertificateTrustRepository.Acceptance.NOT_ACCEPTED) {
                return new Result(Event.CERTIFICATE_NOT_ACCEPTED, null);
            }
            if (verdict.get() == HttpsCertificateTrustRepository.Acceptance.CHANGED) {
                return new Result(Event.CERTIFICATE_CHANGED, null);
            }
            return new Result(tls(failed) ? Event.TLS_REFUSED : Event.UNREACHABLE, null);
        }
    }

    private static Result answer(HttpResponse<InputStream> response, InputStream in, HttpClient client) throws IOException {
        int status = response.statusCode();
        if (status == 401) return new Result(Event.LOGIN_REFUSED, null);
        if (status == 403) return new Result(Event.NO_PERMISSION, null);
        if (status != 200) return new Result(Event.UNEXPECTED_ANSWER, null);
        boolean json = response.headers().firstValue("Content-Type").orElse("").toLowerCase(java.util.Locale.ROOT)
                .contains("json");
        byte[] body = in.readNBytes(MAX_BYTES + 1);
        try {
            if (body.length > MAX_BYTES) {
                client.shutdownNow();
                return new Result(json ? Event.WORKING : Event.UNEXPECTED_ANSWER, null);
            }
            return read(body);
        } finally {
            Arrays.fill(body, (byte) 0);
        }
    }

    /** Working only for an answer that is a device list; the count is the server's total, else the listed entries. */
    static Result read(byte[] body) {
        try {
            JsonNode root = MAPPER.readTree(body);
            JsonNode devices = root == null ? null : root.get("devices");
            if (devices == null) return new Result(Event.UNEXPECTED_ANSWER, null);
            Integer count = null;
            if (devices.isArray()) {
                count = devices.size();
            } else if (devices.path("total").canConvertToInt()) {
                count = devices.path("total").asInt();
            } else if (devices.has("device")) {
                JsonNode list = devices.get("device");
                count = list.isArray() ? list.size() : 1;
            }
            return new Result(Event.WORKING, count);
        } catch (IOException unreadable) {
            return new Result(Event.UNEXPECTED_ANSWER, null);
        }
    }

    private static String basic(String username, char[] password) {
        byte[] user = (username + ":").getBytes(StandardCharsets.UTF_8);
        var encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
        byte[] pair = Arrays.copyOf(user, user.length + encoded.remaining());
        encoded.get(pair, user.length, encoded.remaining());
        try {
            return "Basic " + Base64.getEncoder().encodeToString(pair);
        } finally {
            Arrays.fill(pair, (byte) 0);
            Arrays.fill(encoded.array(), (byte) 0);
        }
    }

    private static boolean tls(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof SSLException || cause instanceof CertificateException) return true;
        }
        return false;
    }
}
