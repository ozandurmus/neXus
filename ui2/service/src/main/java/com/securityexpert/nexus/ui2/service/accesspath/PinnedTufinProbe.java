package com.securityexpert.nexus.ui2.service.accesspath;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.security.auth.x500.X500Principal;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinConnectionLog.Event;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;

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
            ssl.init(null, new TrustManager[] {new Pinned(trust, verdict)}, new SecureRandom());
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

    private static final class Pinned extends X509ExtendedTrustManager {
        private final Trust trust;
        private final AtomicReference<HttpsCertificateTrustRepository.Acceptance> verdict;

        Pinned(Trust trust, AtomicReference<HttpsCertificateTrustRepository.Acceptance> verdict) {
            this.trust = trust;
            this.verdict = verdict;
        }

        @Override public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            if (chain == null || chain.length == 0) throw new CertificateException("missing certificate");
            HttpsCertificateTrustRepository.Acceptance acceptance;
            try {
                X509Certificate leaf = chain[0];
                acceptance = trust.check(new HttpsCertificateTrustRepository.Certificate(
                        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded())),
                        cn(leaf.getSubjectX500Principal()), cn(leaf.getIssuerX500Principal()), leaf.getNotAfter().toInstant()));
            } catch (Exception unavailable) {
                throw new CertificateException("certificate trust unavailable");
            }
            verdict.set(acceptance);
            if (acceptance != HttpsCertificateTrustRepository.Acceptance.ACCEPTED) {
                throw new CertificateException("certificate not accepted");
            }
        }

        private static String cn(X500Principal principal) throws javax.naming.InvalidNameException {
            for (Rdn rdn : new LdapName(principal.getName(X500Principal.RFC2253)).getRdns()) {
                if ("CN".equalsIgnoreCase(rdn.getType())) return String.valueOf(rdn.getValue());
            }
            return "";
        }

        @Override public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            checkServerTrusted(chain, authType);
        }

        @Override public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            checkServerTrusted(chain, authType);
        }

        @Override public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("client certificates unsupported");
        }

        @Override public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            checkClientTrusted(chain, authType);
        }

        @Override public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            checkClientTrusted(chain, authType);
        }

        @Override public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
