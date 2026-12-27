package com.securityexpert.nexus.ui2.service.splunk;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.time.Duration;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;

import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.service.tls.PinnedLeafTrustManager;

/**
 * One HTTPS request to the Splunk management port with a bearer token, on the accepted certificate only. No redirect is
 * followed and no proxy is used, one deadline covers the whole exchange, at most {@code maxBytes} of an answer are read
 * (of a refusal at most 64 KB, of a {@code 401} nothing), and nothing is logged: neither the header nor an exception text
 * leaves this class. TLS 1.2 is allowed beside 1.3, which a Splunk management port may not offer.
 */
public final class SplunkClient {

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    private static final int REFUSAL_BYTES = 64 * 1024;

    /** Asked in the TLS handshake, before any request byte: only {@code ACCEPTED} lets the token be sent. */
    public interface Trust {
        HttpsCertificateTrustRepository.Acceptance check(HttpsCertificateTrustRepository.Certificate certificate);
    }

    /** Why no answer was read. */
    public enum Failure {
        CERTIFICATE_NOT_ACCEPTED, CERTIFICATE_CHANGED, TLS_REFUSED, UNREACHABLE
    }

    /**
     * {@code failure} null: Splunk answered with {@code status}; {@code body} is what it said, never holding the token.
     * {@code truncated}: the answer was longer than the bound.
     */
    public record Reply(Failure failure, int status, boolean json, byte[] body, boolean truncated) {
        @Override public String toString() {
            return "Reply[redacted]";
        }
    }

    /**
     * {@code GET}, or {@code POST} of {@code form} when it is not null. {@code pathAndQuery} is written by the caller's code,
     * never taken from a browser. The caller zeroes {@code token}.
     */
    public Reply send(String host, int port, char[] token, Trust trust, String pathAndQuery, byte[] form, Duration deadline,
            int maxBytes) throws InterruptedException {
        return exchange(form == null ? "GET" : "POST", host, port, token, trust, pathAndQuery, form, deadline, maxBytes);
    }

    /** {@code DELETE}, with the same rules as {@link #send}. */
    public Reply delete(String host, int port, char[] token, Trust trust, String pathAndQuery, Duration deadline)
            throws InterruptedException {
        return exchange("DELETE", host, port, token, trust, pathAndQuery, null, deadline, REFUSAL_BYTES);
    }

    private Reply exchange(String method, String host, int port, char[] token, Trust trust, String pathAndQuery, byte[] form,
            Duration deadline, int maxBytes) throws InterruptedException {
        if (!pathAndQuery.startsWith("/")) throw new IllegalArgumentException("a path starts with /");
        AtomicReference<HttpsCertificateTrustRepository.Acceptance> verdict = new AtomicReference<>();
        try {
            SSLContext ssl = SSLContext.getInstance("TLS");
            ssl.init(null, new TrustManager[] {new PinnedLeafTrustManager(trust::check, verdict)}, new SecureRandom());
            SSLParameters parameters = new SSLParameters();
            parameters.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
            // The accepted leaf certificate is the trust: the server may be addressed by IP.
            parameters.setEndpointIdentificationAlgorithm("");
            try (HttpClient client = HttpClient.newBuilder().sslContext(ssl).sslParameters(parameters)
                    .version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER)
                    .proxy(HttpClient.Builder.NO_PROXY)
                    .connectTimeout(deadline.compareTo(CONNECT_TIMEOUT) < 0 ? deadline : CONNECT_TIMEOUT).build()) {
                HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("https://" + host + ":" + port + pathAndQuery))
                        .timeout(deadline).header("Accept", "application/json")
                        .header("Authorization", "Bearer " + new String(token));
                if (form == null) request.method(method, HttpRequest.BodyPublishers.noBody());
                else request.header("Content-Type", "application/x-www-form-urlencoded")
                        .method(method, HttpRequest.BodyPublishers.ofByteArray(form));
                // The request timeout ends at the headers; a body that stalls is cut off by closing the client.
                CompletableFuture<Void> expiry = new CompletableFuture<>();
                expiry.orTimeout(deadline.toMillis(), TimeUnit.MILLISECONDS).whenComplete((done, expired) -> {
                    if (expired != null) client.shutdownNow();
                });
                try {
                    HttpResponse<InputStream> response = client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
                    try (InputStream in = response.body()) {
                        boolean json = response.headers().firstValue("Content-Type").orElse("").toLowerCase(Locale.ROOT)
                                .contains("json");
                        byte[] body = new byte[0];
                        boolean truncated = false;
                        int status = response.statusCode();
                        boolean taken = status / 100 == 2;
                        if (status != 401 && status != 204) {
                            int bound = taken ? maxBytes : Math.min(maxBytes, REFUSAL_BYTES);
                            byte[] read = in.readNBytes(bound + 1);
                            truncated = read.length > bound;
                            body = truncated ? java.util.Arrays.copyOf(read, bound) : read;
                        }
                        if (truncated || !taken) client.shutdownNow();
                        if (json) body = without(body, token);
                        if (expiry.isCompletedExceptionally()) return unreached(Failure.UNREACHABLE);
                        return new Reply(null, response.statusCode(), json, body, truncated);
                    }
                } finally {
                    expiry.complete(null);
                }
            }
        } catch (IOException | GeneralSecurityException | RuntimeException failed) {
            // The exception and its text stay here: a header value can be quoted in one.
            if (verdict.get() == HttpsCertificateTrustRepository.Acceptance.NOT_ACCEPTED) {
                return unreached(Failure.CERTIFICATE_NOT_ACCEPTED);
            }
            if (verdict.get() == HttpsCertificateTrustRepository.Acceptance.CHANGED) {
                return unreached(Failure.CERTIFICATE_CHANGED);
            }
            return unreached(tls(failed) ? Failure.TLS_REFUSED : Failure.UNREACHABLE);
        }
    }

    /** The answer with every copy of the token starred out. */
    private static byte[] without(byte[] body, char[] token) {
        if (token.length == 0 || body.length < token.length) return body;
        String text = new String(body, StandardCharsets.UTF_8);
        String secret = new String(token);
        return text.contains(secret) ? text.replace(secret, "***").getBytes(StandardCharsets.UTF_8) : body;
    }

    private static Reply unreached(Failure failure) {
        return new Reply(failure, 0, false, new byte[0], false);
    }

    private static boolean tls(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof SSLException || cause instanceof CertificateException) return true;
        }
        return false;
    }
}
