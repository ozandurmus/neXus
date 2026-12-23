package com.securityexpert.nexus.ui2.worker.transport.https;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;

import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Decision;

/**
 * One {@code GET} to a management server's API (not a network device) on its pinned certificate, the pin of
 * PO_DECISION_RECORD_2026_12_23_F5_APIC_CERTIFICATE_PINNING.md: first use pins, a changed certificate ends the handshake and
 * waits for acceptance. It takes no endpoint admission, because no device session exists to protect. No redirect is followed,
 * nothing is logged and no exception or its text leaves this class (a header value can be quoted in one).
 */
public final class PinnedManagementGet {

    /** Why no HTTP answer was read. {@code CERTIFICATE_CHANGED}: refused in the handshake, no request byte was sent. */
    public enum Failure { TIMEOUT, TLS_REFUSED, CERTIFICATE_CHANGED, CHANNEL_FAILED }

    /** Either {@code failure}, or the status and the body held in memory (empty when more than the cap came). */
    public record Reply(int status, byte[] body, boolean overCap, Failure failure) {
        @Override public String toString() {
            return "Reply[status=" + status + ", overCap=" + overCap + ", failure=" + failure + "]";
        }
    }

    private final HttpsDeviceClient.CertificateObserver trust;

    public PinnedManagementGet(HttpsDeviceClient.CertificateObserver trust) {
        this.trust = Objects.requireNonNull(trust);
    }

    /** {@code timeout} bounds the whole exchange, the answer body included. */
    public Reply get(String host, int port, String pathAndQuery, Map<String, String> headers, Duration timeout, int maxBytes)
            throws InterruptedException {
        HttpsDeviceClient.Target target = new HttpsDeviceClient.Target(host, port);
        AtomicBoolean changed = new AtomicBoolean();
        long started = System.nanoTime();
        try {
            SSLContext ssl = SSLContext.getInstance("TLSv1.3");
            ssl.init(null, new TrustManager[] {new CertificatePinningTrustManager(certificate -> {
                Decision decision = trust.observe(target, certificate);
                if (decision != Decision.FIRST_USE && decision != Decision.MATCH) {
                    changed.set(true);
                    throw new CertificateException("pinned certificate changed");
                }
            })}, new SecureRandom());
            SSLParameters parameters = new SSLParameters();
            // The leaf pin is the trust, as for the appliances: the server may be addressed by IP.
            parameters.setEndpointIdentificationAlgorithm("");
            try (HttpClient client = HttpClient.newBuilder().sslContext(ssl).sslParameters(parameters)
                    .version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER)
                    .connectTimeout(Duration.ofSeconds(15)).build()) {
                HttpRequest.Builder builder = HttpRequest.newBuilder(uri(host, port, pathAndQuery)).timeout(timeout).GET();
                headers.forEach(builder::header);
                // The request timeout ends at the answer's headers; a body that stalls is cut off by closing the client.
                CompletableFuture<Void> deadline = new CompletableFuture<>();
                deadline.orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS).whenComplete((done, expired) -> {
                    if (expired != null) client.shutdownNow();
                });
                try {
                    HttpResponse<InputStream> response = client.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
                    try (InputStream in = response.body()) {
                        byte[] read = in.readNBytes(maxBytes + 1);
                        if (read.length <= maxBytes) return new Reply(response.statusCode(), read, false, null);
                        Arrays.fill(read, (byte) 0);
                        client.shutdownNow();
                        return new Reply(response.statusCode(), new byte[0], true, null);
                    }
                } finally {
                    deadline.complete(null);
                }
            }
        } catch (IOException failed) {
            if (changed.get()) return failed(Failure.CERTIFICATE_CHANGED);
            if (System.nanoTime() - started >= timeout.toNanos()) return failed(Failure.TIMEOUT);
            return failed(tls(failed) ? Failure.TLS_REFUSED : Failure.CHANNEL_FAILED);
        } catch (java.security.GeneralSecurityException | RuntimeException failed) {
            return failed(changed.get() ? Failure.CERTIFICATE_CHANGED : Failure.CHANNEL_FAILED);
        }
    }

    private static URI uri(String host, int port, String pathAndQuery) {
        return new HttpsDeviceClient.Target(host, port).uri(pathAndQuery);
    }

    private static Reply failed(Failure failure) {
        return new Reply(0, new byte[0], false, failure);
    }

    private static boolean tls(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof SSLException || cause instanceof CertificateException) return true;
        }
        return false;
    }
}
