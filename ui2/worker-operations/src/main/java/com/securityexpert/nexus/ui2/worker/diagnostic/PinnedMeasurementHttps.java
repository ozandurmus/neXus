package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.net.ssl.SSLException;

import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Decision;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;
import com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient;

/**
 * What the F5 BIG-IP and APIC measurement channels share (PO_DECISION_RECORD_2026_12_23_F5_APIC_CERTIFICATE_PINNING.md): one
 * request on the existing {@link HttpsDeviceClient} and its endpoint certificate pin, with one difference from the other
 * appliance callers -- a changed certificate always ends the handshake here, whatever the device's strict setting says. There
 * is no trust mechanism of its own: the first-use pin, the pending entry for a changed certificate and its acceptance are the
 * existing {@code https_endpoint_cert_trust} ones. Nothing is logged, and no exception or its text leaves this class (a header
 * value can be quoted in one), except the worker's own admission and lease signals.
 */
final class PinnedMeasurementHttps {
    /** Why no HTTP answer was read. {@code CERTIFICATE_CHANGED}: refused in the handshake, no request byte was sent. */
    enum Failure { TIMEOUT, TLS_REFUSED, CERTIFICATE_CHANGED, CHANNEL_FAILED }

    /** One request's end: {@code reply} or {@code failure}, never both. */
    record Result(HttpsDeviceClient.OnceReply reply, Failure failure) {
    }

    private final HttpsDeviceClient.CertificateObserver trust;

    PinnedMeasurementHttps(HttpsDeviceClient.CertificateObserver trust) {
        this.trust = Objects.requireNonNull(trust);
    }

    Result send(String host, int port, String method, String pathAndQuery, Map<String, String> headers, byte[] body,
            Duration timeout, int maxBytes) {
        AtomicBoolean changed = new AtomicBoolean();
        HttpsDeviceClient client = new HttpsDeviceClient((target, certificate) -> {
            Decision decision = trust.observe(target, certificate);
            if (decision != Decision.WARN && decision != Decision.REFUSE) return decision;
            changed.set(true);
            return Decision.REFUSE;
        });
        long started = System.nanoTime();
        try {
            return new Result(client.once(new HttpsDeviceClient.Target(host, port), method, pathAndQuery, headers, body, timeout,
                    maxBytes), null);
        } catch (IOException failed) {
            EndpointRuntime.rethrow(failed);
            if (changed.get()) return failed(Failure.CERTIFICATE_CHANGED);
            if (System.nanoTime() - started >= timeout.toNanos()) return failed(Failure.TIMEOUT);
            return failed(tlsRefusal(failed) ? Failure.TLS_REFUSED : Failure.CHANNEL_FAILED);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return failed(Failure.CHANNEL_FAILED);
        } catch (RuntimeException failed) {
            EndpointRuntime.rethrow(failed);
            return failed(changed.get() ? Failure.CERTIFICATE_CHANGED : Failure.CHANNEL_FAILED);
        }
    }

    private static Result failed(Failure failure) {
        return new Result(null, failure);
    }

    private static boolean tlsRefusal(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof SSLException || cause instanceof CertificateException) return true;
        }
        return false;
    }

    /**
     * A request body template with its {@code <USER>} and {@code <SECRET>} placeholders filled, JSON-escaped, as UTF-8. The
     * secret never becomes a {@code String}; every intermediate copy is wiped here, the returned bytes by the caller.
     */
    static byte[] body(String template, String user, char[] secret) {
        char[] escapedUser = jsonEscaped(user.toCharArray());
        char[] escapedSecret = secret == null ? new char[0] : jsonEscaped(secret);
        int userAt = template.indexOf("<USER>");
        int secretAt = template.indexOf("<SECRET>");
        if (userAt < 0 || (secretAt >= 0 && secretAt < userAt)) throw new IllegalStateException("unknown body template");
        CharBuffer filled = CharBuffer.allocate(template.length() + escapedUser.length + escapedSecret.length);
        filled.put(template, 0, userAt).put(escapedUser);
        int from = userAt + "<USER>".length();
        if (secretAt >= 0) {
            filled.put(template, from, secretAt).put(escapedSecret);
            from = secretAt + "<SECRET>".length();
        }
        filled.put(template, from, template.length()).flip();
        ByteBuffer encoded = StandardCharsets.UTF_8.encode(filled);
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        Arrays.fill(encoded.array(), (byte) 0);
        Arrays.fill(filled.array(), '\0');
        Arrays.fill(escapedSecret, '\0');
        return bytes;
    }

    /** The characters of a JSON string value, without the quotes; the working buffer is wiped. */
    private static char[] jsonEscaped(char[] value) {
        char[] out = new char[value.length * 6];
        int length = 0;
        for (char c : value) {
            if (c == '"' || c == '\\') {
                out[length++] = '\\';
                out[length++] = c;
            } else if (c < 0x20) {
                out[length++] = '\\';
                out[length++] = 'u';
                out[length++] = '0';
                out[length++] = '0';
                out[length++] = Character.forDigit(c >> 4, 16);
                out[length++] = Character.forDigit(c & 0xf, 16);
            } else {
                out[length++] = c;
            }
        }
        char[] escaped = Arrays.copyOf(out, length);
        Arrays.fill(out, '\0');
        return escaped;
    }
}
