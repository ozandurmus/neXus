package com.securityexpert.nexus.ui2.worker.transport.xmlapi;

import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import java.io.IOException;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.channels.UnresolvedAddressException;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.function.LongConsumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.SSLException;

import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;

/**
 * Bounded retry for the PAN {@code type=keygen} request. A firewall under load can time out or
 * answer without a usable key; the same request is repeated a few times with backoff. It never
 * refuses anything: a device that answers with an explicit rejection (for example bad
 * credentials) is returned at once, unchanged, and is never repeated. If every attempt fails,
 * the caller gets a {@link XmlApiResult.Failed} whose reason starts with a typed {@link Reason}.
 * The key and the request values are never part of any reason text.
 */
public final class PanKeygenRetry {

    /** Why a keygen attempt produced no usable key. */
    public enum Reason { TIMEOUT, TRANSPORT_ERROR, DEVICE_BUSY, EMPTY_KEY, MALFORMED_RESPONSE }

    /** Attempts (1 = no retry), first backoff, and a cap on the total time spent waiting. */
    public record Policy(int maxAttempts, Duration initialBackoff, Duration maxTotalWait) {
        public Policy {
            maxAttempts = Math.max(1, Math.min(maxAttempts, 10));
            initialBackoff = initialBackoff == null || initialBackoff.isNegative() ? Duration.ZERO : initialBackoff;
            maxTotalWait = maxTotalWait == null || maxTotalWait.isNegative() ? Duration.ZERO : maxTotalWait;
        }

        public static Policy defaults() {
            return new Policy(3, Duration.ofSeconds(2), Duration.ofSeconds(15));
        }

        /** Reads NEXUS_PAN_KEYGEN_ATTEMPTS / _BACKOFF_MS / _MAX_WAIT_MS; unset or invalid keeps the default. */
        public static Policy fromEnvironment() {
            Policy d = defaults();
            return new Policy(
                    (int) number("NEXUS_PAN_KEYGEN_ATTEMPTS", d.maxAttempts()),
                    Duration.ofMillis(number("NEXUS_PAN_KEYGEN_BACKOFF_MS", d.initialBackoff().toMillis())),
                    Duration.ofMillis(number("NEXUS_PAN_KEYGEN_MAX_WAIT_MS", d.maxTotalWait().toMillis())));
        }

        private static long number(String name, long fallback) {
            try {
                String v = OverwatchEnv.get(name);
                return v == null || v.isBlank() ? fallback : Long.parseLong(v.trim());
            } catch (RuntimeException e) {
                return fallback;
            }
        }
    }

    private static final List<String> IO_CAUSE_TOKENS = List.of(
            "TLS_CERT_EXPIRED", "TLS_CERT_NOT_YET_VALID", "TLS_HANDSHAKE",
            "CONNECT_TIMEOUT", "READ_TIMEOUT", "CONNECT_REFUSED",
            "DNS_UNRESOLVED", "NO_ROUTE", "CONNECTION_RESET", "IO_ERROR");
    private static final Pattern XML_ERROR_CODE = Pattern.compile("code\\s*=\\s*['\"]([0-9]{1,4})['\"]");
    private static final Pattern KEYGEN_REASON_TOKEN = Pattern.compile(
            "^pan keygen ([A-Z_]+)(?: \\[([A-Z_]+)\\])?:");

    private PanKeygenRetry() {
    }

    public static boolean isKeygen(XmlApiSpec spec) {
        return spec != null && "keygen".equalsIgnoreCase(spec.type());
    }

    /**
     * Maps a transport {@link IOException} to a fixed-token, secret-free, hostname-free failure string.
     * Timeout causes preserve {@code "timed out"} so retry classification stays unchanged.
     */
    public static String ioFailureReason(IOException error) {
        String token = ioCauseTokenOf(error);
        if ("CONNECT_TIMEOUT".equals(token)) {
            return "xml api call did not complete: connect timed out (CONNECT_TIMEOUT)";
        }
        if ("READ_TIMEOUT".equals(token)) {
            return "xml api call did not complete: request timed out (READ_TIMEOUT)";
        }
        return "xml api call did not complete: " + token;
    }

    static String ioCauseTokenOf(Throwable error) {
        boolean ssl = false;
        boolean connectTimeout = false;
        boolean readTimeout = false;
        boolean connectRefused = false;
        boolean dnsUnresolved = false;
        boolean noRoute = false;
        boolean socketReset = false;
        for (Throwable cur = error; cur != null; cur = cur.getCause()) {
            if (cur instanceof CertificateExpiredException) return "TLS_CERT_EXPIRED";
            if (cur instanceof CertificateNotYetValidException) return "TLS_CERT_NOT_YET_VALID";
            if (cur instanceof CertificateException || cur instanceof SSLException) ssl = true;
            if (cur instanceof HttpConnectTimeoutException) connectTimeout = true;
            else if (cur instanceof HttpTimeoutException || cur instanceof SocketTimeoutException) readTimeout = true;
            else if (cur instanceof ConnectException) connectRefused = true;
            else if (cur instanceof UnknownHostException || cur instanceof UnresolvedAddressException) dnsUnresolved = true;
            else if (cur instanceof NoRouteToHostException) noRoute = true;
            else if (cur instanceof SocketException) socketReset = true;
        }
        if (ssl) return "TLS_HANDSHAKE";
        if (connectTimeout) return "CONNECT_TIMEOUT";
        if (readTimeout) return "READ_TIMEOUT";
        // Before ConnectException: the JDK HTTP client wraps an unresolved name in one.
        if (dnsUnresolved) return "DNS_UNRESOLVED";
        if (connectRefused) return "CONNECT_REFUSED";
        if (noRoute) return "NO_ROUTE";
        if (socketReset) return "CONNECTION_RESET";
        return "IO_ERROR";
    }

    static Optional<String> ioCauseToken(XmlApiResult result) {
        if (!(result instanceof XmlApiResult.Failed f) || f.reason() == null) return Optional.empty();
        String reason = f.reason();
        for (String token : IO_CAUSE_TOKENS) {
            if (reason.contains(token)) return Optional.of(token);
        }
        return Optional.empty();
    }

    /**
     * Secret-free, device-text-free failure summary for keygen callers (Inventory, Configuration, Confirm).
     * Keeps {@link XmlApiResult.Failed#reason()} verbatim and extracts only HTTP status and numeric PAN error codes
     * from {@link XmlApiResult.Completed} responses (never raw XML message text, hostnames, or keys).
     */
    public static String describeKeygenFailure(XmlApiResult result) {
        if (result instanceof XmlApiResult.Failed failed) {
            return "palo alto key generation failed: " + failed.reason();
        }
        if (result instanceof XmlApiResult.Completed completed) {
            Optional<String> code = xmlErrorCode(completed.body());
            if (completed.httpStatus() != 200) {
                return "palo alto key generation failed: HTTP " + completed.httpStatus()
                        + code.map(c -> " code " + c).orElse("");
            }
            if (code.isPresent()) {
                return "palo alto key generation failed: code " + code.get();
            }
        }
        return "palo alto key generation did not return a usable key";
    }

    /** Fixed-token classification for sanitized logs (no device text, hostnames, IPs, usernames, or keys). */
    public static String safeLogCode(XmlApiResult result) {
        if (result instanceof XmlApiResult.Failed failed) {
            String reason = failed.reason() == null ? "" : failed.reason();
            Matcher m = KEYGEN_REASON_TOKEN.matcher(reason);
            if (m.find()) {
                return m.group(2) != null ? m.group(1) + "_" + m.group(2) : m.group(1);
            }
            Optional<String> token = ioCauseToken(failed);
            if (token.isPresent()) return token.get();
            if (reason.contains("plain http://")) return "PLAIN_HTTP_REFUSED";
            if (reason.contains("trust rule")) return "TRUST_UNRESOLVED";
            if (reason.contains("interrupted")) return "INTERRUPTED";
            return "TRANSPORT_FAILED";
        }
        if (result instanceof XmlApiResult.Completed completed) {
            Optional<String> code = xmlErrorCode(completed.body());
            if (completed.httpStatus() != 200) {
                return "HTTP_" + completed.httpStatus() + code.map(c -> "_CODE_" + c).orElse("");
            }
            return code.map(c -> "PAN_ERROR_CODE_" + c).orElse("NO_KEY");
        }
        return "NO_KEY";
    }

    /**
     * The closed code a job stores when a keygen answer gave no key: {@code KEYGEN_LOGIN_REFUSED} for a login the
     * firewall refused (HTTP 401/403, PAN code 403, or an error answer without a code), otherwise {@code KEYGEN_} plus
     * {@link #safeLogCode}. Only {@code [A-Z0-9_]}: no address, name or device text.
     */
    public static String failureCode(XmlApiResult result) {
        if (result instanceof XmlApiResult.Completed c) {
            Optional<String> code = xmlErrorCode(c.body());
            boolean errorWithoutCode = c.httpStatus() == 200 && code.isEmpty() && c.body() != null
                    && (c.body().contains("status=\"error\"") || c.body().contains("status='error'"));
            if (c.httpStatus() == 401 || c.httpStatus() == 403 || errorWithoutCode
                    || (c.httpStatus() == 200 && code.filter("403"::equals).isPresent())) {
                return "KEYGEN_LOGIN_REFUSED";
            }
        }
        return "KEYGEN_" + safeLogCode(result);
    }

    private static Optional<String> xmlErrorCode(String body) {
        if (body == null || body.isBlank()) return Optional.empty();
        Matcher m = XML_ERROR_CODE.matcher(body);
        return m.find() ? Optional.of(m.group(1)) : Optional.empty();
    }

    /** Runs {@code attempt} up to the policy limit; {@code sleeper} receives each wait in milliseconds. */
    public static XmlApiResult run(Policy policy, Function<XmlApiSpec, XmlApiResult> attempt, XmlApiSpec spec,
            LongConsumer sleeper) {
        long waited = 0;
        long backoff = policy.initialBackoff().toMillis();
        Reason last = null;
        String lastCause = null;
        XmlApiResult result;
        int n = 0;
        while (n < policy.maxAttempts()) {
            n++;
            result = attempt.apply(spec);
            last = classify(result);
            if (last == null) return result;
            if (result instanceof XmlApiResult.Failed f && !retryableFailure(f)) return result;
            lastCause = ioCauseToken(result).orElse(null);
            if (n == policy.maxAttempts()) break;
            long wait = Math.min(backoff, policy.maxTotalWait().toMillis() - waited);
            if (wait < 0 || (backoff > 0 && wait == 0)) break;
            if (wait > 0) sleeper.accept(wait);
            waited += wait;
            backoff = backoff * 2;
        }
        return new XmlApiResult.Failed("pan keygen " + last
                + (lastCause == null ? "" : " [" + lastCause + "]")
                + ": no usable key after " + n + " attempt(s)");
    }

    /** Null when the response carries a key or is a device rejection that must be returned as is. */
    static Reason classify(XmlApiResult result) {
        if (result instanceof XmlApiResult.Failed f) {
            String r = f.reason() == null ? "" : f.reason().toLowerCase(java.util.Locale.ROOT);
            return r.contains("timed out") || r.contains("timeout") ? Reason.TIMEOUT : Reason.TRANSPORT_ERROR;
        }
        XmlApiResult.Completed c = (XmlApiResult.Completed) result;
        String body = c.body() == null ? "" : c.body();
        if (c.httpStatus() >= 500 || c.httpStatus() == 429) return Reason.DEVICE_BUSY;
        if (c.httpStatus() != 200) return null; // explicit rejection: not ours to repeat
        if (body.isBlank()) return Reason.EMPTY_KEY;
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?s)<key>([^<]*)</key>").matcher(body);
        if (m.find()) return m.group(1).isBlank() ? Reason.EMPTY_KEY : null;
        if (body.contains("status=\"error\"") || body.contains("status='error'")) return null;
        return Reason.MALFORMED_RESPONSE;
    }

    /** Only I/O style failures are retried; trust, URI and interruption failures are final. */
    private static boolean retryableFailure(XmlApiResult.Failed f) {
        String r = f.reason() == null ? "" : f.reason();
        return r.startsWith("xml api call did not complete");
    }
}
