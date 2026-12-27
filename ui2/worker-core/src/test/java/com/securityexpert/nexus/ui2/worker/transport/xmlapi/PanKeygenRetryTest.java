package com.securityexpert.nexus.ui2.worker.transport.xmlapi;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;

class PanKeygenRetryTest {
    private final PanKeygenRetry.Policy policy =
            new PanKeygenRetry.Policy(3, Duration.ofMillis(100), Duration.ofMillis(1000));
    private final XmlApiSpec spec = new XmlApiSpec("POST", "keygen", "", "", Map.of("user", "u"), Map.of());

    private static XmlApiResult busy() {
        return new XmlApiResult.Failed("xml api call did not complete: request timed out");
    }

    private static XmlApiResult ok(String key) {
        return new XmlApiResult.Completed(200, "<response status=\"success\"><result><key>" + key + "</key></result></response>");
    }

    private XmlApiResult run(List<Long> waits, AtomicInteger calls, Function<Integer, XmlApiResult> responder) {
        return PanKeygenRetry.run(policy, s -> responder.apply(calls.incrementAndGet()), spec, waits::add);
    }

    @Test void busyThenOkReturnsTheKey() {
        String key = "k".repeat(8) + System.nanoTime();
        List<Long> waits = new ArrayList<>();
        AtomicInteger calls = new AtomicInteger();
        XmlApiResult r = run(waits, calls, n -> n < 3 ? busy() : ok(key));
        assertEquals(3, calls.get());
        assertEquals(List.of(100L, 200L), waits);
        assertInstanceOf(XmlApiResult.Completed.class, r);
        assertTrue(((XmlApiResult.Completed) r).body().contains(key));
    }

    @Test void emptyKeyThenOkRetries() {
        AtomicInteger calls = new AtomicInteger();
        XmlApiResult r = run(new ArrayList<>(), calls,
                n -> n == 1 ? new XmlApiResult.Completed(200, "<response><result><key></key></result></response>") : ok("abc"));
        assertEquals(2, calls.get());
        assertInstanceOf(XmlApiResult.Completed.class, r);
    }

    @Test void alwaysBusyFailsWithTypedReasonAndNoKey() {
        AtomicInteger calls = new AtomicInteger();
        XmlApiResult r = run(new ArrayList<>(), calls, n -> busy());
        assertEquals(3, calls.get());
        String reason = ((XmlApiResult.Failed) r).reason();
        assertTrue(reason.startsWith("pan keygen TIMEOUT"), reason);
        assertTrue(reason.contains("3 attempt"));
    }

    @Test void deviceBusyStatusIsTyped() {
        XmlApiResult r = run(new ArrayList<>(), new AtomicInteger(), n -> new XmlApiResult.Completed(503, "busy"));
        assertTrue(((XmlApiResult.Failed) r).reason().startsWith("pan keygen DEVICE_BUSY"));
    }

    @Test void malformedResponseIsTypedAndBounded() {
        AtomicInteger calls = new AtomicInteger();
        XmlApiResult r = run(new ArrayList<>(), calls, n -> new XmlApiResult.Completed(200, "not xml at all"));
        assertEquals(3, calls.get());
        assertTrue(((XmlApiResult.Failed) r).reason().startsWith("pan keygen MALFORMED_RESPONSE"));
    }

    @Test void explicitRejectionIsNeverRepeated() {
        AtomicInteger calls = new AtomicInteger();
        XmlApiResult rejected = new XmlApiResult.Completed(403, "<response status=\"error\"><msg>Invalid credentials</msg></response>");
        XmlApiResult r = run(new ArrayList<>(), calls, n -> rejected);
        assertEquals(1, calls.get());
        assertSame(rejected, r);
        calls.set(0);
        XmlApiResult err200 = new XmlApiResult.Completed(200, "<response status=\"error\" code=\"403\"/>");
        assertSame(err200, run(new ArrayList<>(), calls, n -> err200));
        assertEquals(1, calls.get());
    }

    @Test void nonTransientFailureIsNotRepeated() {
        AtomicInteger calls = new AtomicInteger();
        run(new ArrayList<>(), calls, n -> new XmlApiResult.Failed("trust rule could not be resolved into a usable TLS configuration"));
        assertEquals(1, calls.get());
    }

    @Test void totalWaitIsCapped() {
        PanKeygenRetry.Policy tight = new PanKeygenRetry.Policy(10, Duration.ofMillis(100), Duration.ofMillis(250));
        List<Long> waits = new ArrayList<>();
        PanKeygenRetry.run(tight, s -> busy(), spec, waits::add);
        assertTrue(waits.stream().mapToLong(Long::longValue).sum() <= 250, waits.toString());
    }

    @Test void failureReasonNeverCarriesTheKey() {
        String key = "secret" + System.nanoTime();
        XmlApiResult r = run(new ArrayList<>(), new AtomicInteger(),
                n -> new XmlApiResult.Completed(200, "<key>" + key + "</key><junk"));
        assertInstanceOf(XmlApiResult.Completed.class, r); // a key is present: returned untouched
        XmlApiResult f = run(new ArrayList<>(), new AtomicInteger(), n -> new XmlApiResult.Completed(200, "garbage " + key));
        assertFalse(((XmlApiResult.Failed) f).reason().contains(key));
    }

    @Test void ioFailureReasonClassifiesTlsCertExpiryAndTimeoutsWithoutLeakingRawText() {
        var expired = new javax.net.ssl.SSLHandshakeException("PKIX path validation failed for 192.0.2.10");
        expired.initCause(new java.security.cert.CertificateExpiredException("NotAfter: Tue Jan 01 00:00:00 UTC 2025"));
        String expiredReason = PanKeygenRetry.ioFailureReason(expired);
        assertEquals("xml api call did not complete: TLS_CERT_EXPIRED", expiredReason);
        assertFalse(expiredReason.contains("192.0.2.10"));

        var notYetValid = new javax.net.ssl.SSLHandshakeException("not yet valid");
        notYetValid.initCause(new java.security.cert.CertificateNotYetValidException("NotBefore: 2030"));
        assertEquals("xml api call did not complete: TLS_CERT_NOT_YET_VALID", PanKeygenRetry.ioFailureReason(notYetValid));

        assertEquals("xml api call did not complete: TLS_HANDSHAKE",
                PanKeygenRetry.ioFailureReason(new javax.net.ssl.SSLHandshakeException("handshake_failure")));
        assertEquals("xml api call did not complete: connect timed out (CONNECT_TIMEOUT)",
                PanKeygenRetry.ioFailureReason(new java.net.http.HttpConnectTimeoutException("HTTP connect timed out")));
        assertEquals("xml api call did not complete: request timed out (READ_TIMEOUT)",
                PanKeygenRetry.ioFailureReason(new java.net.http.HttpTimeoutException("request timed out")));
        assertEquals("xml api call did not complete: CONNECT_REFUSED",
                PanKeygenRetry.ioFailureReason(new java.net.ConnectException("Connection refused")));
        assertEquals("xml api call did not complete: DNS_UNRESOLVED",
                PanKeygenRetry.ioFailureReason(new java.net.UnknownHostException("fw-tango-04.example.invalid")));
        assertEquals("xml api call did not complete: NO_ROUTE",
                PanKeygenRetry.ioFailureReason(new java.net.NoRouteToHostException("No route to host")));
        assertEquals("xml api call did not complete: CONNECTION_RESET",
                PanKeygenRetry.ioFailureReason(new java.net.SocketException("Connection reset")));
    }

    @Test void exhaustedRetryPreservesSafeIoCauseTokenWithoutChangingRetryCount() {
        var expired = new javax.net.ssl.SSLHandshakeException("cert expired");
        expired.initCause(new java.security.cert.CertificateExpiredException("expired"));
        AtomicInteger calls = new AtomicInteger();
        XmlApiResult r = run(new ArrayList<>(), calls,
                n -> new XmlApiResult.Failed(PanKeygenRetry.ioFailureReason(expired)));
        assertEquals(3, calls.get());
        String reason = ((XmlApiResult.Failed) r).reason();
        assertEquals("pan keygen TRANSPORT_ERROR [TLS_CERT_EXPIRED]: no usable key after 3 attempt(s)", reason);
        assertEquals("TRANSPORT_ERROR_TLS_CERT_EXPIRED", PanKeygenRetry.safeLogCode(r));

        calls.set(0);
        XmlApiResult timeout = run(new ArrayList<>(), calls,
                n -> new XmlApiResult.Failed(PanKeygenRetry.ioFailureReason(
                        new java.net.http.HttpConnectTimeoutException("connect timed out"))));
        assertEquals(3, calls.get());
        assertEquals("pan keygen TIMEOUT [CONNECT_TIMEOUT]: no usable key after 3 attempt(s)",
                ((XmlApiResult.Failed) timeout).reason());
        assertEquals("TIMEOUT_CONNECT_TIMEOUT", PanKeygenRetry.safeLogCode(timeout));
    }

    @Test void anUnresolvedNameInsideAConnectExceptionIsDnsNotRefusedAndRetriesAsBefore() {
        var refusedByName = new java.net.ConnectException();
        refusedByName.initCause(new java.nio.channels.UnresolvedAddressException());
        var outer = new java.net.ConnectException();
        outer.initCause(refusedByName);
        assertEquals("xml api call did not complete: DNS_UNRESOLVED", PanKeygenRetry.ioFailureReason(outer));

        AtomicInteger calls = new AtomicInteger();
        List<Long> waits = new ArrayList<>();
        XmlApiResult r = run(waits, calls, n -> new XmlApiResult.Failed(PanKeygenRetry.ioFailureReason(outer)));
        assertEquals(3, calls.get());
        assertEquals(List.of(100L, 200L), waits);
        assertEquals("pan keygen TRANSPORT_ERROR [DNS_UNRESOLVED]: no usable key after 3 attempt(s)",
                ((XmlApiResult.Failed) r).reason());
    }

    @Test void describeKeygenFailurePreservesFailedReasonAndSafeHttpOrXmlCodesOnly() {
        assertEquals("palo alto key generation failed: pan keygen TIMEOUT [READ_TIMEOUT]: no usable key after 3 attempt(s)",
                PanKeygenRetry.describeKeygenFailure(new XmlApiResult.Failed(
                        "pan keygen TIMEOUT [READ_TIMEOUT]: no usable key after 3 attempt(s)")));
        String rejected = PanKeygenRetry.describeKeygenFailure(new XmlApiResult.Completed(403,
                "<response status=\"error\" code=\"403\"><msg>Invalid credentials for synthetic-admin</msg></response>"));
        assertEquals("palo alto key generation failed: HTTP 403 code 403", rejected);
        assertFalse(rejected.contains("synthetic-admin"));
        assertEquals("palo alto key generation failed: code 19",
                PanKeygenRetry.describeKeygenFailure(new XmlApiResult.Completed(200,
                        "<response status=\"error\" code=\"19\"><msg>bad request</msg></response>")));
        assertEquals("palo alto key generation did not return a usable key",
                PanKeygenRetry.describeKeygenFailure(new XmlApiResult.Completed(200, "<response status=\"success\"/>")));
    }

    @Test
    void theStoredCodeSeparatesARefusedLoginFromEveryOtherCause() {
        for (XmlApiResult refused : java.util.List.<XmlApiResult>of(
                new XmlApiResult.Completed(403, "<response status=\"error\" code=\"403\"/>"),
                new XmlApiResult.Completed(401, ""),
                new XmlApiResult.Completed(200, "<response status=\"error\" code=\"403\"/>"),
                new XmlApiResult.Completed(200, "<response status='error'><msg/></response>"))) {
            org.junit.jupiter.api.Assertions.assertEquals("KEYGEN_LOGIN_REFUSED", PanKeygenRetry.failureCode(refused));
        }
        org.junit.jupiter.api.Assertions.assertEquals("KEYGEN_CONNECT_REFUSED",
                PanKeygenRetry.failureCode(new XmlApiResult.Failed("xml api call did not complete: CONNECT_REFUSED")));
        org.junit.jupiter.api.Assertions.assertEquals("KEYGEN_HTTP_503",
                PanKeygenRetry.failureCode(new XmlApiResult.Completed(503, "")));
    }
}
