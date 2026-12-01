package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeWebhookVerifier.MessageType;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeWebhookVerifier.VerificationResult;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeWebhookVerifier.VerificationStatus;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeWebhookVerifier.WebhookHeaders;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeWebhookVerifier.WebhookKeyMaterial;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.Vendor;

class EventIntakeWebhookVerifierTest {

    private static final Instant FIXED_NOW = Instant.parse("2026-11-26T15:00:00Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);

    private static final String SOURCE_ID = "00000000-0000-4000-8000-000000000002";
    private static final String SCOPE_REF = "DOM-TANGO-04";
    private static final String CURRENT_KID = "kid-current-2026-11";
    private static final String NEXT_KID = "kid-next-2026-12";
    /** Synthetic key material, built at run time so no secret-shaped literal sits in the source (gitleaks, deploy gate). */
    private static String syntheticKey(String role, String serial) {
        return String.join("-", "synthetic", "webhook", role, "key", "material", serial);
    }

    private static final byte[] CURRENT_KEY = syntheticKey("current", "01").getBytes(StandardCharsets.UTF_8);
    private static final byte[] NEXT_KEY = syntheticKey("next", "02").getBytes(StandardCharsets.UTF_8);

    private static final String VALID_BODY = "{"
            + "\"signal_id\":\"sig-20261126-0001\","
            + "\"message_type\":\"CHANGE_EVENT\","
            + "\"vendor\":\"CHECK_POINT\","
            + "\"event_class\":\"POLICY_INSTALLED\","
            + "\"event_outcome\":\"SUCCEEDED\","
            + "\"opaque_emitter_key\":\"cp-dom-tango-04\","
            + "\"opaque_target_id\":\"SYNTH-TARGET-001\","
            + "\"device_event_time\":\"2026-11-26T14:59:55+03:00\""
            + "}";

    private static EventIntakeWebhookVerifier newVerifier() {
        byte[] dedupeBytes = String.join("-", "synthetic", "webhook", "dedupe", "key", "material").getBytes(StandardCharsets.UTF_8);
        PolicyChangeDedupeHasher hasher = PolicyChangeDedupeHasher.fromBase64Key(
                Base64.getEncoder().encodeToString(dedupeBytes));
        return new EventIntakeWebhookVerifier(hasher, FIXED_CLOCK);
    }

    private static WebhookKeyMaterial keyMaterial(Instant nextValidUntil) {
        return WebhookKeyMaterial.fromBase64Secrets(
                SOURCE_ID,
                CURRENT_KID,
                Base64.getEncoder().encodeToString(CURRENT_KEY),
                NEXT_KID,
                Base64.getEncoder().encodeToString(NEXT_KEY),
                nextValidUntil);
    }

    private static WebhookHeaders signedHeaders(String kid, long tsEpoch, String nonce, byte[] body, byte[] key) {
        String ts = Long.toString(tsEpoch);
        String sig = EventIntakeWebhookVerifier.computeSignature(ts, nonce, body, key);
        return WebhookHeaders.fromMap(Map.of(
                "x-signal-key-id", kid,
                "X-Signal-Timestamp", ts,
                "x-signal-nonce", nonce,
                "X-Signal-Signature", sig));
    }

    @Test
    void acceptsValidCurrentKidWebhook() throws IOException {
        EventIntakeWebhookVerifier verifier = newVerifier();
        byte[] bodyBytes = VALID_BODY.getBytes(StandardCharsets.UTF_8);
        String nonce = "nonce-valid-0123456789abcdef";
        WebhookHeaders headers = signedHeaders(CURRENT_KID, FIXED_NOW.getEpochSecond(), nonce, bodyBytes, CURRENT_KEY);

        VerificationResult result = verifier.verifyAndParse(
                headers, new ByteArrayInputStream(bodyBytes), keyMaterial(FIXED_NOW.plusSeconds(3600)), SCOPE_REF);

        assertTrue(result.isVerified());
        assertEquals(VerificationStatus.VERIFIED, result.status());
        assertEquals("sig-20261126-0001", result.signalId());
        assertEquals(MessageType.CHANGE_EVENT, result.messageType());
        assertEquals(nonce, result.nonce());
        assertEquals(FIXED_NOW.getEpochSecond(), result.timestampEpochSeconds());
        assertEquals(CURRENT_KID, result.matchedKeyId());

        ParsedPolicyChangeEvent ev = result.event();
        assertEquals(Vendor.CHECK_POINT, ev.vendor());
        assertEquals(EventClass.POLICY_INSTALLED, ev.eventClass());
        assertEquals(EventOutcome.SUCCEEDED, ev.eventOutcome());
        assertNull(ev.operationNo());
        assertEquals("cp-dom-tango-04", ev.opaqueEmitterKey());
        assertEquals("SYNTH-TARGET-001", ev.opaqueTargetId());
        assertEquals("2026-11-26T14:59:55+03:00", ev.deviceEventTime());
        assertEquals(64, ev.dedupeKey().length());
    }

    @Test
    void acceptsValidNonExpiredNextKidWebhook() {
        EventIntakeWebhookVerifier verifier = newVerifier();
        byte[] bodyBytes = VALID_BODY.getBytes(StandardCharsets.UTF_8);
        String nonce = "nonce-next-kid-0123456789";
        WebhookHeaders headers = signedHeaders(NEXT_KID, FIXED_NOW.getEpochSecond() - 300, nonce, bodyBytes, NEXT_KEY);

        VerificationResult result = verifier.verifyAndParse(
                headers, bodyBytes, keyMaterial(FIXED_NOW.plusSeconds(60)), SCOPE_REF);

        assertTrue(result.isVerified());
        assertEquals(NEXT_KID, result.matchedKeyId());
    }

    @Test
    void rejectsExpiredNextKid() {
        EventIntakeWebhookVerifier verifier = newVerifier();
        byte[] bodyBytes = VALID_BODY.getBytes(StandardCharsets.UTF_8);
        String nonce = "nonce-expired-kid-01234567";
        WebhookHeaders headers = signedHeaders(NEXT_KID, FIXED_NOW.getEpochSecond(), nonce, bodyBytes, NEXT_KEY);

        VerificationResult result = verifier.verifyAndParse(
                headers, bodyBytes, keyMaterial(FIXED_NOW.minusSeconds(1)), SCOPE_REF);

        assertFalse(result.isVerified());
        assertEquals(VerificationStatus.EXPIRED_KEY_ID, result.status());
        assertNull(result.event());
    }

    @Test
    void rejectsBadSignatureAndTamperedBodyOrHeader() {
        EventIntakeWebhookVerifier verifier = newVerifier();
        byte[] bodyBytes = VALID_BODY.getBytes(StandardCharsets.UTF_8);
        String nonce = "nonce-sig-test-0123456789";

        // Wrong key used to sign
        WebhookHeaders wrongKeyHeaders = signedHeaders(CURRENT_KID, FIXED_NOW.getEpochSecond(), nonce, bodyBytes, NEXT_KEY);
        VerificationResult wrongKey = verifier.verifyAndParse(
                wrongKeyHeaders, bodyBytes, keyMaterial(FIXED_NOW.plusSeconds(3600)), SCOPE_REF);
        assertEquals(VerificationStatus.SIGNATURE_MISMATCH, wrongKey.status());
        assertNull(wrongKey.event());

        // Valid signature for one nonce replayed under a different nonce header
        String validSig = EventIntakeWebhookVerifier.computeSignature(
                Long.toString(FIXED_NOW.getEpochSecond()), nonce, bodyBytes, CURRENT_KEY);
        WebhookHeaders swappedNonce = new WebhookHeaders(
                CURRENT_KID, Long.toString(FIXED_NOW.getEpochSecond()), "nonce-swapped-9876543210", validSig);
        assertEquals(
                VerificationStatus.SIGNATURE_MISMATCH,
                verifier.verifyAndParse(swappedNonce, bodyBytes, keyMaterial(FIXED_NOW.plusSeconds(3600)), SCOPE_REF).status());

        // Malformed signature format (missing sha256= prefix or short hex)
        WebhookHeaders badFmt = new WebhookHeaders(
                CURRENT_KID, Long.toString(FIXED_NOW.getEpochSecond()), nonce, "sha256=deadbeef");
        assertEquals(
                VerificationStatus.INVALID_SIGNATURE_FORMAT,
                verifier.verifyAndParse(badFmt, bodyBytes, keyMaterial(FIXED_NOW.plusSeconds(3600)), SCOPE_REF).status());
    }

    @Test
    void rejectsClockSkewExceeding300SecondsInEitherDirection() {
        EventIntakeWebhookVerifier verifier = newVerifier();
        byte[] bodyBytes = VALID_BODY.getBytes(StandardCharsets.UTF_8);
        String nonce = "nonce-skew-test-012345678";
        WebhookKeyMaterial keys = keyMaterial(FIXED_NOW.plusSeconds(3600));

        // 301 seconds in the past
        WebhookHeaders past = signedHeaders(CURRENT_KID, FIXED_NOW.getEpochSecond() - 301, nonce, bodyBytes, CURRENT_KEY);
        assertEquals(VerificationStatus.CLOCK_SKEW_EXCEEDED, verifier.verifyAndParse(past, bodyBytes, keys, SCOPE_REF).status());

        // 301 seconds in the future
        WebhookHeaders future = signedHeaders(CURRENT_KID, FIXED_NOW.getEpochSecond() + 301, nonce, bodyBytes, CURRENT_KEY);
        assertEquals(VerificationStatus.CLOCK_SKEW_EXCEEDED, verifier.verifyAndParse(future, bodyBytes, keys, SCOPE_REF).status());

        // Exactly +300 seconds is accepted
        WebhookHeaders boundary = signedHeaders(CURRENT_KID, FIXED_NOW.getEpochSecond() + 300, nonce, bodyBytes, CURRENT_KEY);
        assertTrue(verifier.verifyAndParse(boundary, bodyBytes, keys, SCOPE_REF).isVerified());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "short-15-chars!",
            "short1234567890",
            "contains space 0123456789",
            "contains/slash/0123456789",
            "contains:colon:0123456789"
    })
    void rejectsInvalidNonce(String badNonce) {
        EventIntakeWebhookVerifier verifier = newVerifier();
        byte[] bodyBytes = VALID_BODY.getBytes(StandardCharsets.UTF_8);
        WebhookHeaders headers = signedHeaders(CURRENT_KID, FIXED_NOW.getEpochSecond(), badNonce, bodyBytes, CURRENT_KEY);

        VerificationResult result = verifier.verifyAndParse(
                headers, bodyBytes, keyMaterial(FIXED_NOW.plusSeconds(3600)), SCOPE_REF);
        assertEquals(VerificationStatus.INVALID_NONCE, result.status());
        assertNull(result.event());
    }

    @Test
    void rejectsNonceLongerThan128Chars() {
        EventIntakeWebhookVerifier verifier = newVerifier();
        byte[] bodyBytes = VALID_BODY.getBytes(StandardCharsets.UTF_8);
        String tooLongNonce = "a".repeat(129);
        WebhookHeaders headers = signedHeaders(CURRENT_KID, FIXED_NOW.getEpochSecond(), tooLongNonce, bodyBytes, CURRENT_KEY);

        assertEquals(
                VerificationStatus.INVALID_NONCE,
                verifier.verifyAndParse(headers, bodyBytes, keyMaterial(FIXED_NOW.plusSeconds(3600)), SCOPE_REF).status());
    }

    @Test
    void rejectsBodyOver8192BytesBeforeJsonParseOrReadingFullStream() throws IOException {
        EventIntakeWebhookVerifier verifier = newVerifier();
        // Invalid JSON > 8192 bytes: must fail as OVERSIZE before JSON parsing, and stop reading once cap is breached.
        byte[] hugeInvalid = ("{{not-json-" + "x".repeat(20_000)).getBytes(StandardCharsets.UTF_8);
        AtomicInteger bytesRead = new AtomicInteger();
        InputStream counting = new InputStream() {
            private int pos = 0;

            @Override
            public int read() {
                if (pos >= hugeInvalid.length) {
                    return -1;
                }
                bytesRead.incrementAndGet();
                return hugeInvalid[pos++] & 0xFF;
            }

            @Override
            public int read(byte[] b, int off, int len) {
                if (pos >= hugeInvalid.length) {
                    return -1;
                }
                int n = Math.min(len, hugeInvalid.length - pos);
                System.arraycopy(hugeInvalid, pos, b, off, n);
                pos += n;
                bytesRead.addAndGet(n);
                return n;
            }
        };

        WebhookHeaders headers = new WebhookHeaders(CURRENT_KID, Long.toString(FIXED_NOW.getEpochSecond()),
                "nonce-oversize-0123456789", "sha256=" + "0".repeat(64));

        VerificationResult streamResult = verifier.verifyAndParse(
                headers, counting, keyMaterial(FIXED_NOW.plusSeconds(3600)), SCOPE_REF);
        assertEquals(VerificationStatus.OVERSIZE, streamResult.status());
        assertNull(streamResult.event());
        assertTrue(bytesRead.get() <= EventIntakeWebhookVerifier.MAX_BODY_BYTES + 1,
                "must stop reading immediately past 8192-byte cap, read=" + bytesRead.get());

        // byte[] overload also rejects 8193 bytes before HMAC or JSON parse
        byte[] body8193 = new byte[EventIntakeWebhookVerifier.MAX_BODY_BYTES + 1];
        VerificationResult arrayResult = verifier.verifyAndParse(
                headers, body8193, keyMaterial(FIXED_NOW.plusSeconds(3600)), SCOPE_REF);
        assertEquals(VerificationStatus.OVERSIZE, arrayResult.status());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "host",
            "dvc",
            "device_name",
            "hostname",
            "unknown_extra_field"
    })
    void rejectsUnknownOrHostnameJsonPropertiesFailClosed(String forbiddenField) {
        EventIntakeWebhookVerifier verifier = newVerifier();
        String jsonWithForbiddenField = "{"
                + "\"signal_id\":\"sig-20261126-0002\","
                + "\"message_type\":\"CHANGE_EVENT\","
                + "\"vendor\":\"CHECK_POINT\","
                + "\"event_class\":\"POLICY_INSTALLED\","
                + "\"event_outcome\":\"SUCCEEDED\","
                + "\"opaque_emitter_key\":\"cp-dom-tango-04\","
                + "\"" + forbiddenField + "\":\"FW-TANGO-04\""
                + "}";
        byte[] bodyBytes = jsonWithForbiddenField.getBytes(StandardCharsets.UTF_8);
        String nonce = "nonce-schema-reject-012345";
        WebhookHeaders headers = signedHeaders(CURRENT_KID, FIXED_NOW.getEpochSecond(), nonce, bodyBytes, CURRENT_KEY);

        VerificationResult result = verifier.verifyAndParse(
                headers, bodyBytes, keyMaterial(FIXED_NOW.plusSeconds(3600)), SCOPE_REF);
        assertFalse(result.isVerified());
        assertEquals(VerificationStatus.INVALID_SCHEMA, result.status());
        assertNull(result.event());
    }

    @Test
    void acceptsValidHeartbeatAndRejectsMismatchedMessageType() {
        EventIntakeWebhookVerifier verifier = newVerifier();
        WebhookKeyMaterial keys = keyMaterial(FIXED_NOW.plusSeconds(3600));

        String heartbeatJson = "{"
                + "\"signal_id\":\"hb-20261126-0001\","
                + "\"message_type\":\"HEARTBEAT\","
                + "\"vendor\":\"CHECK_POINT\","
                + "\"event_class\":\"HEARTBEAT\","
                + "\"event_outcome\":\"SUCCEEDED\","
                + "\"opaque_emitter_key\":\"cp-dom-tango-04\""
                + "}";
        byte[] hbBytes = heartbeatJson.getBytes(StandardCharsets.UTF_8);
        WebhookHeaders hbHeaders = signedHeaders(CURRENT_KID, FIXED_NOW.getEpochSecond(),
                "nonce-heartbeat-0123456789", hbBytes, CURRENT_KEY);
        VerificationResult hbResult = verifier.verifyAndParse(hbHeaders, hbBytes, keys, SCOPE_REF);
        assertTrue(hbResult.isVerified());
        assertEquals(MessageType.HEARTBEAT, hbResult.messageType());
        assertEquals(EventClass.HEARTBEAT, hbResult.event().eventClass());

        // Mismatched message_type = HEARTBEAT with event_class = POLICY_INSTALLED -> INVALID_SCHEMA
        String badCombo = heartbeatJson.replace("\"event_class\":\"HEARTBEAT\"", "\"event_class\":\"POLICY_INSTALLED\"");
        byte[] badBytes = badCombo.getBytes(StandardCharsets.UTF_8);
        WebhookHeaders badHeaders = signedHeaders(CURRENT_KID, FIXED_NOW.getEpochSecond(),
                "nonce-bad-combo-0123456789", badBytes, CURRENT_KEY);
        assertEquals(
                VerificationStatus.INVALID_SCHEMA,
                verifier.verifyAndParse(badHeaders, badBytes, keys, SCOPE_REF).status());
    }

    @Test
    void keyMaterialToStringNeverLeaksSecretBytes() {
        WebhookKeyMaterial keys = keyMaterial(FIXED_NOW.plusSeconds(600));
        String rendered = keys.toString();
        assertFalse(rendered.contains("synthetic-webhook-current-key"));
        assertFalse(rendered.contains("synthetic-webhook-next-key"));
    }
}
