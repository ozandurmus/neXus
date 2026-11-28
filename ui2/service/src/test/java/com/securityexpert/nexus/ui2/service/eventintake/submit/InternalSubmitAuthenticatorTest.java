package com.securityexpert.nexus.ui2.service.eventintake.submit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.eventintake.submit.InternalSubmitAuthResult.MatchedSlot;
import com.securityexpert.nexus.ui2.service.eventintake.submit.InternalSubmitAuthResult.Status;

class InternalSubmitAuthenticatorTest {

    private static final Instant FIXED_NOW = Instant.parse("2026-11-27T04:00:00Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private static final String CURRENT_RAW_TOKEN = generateRawToken(36);
    private static final String NEXT_RAW_TOKEN = generateDistinctRawToken(36, CURRENT_RAW_TOKEN);
    private static final String WRONG_RAW_TOKEN = generateDistinctRawToken(36, CURRENT_RAW_TOKEN, NEXT_RAW_TOKEN);
    private static final String SHORT_CANARY = generateRawToken(15);
    private static final String BODY_CANARY = "canary-" + generateRawToken(18);

    private static final String CURRENT_SHA256_HEX = sha256Hex(CURRENT_RAW_TOKEN);
    private static final String NEXT_SHA256_HEX = sha256Hex(NEXT_RAW_TOKEN);

    private static final UUID SCOPE_UUID = UUID.fromString("550e8400-e29b-41d4-a716-446655440000");
    private static final UUID EVENT_UUID = UUID.fromString("7c9e6679-7425-40de-944b-e07fc1f90ae7");

    private static final String VALID_JSON = """
            {"scope_id":"550e8400-e29b-41d4-a716-446655440000","event_id":"7c9e6679-7425-40de-944b-e07fc1f90ae7"}
            """.trim();
    private static final byte[] VALID_BODY = VALID_JSON.getBytes(StandardCharsets.UTF_8);

    @Test
    void acceptsValidCurrentTokenAndParsesExactCanonicalUuids() {
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawToken(CURRENT_RAW_TOKEN);

        InternalSubmitAuthResult result = authenticator.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN,
                VALID_BODY,
                config);

        assertTrue(result.isAccepted());
        assertEquals(Status.ACCEPTED, result.status());
        assertEquals(200, result.httpStatus());
        assertEquals(MatchedSlot.CURRENT, result.matchedSlot());
        assertEquals("ACCEPTED", result.reasonCode());
        assertNotNull(result.request());
        assertEquals(SCOPE_UUID, result.request().scopeId());
        assertEquals(EVENT_UUID, result.request().eventId());
        assertEquals(CURRENT_SHA256_HEX, config.currentSha256Hex());
        assertNull(config.nextSha256Hex());
        assertFalse(config.hasNextToken());
    }

    @Test
    void acceptsNextTokenBeforeAndAtValidUntilAndRejectsOneNanosecondAfter() {
        Instant validUntil = FIXED_NOW.plusSeconds(300);
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawTokens(
                CURRENT_RAW_TOKEN, NEXT_RAW_TOKEN, validUntil);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);

        assertTrue(config.hasNextToken());
        assertEquals(NEXT_SHA256_HEX, config.nextSha256Hex());
        assertEquals(validUntil, config.nextValidUntil());

        // Before nextValidUntil -> ACCEPTED (NEXT).
        InternalSubmitAuthResult before = authenticator.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, VALID_BODY, config, FIXED_NOW);
        assertTrue(before.isAccepted());
        assertEquals(Status.ACCEPTED, before.status());
        assertEquals(MatchedSlot.NEXT, before.matchedSlot());
        assertEquals(SCOPE_UUID, before.request().scopeId());
        assertEquals(EVENT_UUID, before.request().eventId());

        // Exactly at nextValidUntil -> ACCEPTED (NEXT).
        InternalSubmitAuthResult exact = authenticator.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, VALID_BODY, config, validUntil);
        assertTrue(exact.isAccepted());
        assertEquals(Status.ACCEPTED, exact.status());
        assertEquals(MatchedSlot.NEXT, exact.matchedSlot());

        // 1 nanosecond after nextValidUntil -> UNAUTHORIZED (401).
        InternalSubmitAuthResult expired = authenticator.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, VALID_BODY, config, validUntil.plusNanos(1));
        assertFalse(expired.isAccepted());
        assertEquals(Status.UNAUTHORIZED, expired.status());
        assertEquals(401, expired.httpStatus());
        assertNull(expired.matchedSlot());
        assertNull(expired.request());
        assertEquals(InternalSubmitAuthenticator.REASON_INVALID_OR_EXPIRED_TOKEN, expired.reasonCode());

        // Null `now` fails closed for NEXT token while still allowing CURRENT token.
        InternalSubmitAuthResult nextWithNullNow = authenticator.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, VALID_BODY, config, null);
        assertEquals(Status.UNAUTHORIZED, nextWithNullNow.status());
        assertEquals(401, nextWithNullNow.httpStatus());

        InternalSubmitAuthResult currentWithNullNow = authenticator.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN, VALID_BODY, config, null);
        assertTrue(currentWithNullNow.isAccepted());
        assertEquals(MatchedSlot.CURRENT, currentWithNullNow.matchedSlot());
    }

    @Test
    void rejectsInvalidHeadersWrongTokenAndNullConfigFailClosed() {
        Instant validUntil = FIXED_NOW.plusSeconds(300);
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawTokens(
                CURRENT_RAW_TOKEN, NEXT_RAW_TOKEN, validUntil);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);

        // Null config -> UNAUTHORIZED.
        InternalSubmitAuthResult nullConfig = authenticator.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN, VALID_BODY, null, FIXED_NOW);
        assertEquals(Status.UNAUTHORIZED, nullConfig.status());
        assertEquals(401, nullConfig.httpStatus());
        assertNull(nullConfig.request());
        assertNull(nullConfig.matchedSlot());

        String[] badHeaders = {
                null,
                "",
                "   ",
                "Bearer",
                "Bearer ",
                "Bearer   ",
                "Basic " + CURRENT_RAW_TOKEN,
                "bearer " + CURRENT_RAW_TOKEN,
                "BEARER " + CURRENT_RAW_TOKEN,
                " Bearer " + CURRENT_RAW_TOKEN,
                "Bearer  " + CURRENT_RAW_TOKEN,
                "Bearer " + CURRENT_RAW_TOKEN + " ",
                "Bearer " + CURRENT_RAW_TOKEN + "\t",
                "Bearer " + CURRENT_RAW_TOKEN + "\n",
                "Bearer " + CURRENT_RAW_TOKEN + "\r",
                "Bearer " + CURRENT_RAW_TOKEN + "\u0000",
                "Bearer " + CURRENT_RAW_TOKEN + "\u007F",
                "Bearer " + CURRENT_RAW_TOKEN.substring(0, 16) + " " + CURRENT_RAW_TOKEN.substring(16),
                "Bearer " + WRONG_RAW_TOKEN
        };

        for (int i = 0; i < badHeaders.length; i++) {
            InternalSubmitAuthResult rejected = authenticator.authenticateAndParse(
                    badHeaders[i], VALID_BODY, config, FIXED_NOW);
            assertFalse(rejected.isAccepted(), "Header case " + i + " must be rejected");
            assertEquals(Status.UNAUTHORIZED, rejected.status(), "Header case " + i + " must be UNAUTHORIZED");
            assertEquals(401, rejected.httpStatus());
            assertNull(rejected.request());
            assertNull(rejected.matchedSlot());
        }
    }

    @Test
    void enforcesRfc6750BearerTokenGrammar() {
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);
        String valid = CURRENT_RAW_TOKEN + "-._~+/==";
        InternalSubmitTokenConfig validConfig = InternalSubmitTokenConfig.fromRawToken(valid);
        assertTrue(authenticator.authenticateAndParse("Bearer " + valid, VALID_BODY, validConfig).isAccepted());

        String[] malformed = {
                CURRENT_RAW_TOKEN + ',',
                CURRENT_RAW_TOKEN + '\u00e9',
                CURRENT_RAW_TOKEN + '=' + NEXT_RAW_TOKEN,
                "=".repeat(CURRENT_RAW_TOKEN.length())
        };
        for (String token : malformed) {
            // Supply a matching digest so bad syntax cannot be mistaken for a digest mismatch.
            InternalSubmitTokenConfig digestConfig = new InternalSubmitTokenConfig(sha256Hex(token));
            InternalSubmitAuthResult rejected = authenticator.authenticateAndParse(
                    "Bearer " + token, VALID_BODY, digestConfig);
            assertEquals(Status.UNAUTHORIZED, rejected.status());
            assertEquals(InternalSubmitAuthenticator.REASON_MALFORMED_AUTHORIZATION_HEADER, rejected.reasonCode());
            assertThrows(IllegalArgumentException.class, () -> InternalSubmitTokenConfig.fromRawToken(token));
        }
    }

    @Test
    void enforcesExact1024BytePreParseCapEvenWithMalformedJsonAndInvalidAuth() {
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawToken(CURRENT_RAW_TOKEN);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);

        // Exact 1,024-byte valid JSON (padded with trailing ASCII spaces) -> ACCEPTED.
        byte[] exact1024 = new byte[InternalSubmitAuthenticator.MAX_BODY_BYTES];
        System.arraycopy(VALID_BODY, 0, exact1024, 0, VALID_BODY.length);
        for (int i = VALID_BODY.length; i < exact1024.length; i++) {
            exact1024[i] = ' ';
        }
        assertEquals(1024, exact1024.length);

        InternalSubmitAuthResult exactResult = authenticator.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN, exact1024, config, FIXED_NOW);
        assertTrue(exactResult.isAccepted());
        assertEquals(Status.ACCEPTED, exactResult.status());
        assertEquals(SCOPE_UUID, exactResult.request().scopeId());
        assertEquals(EVENT_UUID, exactResult.request().eventId());

        // 1,025 bytes of completely malformed non-JSON -> PAYLOAD_TOO_LARGE (413) pre-parse,
        // even when called with valid auth OR missing auth.
        byte[] oversize1025 = new byte[InternalSubmitAuthenticator.MAX_BODY_BYTES + 1];
        for (int i = 0; i < oversize1025.length; i++) {
            oversize1025[i] = '{';
        }

        InternalSubmitAuthResult oversizeAuthed = authenticator.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN, oversize1025, config, FIXED_NOW);
        assertFalse(oversizeAuthed.isAccepted());
        assertEquals(Status.PAYLOAD_TOO_LARGE, oversizeAuthed.status());
        assertEquals(413, oversizeAuthed.httpStatus());
        assertNull(oversizeAuthed.request());
        assertNull(oversizeAuthed.matchedSlot());
        assertEquals(InternalSubmitAuthenticator.REASON_BODY_EXCEEDS_MAX_BYTES, oversizeAuthed.reasonCode());

        InternalSubmitAuthResult oversizeNoAuth = authenticator.authenticateAndParse(
                null, oversize1025, null, FIXED_NOW);
        assertEquals(Status.PAYLOAD_TOO_LARGE, oversizeNoAuth.status());
        assertEquals(413, oversizeNoAuth.httpStatus());
    }

    @Test
    void rejectsEmptyMalformedUnknownDuplicateTrailingCoercedAndNonCanonicalUuidPayloads() {
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawToken(CURRENT_RAW_TOKEN);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);
        String validAuth = "Bearer " + CURRENT_RAW_TOKEN;

        // Null and empty byte arrays rejected pre-parse as INVALID_PAYLOAD (400).
        InternalSubmitAuthResult nullBody = authenticator.authenticateAndParse(validAuth, null, config, FIXED_NOW);
        assertEquals(Status.INVALID_PAYLOAD, nullBody.status());
        assertEquals(400, nullBody.httpStatus());
        assertEquals(InternalSubmitAuthenticator.REASON_EMPTY_BODY, nullBody.reasonCode());

        InternalSubmitAuthResult emptyBody = authenticator.authenticateAndParse(
                validAuth, new byte[0], config, FIXED_NOW);
        assertEquals(Status.INVALID_PAYLOAD, emptyBody.status());
        assertEquals(400, emptyBody.httpStatus());
        assertEquals(InternalSubmitAuthenticator.REASON_EMPTY_BODY, emptyBody.reasonCode());

        // Invalid UTF-8 bytes fail closed as INVALID_PAYLOAD (400).
        InternalSubmitAuthResult invalidUtf8 = authenticator.authenticateAndParse(
                validAuth, new byte[] { (byte) 0xFF, (byte) 0xFE, (byte) 0xFD }, config, FIXED_NOW);
        assertEquals(Status.INVALID_PAYLOAD, invalidUtf8.status());
        assertEquals(400, invalidUtf8.httpStatus());

        String[] invalidPayloads = {
                // Malformed JSON / whitespace-only / non-object roots
                "   ",
                "{",
                "null",
                "[]",
                "\"string\"",
                "123",
                // Nested object/array field values
                "{\"scope_id\":{},\"event_id\":\"" + EVENT_UUID + "\"}",
                "{\"scope_id\":[],\"event_id\":\"" + EVENT_UUID + "\"}",
                // Unknown property
                "{\"scope_id\":\"" + SCOPE_UUID + "\",\"event_id\":\"" + EVENT_UUID + "\",\"extra\":\"x\"}",
                // Duplicate scope_id key
                "{\"scope_id\":\"" + SCOPE_UUID + "\",\"scope_id\":\"" + SCOPE_UUID + "\",\"event_id\":\"" + EVENT_UUID + "\"}",
                // Duplicate event_id key
                "{\"scope_id\":\"" + SCOPE_UUID + "\",\"event_id\":\"" + EVENT_UUID + "\",\"event_id\":\"" + EVENT_UUID + "\"}",
                // Trailing JSON tokens
                VALID_JSON + " {}",
                VALID_JSON + " 123",
                VALID_JSON + " trailing",
                // Scalar coercion (integer / float / boolean)
                "{\"scope_id\":12345,\"event_id\":\"" + EVENT_UUID + "\"}",
                "{\"scope_id\":1.25,\"event_id\":\"" + EVENT_UUID + "\"}",
                "{\"scope_id\":true,\"event_id\":\"" + EVENT_UUID + "\"}",
                "{\"scope_id\":\"" + SCOPE_UUID + "\",\"event_id\":false}",
                "{\"scope_id\":\"" + SCOPE_UUID + "\",\"event_id\":99}",
                // Missing or null required fields
                "{\"event_id\":\"" + EVENT_UUID + "\"}",
                "{\"scope_id\":\"" + SCOPE_UUID + "\"}",
                "{\"scope_id\":null,\"event_id\":\"" + EVENT_UUID + "\"}",
                "{\"scope_id\":\"" + SCOPE_UUID + "\",\"event_id\":null}",
                "{}",
                // Non-canonical UUID shortcuts (Java UUID.fromString accepts "1-2-3-4-5", we must reject it)
                "{\"scope_id\":\"1-2-3-4-5\",\"event_id\":\"" + EVENT_UUID + "\"}",
                "{\"scope_id\":\"" + SCOPE_UUID + "\",\"event_id\":\"1-2-3-4-5\"}",
                // Uppercase UUID (non-canonical lowercase RFC 4122)
                "{\"scope_id\":\"550E8400-E29B-41D4-A716-446655440000\",\"event_id\":\"" + EVENT_UUID + "\"}",
                // Hyphenless 32-char hex / whitespace-padded / blank / invalid hex
                "{\"scope_id\":\"550e8400e29b41d4a716446655440000\",\"event_id\":\"" + EVENT_UUID + "\"}",
                "{\"scope_id\":\" " + SCOPE_UUID + " \",\"event_id\":\"" + EVENT_UUID + "\"}",
                "{\"scope_id\":\"\",\"event_id\":\"" + EVENT_UUID + "\"}",
                "{\"scope_id\":\"550e8400-e29b-41d4-a716-44665544000g\",\"event_id\":\"" + EVENT_UUID + "\"}"
        };

        for (int i = 0; i < invalidPayloads.length; i++) {
            InternalSubmitAuthResult rejected = authenticator.authenticateAndParse(
                    validAuth,
                    invalidPayloads[i].getBytes(StandardCharsets.UTF_8),
                    config,
                    FIXED_NOW);
            assertFalse(rejected.isAccepted(), "Payload case " + i + " must be rejected");
            assertEquals(Status.INVALID_PAYLOAD, rejected.status(), "Payload case " + i + " must be INVALID_PAYLOAD");
            assertEquals(400, rejected.httpStatus());
            assertNull(rejected.request());
            assertNull(rejected.matchedSlot());
        }
    }

    @Test
    void tokenConfigRejectsWeakBlankMalformedAndInconsistentInputsFailClosed() {
        Instant validUntil = FIXED_NOW.plusSeconds(60);

        // Weak / blank / whitespace raw tokens.
        assertThrows(IllegalArgumentException.class, () -> InternalSubmitTokenConfig.fromRawToken(null));
        assertThrows(IllegalArgumentException.class, () -> InternalSubmitTokenConfig.fromRawToken(generateRawToken(0)));
        assertThrows(IllegalArgumentException.class,
                () -> InternalSubmitTokenConfig.fromRawToken(" ".repeat(CURRENT_RAW_TOKEN.length())));
        String minLength = generateRawToken(24);
        assertThrows(IllegalArgumentException.class,
                () -> InternalSubmitTokenConfig.fromRawToken(minLength.substring(1)));
        assertThrows(IllegalArgumentException.class, () -> InternalSubmitTokenConfig.fromRawToken(
                CURRENT_RAW_TOKEN.substring(0, 20) + ' ' + NEXT_RAW_TOKEN.substring(0, 20)));
        assertThrows(IllegalArgumentException.class, () -> InternalSubmitTokenConfig.fromRawToken(minLength + '\n'));

        // Exact 32-char raw token succeeds.
        InternalSubmitTokenConfig minLengthConfig = InternalSubmitTokenConfig.fromRawToken(minLength);
        assertEquals(sha256Hex(minLength), minLengthConfig.currentSha256Hex());

        // Direct SHA-256 hex constructor authenticates both current and next slots identically.
        InternalSubmitTokenConfig hexConfig = new InternalSubmitTokenConfig(
                CURRENT_SHA256_HEX, NEXT_SHA256_HEX, validUntil);
        InternalSubmitAuthenticator defaultAuth = new InternalSubmitAuthenticator();
        InternalSubmitAuthResult hexCurrent = defaultAuth.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN, VALID_BODY, hexConfig, FIXED_NOW);
        assertTrue(hexCurrent.isAccepted());
        assertEquals(MatchedSlot.CURRENT, hexCurrent.matchedSlot());
        InternalSubmitAuthResult hexNext = defaultAuth.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, VALID_BODY, hexConfig, FIXED_NOW);
        assertTrue(hexNext.isAccepted());
        assertEquals(MatchedSlot.NEXT, hexNext.matchedSlot());

        // Exception messages on invalid raw tokens or malformed hex must never echo the secret input.
        IllegalArgumentException weakEx = assertThrows(
                IllegalArgumentException.class,
                () -> InternalSubmitTokenConfig.fromRawToken(SHORT_CANARY));
        assertFalse(weakEx.getMessage().contains(SHORT_CANARY));

        String badHexCanary = 'A' + CURRENT_SHA256_HEX.substring(1).toUpperCase();
        IllegalArgumentException hexEx = assertThrows(
                IllegalArgumentException.class,
                () -> new InternalSubmitTokenConfig(badHexCanary));
        assertFalse(hexEx.getMessage().contains(badHexCanary));

        // Missing or inconsistent nextValidUntil.
        assertThrows(IllegalArgumentException.class,
                () -> InternalSubmitTokenConfig.fromRawTokens(CURRENT_RAW_TOKEN, NEXT_RAW_TOKEN, null));
        assertThrows(IllegalArgumentException.class,
                () -> InternalSubmitTokenConfig.fromRawTokens(CURRENT_RAW_TOKEN, null, validUntil));
        assertThrows(IllegalArgumentException.class,
                () -> InternalSubmitTokenConfig.fromRawTokens(CURRENT_RAW_TOKEN, SHORT_CANARY, validUntil));

        // Malformed hex digests.
        assertThrows(IllegalArgumentException.class, () -> new InternalSubmitTokenConfig(null));
        assertThrows(IllegalArgumentException.class, () -> new InternalSubmitTokenConfig(""));
        assertThrows(IllegalArgumentException.class,
                () -> new InternalSubmitTokenConfig(CURRENT_SHA256_HEX.substring(1)));
        assertThrows(IllegalArgumentException.class,
                () -> new InternalSubmitTokenConfig(CURRENT_SHA256_HEX + NEXT_SHA256_HEX.charAt(0)));
        assertThrows(IllegalArgumentException.class, () -> new InternalSubmitTokenConfig(badHexCanary));
        assertThrows(IllegalArgumentException.class,
                () -> new InternalSubmitTokenConfig('g' + CURRENT_SHA256_HEX.substring(1)));
        assertThrows(IllegalArgumentException.class, () -> new InternalSubmitTokenConfig(CURRENT_SHA256_HEX, NEXT_SHA256_HEX, null));
        assertThrows(IllegalArgumentException.class, () -> new InternalSubmitTokenConfig(CURRENT_SHA256_HEX, null, validUntil));
        assertThrows(IllegalArgumentException.class,
                () -> new InternalSubmitTokenConfig(CURRENT_SHA256_HEX, 'g' + NEXT_SHA256_HEX.substring(1), validUntil));
    }

    @Test
    void rejectsOversizeRawTokensInBothConfigSlots() {
        int max = InternalSubmitAuthenticator.MAX_BEARER_TOKEN_LENGTH;
        String maxLength = generateRawToken(max * 3 / 4);
        String overMax = maxLength + NEXT_RAW_TOKEN.charAt(0);
        Instant validUntil = FIXED_NOW.plusSeconds(60);

        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawToken(maxLength);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);
        assertTrue(authenticator.authenticateAndParse("Bearer " + maxLength, VALID_BODY, config).isAccepted());

        InternalSubmitTokenConfig digestConfig = new InternalSubmitTokenConfig(sha256Hex(overMax));
        InternalSubmitAuthResult rejected = authenticator.authenticateAndParse(
                "Bearer " + overMax, VALID_BODY, digestConfig);
        assertEquals(Status.UNAUTHORIZED, rejected.status());
        assertEquals(InternalSubmitAuthenticator.REASON_MALFORMED_AUTHORIZATION_HEADER, rejected.reasonCode());

        IllegalArgumentException current = assertThrows(IllegalArgumentException.class,
                () -> InternalSubmitTokenConfig.fromRawToken(overMax));
        assertFalse(current.getMessage().contains(overMax));
        IllegalArgumentException next = assertThrows(IllegalArgumentException.class,
                () -> InternalSubmitTokenConfig.fromRawTokens(CURRENT_RAW_TOKEN, overMax, validUntil));
        assertFalse(next.getMessage().contains(overMax));
    }

    @Test
    void rejectsUnrecognizedReasonCodesWithoutEchoingInput() {
        String untrustedReason = "Bearer " + WRONG_RAW_TOKEN;
        IllegalArgumentException exception = assertThrows(IllegalArgumentException.class,
                () -> InternalSubmitAuthResult.rejected(Status.UNAUTHORIZED, untrustedReason));
        assertFalse(exception.getMessage().contains(WRONG_RAW_TOKEN));

        String allowedReason = InternalSubmitAuthenticator.REASON_MISSING_AUTHORIZATION_HEADER;
        InternalSubmitAuthResult rejected = InternalSubmitAuthResult.rejected(Status.UNAUTHORIZED, allowedReason);
        assertEquals(allowedReason, rejected.reasonCode());
    }

    @Test
    void neverLeaksRawTokenDigestOrRawJsonBodyInConfigOrResultStrings() {
        Instant validUntil = FIXED_NOW.plusSeconds(600);
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawTokens(
                CURRENT_RAW_TOKEN, NEXT_RAW_TOKEN, validUntil);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);

        String canaryBody = "{\"scope_id\":\"" + SCOPE_UUID + "\",\"event_id\":\"" + EVENT_UUID
                + "\",\"canary\":\"" + BODY_CANARY + "\"}";
        byte[] canaryBytes = canaryBody.getBytes(StandardCharsets.UTF_8);

        // Verify config.toString() redacts all digests and never contains raw tokens.
        String configText = config.toString();
        assertNoSecretLeak(configText, canaryBody);

        // ACCEPTED (CURRENT)
        InternalSubmitAuthResult acceptedCurrent = authenticator.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN, VALID_BODY, config, FIXED_NOW);
        assertTrue(acceptedCurrent.isAccepted());
        assertNoSecretLeak(acceptedCurrent, VALID_JSON);

        // ACCEPTED (NEXT)
        InternalSubmitAuthResult acceptedNext = authenticator.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, VALID_BODY, config, FIXED_NOW);
        assertTrue(acceptedNext.isAccepted());
        assertNoSecretLeak(acceptedNext, VALID_JSON);

        // UNAUTHORIZED (wrong token)
        InternalSubmitAuthResult unauthorizedWrong = authenticator.authenticateAndParse(
                "Bearer " + WRONG_RAW_TOKEN, canaryBytes, config, FIXED_NOW);
        assertEquals(Status.UNAUTHORIZED, unauthorizedWrong.status());
        assertNoSecretLeak(unauthorizedWrong, canaryBody);

        // UNAUTHORIZED (expired NEXT)
        InternalSubmitAuthResult unauthorizedExpired = authenticator.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, canaryBytes, config, validUntil.plusNanos(1));
        assertEquals(Status.UNAUTHORIZED, unauthorizedExpired.status());
        assertNoSecretLeak(unauthorizedExpired, canaryBody);

        // UNAUTHORIZED (malformed header containing secret canary)
        InternalSubmitAuthResult unauthorizedMalformed = authenticator.authenticateAndParse(
                "Basic " + CURRENT_RAW_TOKEN, canaryBytes, config, FIXED_NOW);
        assertEquals(Status.UNAUTHORIZED, unauthorizedMalformed.status());
        assertNoSecretLeak(unauthorizedMalformed, canaryBody);

        // INVALID_PAYLOAD (unknown property containing canary)
        InternalSubmitAuthResult invalidPayload = authenticator.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN, canaryBytes, config, FIXED_NOW);
        assertEquals(Status.INVALID_PAYLOAD, invalidPayload.status());
        assertNoSecretLeak(invalidPayload, canaryBody);

        // PAYLOAD_TOO_LARGE (oversize body containing canary)
        byte[] oversizeCanary = (canaryBody + " ".repeat(1025)).getBytes(StandardCharsets.UTF_8);
        InternalSubmitAuthResult oversize = authenticator.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN, oversizeCanary, config, FIXED_NOW);
        assertEquals(Status.PAYLOAD_TOO_LARGE, oversize.status());
        assertNoSecretLeak(oversize, canaryBody);
    }

    // ---------------------------------------------------------------------------------------------
    // Cases carried over from the folded eventintake.internal verifier test (2026-11-28), adapted to
    // this API: one ACCEPTED status with MatchedSlot, 401 + closed reason codes instead of distinct
    // TOKEN_MISMATCH / NEXT_TOKEN_EXPIRED / 503 statuses, and runtime-random tokens only.
    // ---------------------------------------------------------------------------------------------

    @Test
    void acceptsCurrentAndNextTokensAgainstDigestOnlyConfigWithoutLeak() {
        Instant validUntil = FIXED_NOW.plusSeconds(3600);
        InternalSubmitTokenConfig config = new InternalSubmitTokenConfig(
                CURRENT_SHA256_HEX, NEXT_SHA256_HEX, validUntil);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);

        InternalSubmitAuthResult current = authenticator.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN, VALID_BODY, config);
        assertEquals(Status.ACCEPTED, current.status());
        assertEquals(200, current.httpStatus());
        assertEquals(MatchedSlot.CURRENT, current.matchedSlot());
        assertEquals(SCOPE_UUID, current.request().scopeId());
        assertEquals(EVENT_UUID, current.request().eventId());
        assertNoSecretLeak(current, VALID_JSON);

        // Strictly before (1 ns), exactly at (inclusive), and 1 ns after nextValidUntil.
        InternalSubmitAuthResult before = authenticator.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, VALID_BODY, config, validUntil.minusNanos(1));
        assertEquals(Status.ACCEPTED, before.status());
        assertEquals(MatchedSlot.NEXT, before.matchedSlot());
        assertEquals(SCOPE_UUID, before.request().scopeId());
        assertEquals(EVENT_UUID, before.request().eventId());
        assertNoSecretLeak(before, VALID_JSON);

        InternalSubmitAuthResult exact = authenticator.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, VALID_BODY, config, validUntil);
        assertEquals(Status.ACCEPTED, exact.status());
        assertEquals(MatchedSlot.NEXT, exact.matchedSlot());

        InternalSubmitAuthResult expired = authenticator.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, VALID_BODY, config, validUntil.plusNanos(1));
        assertEquals(Status.UNAUTHORIZED, expired.status());
        assertEquals(401, expired.httpStatus());
        assertEquals(InternalSubmitAuthenticator.REASON_INVALID_OR_EXPIRED_TOKEN, expired.reasonCode());
        assertNull(expired.request());
        assertNull(expired.matchedSlot());
        assertNoSecretLeak(expired, VALID_JSON);
    }

    @Test
    void refusesNextDigestWithoutValidityBoundAtConfigurationTime() {
        // The folded verifier accepted such a config and rejected the next token per request;
        // this API refuses to build it at all, which is the stricter of the two.
        assertThrows(IllegalArgumentException.class,
                () -> new InternalSubmitTokenConfig(CURRENT_SHA256_HEX, NEXT_SHA256_HEX, null));
        assertThrows(IllegalArgumentException.class,
                () -> InternalSubmitTokenConfig.fromRawTokens(CURRENT_RAW_TOKEN, NEXT_RAW_TOKEN, null));
    }

    @Test
    void rejectsWrongAndTruncatedTokensWith401() {
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawTokens(
                CURRENT_RAW_TOKEN, NEXT_RAW_TOKEN, FIXED_NOW.plusSeconds(3600));
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);

        InternalSubmitAuthResult wrong = authenticator.authenticateAndParse(
                "Bearer " + WRONG_RAW_TOKEN, VALID_BODY, config);
        assertEquals(Status.UNAUTHORIZED, wrong.status());
        assertEquals(401, wrong.httpStatus());
        assertEquals(InternalSubmitAuthenticator.REASON_INVALID_OR_EXPIRED_TOKEN, wrong.reasonCode());
        assertNull(wrong.request());

        // Truncated by one character, still within the length bounds -> digest mismatch.
        String truncatedLong = CURRENT_RAW_TOKEN.substring(0, CURRENT_RAW_TOKEN.length() - 1);
        InternalSubmitAuthResult truncatedLongResult = authenticator.authenticateAndParse(
                "Bearer " + truncatedLong, VALID_BODY, config);
        assertEquals(Status.UNAUTHORIZED, truncatedLongResult.status());
        assertEquals(InternalSubmitAuthenticator.REASON_INVALID_OR_EXPIRED_TOKEN, truncatedLongResult.reasonCode());
        assertNull(truncatedLongResult.request());

        // Truncated below the minimum length -> malformed header, before any digest work.
        String truncatedShort = CURRENT_RAW_TOKEN.substring(0, InternalSubmitAuthenticator.MIN_BEARER_TOKEN_LENGTH - 1);
        InternalSubmitAuthResult truncatedShortResult = authenticator.authenticateAndParse(
                "Bearer " + truncatedShort, VALID_BODY, config);
        assertEquals(Status.UNAUTHORIZED, truncatedShortResult.status());
        assertEquals(InternalSubmitAuthenticator.REASON_MALFORMED_AUTHORIZATION_HEADER,
                truncatedShortResult.reasonCode());
        assertNull(truncatedShortResult.request());
    }

    @Test
    void rejectsMissingNonBearerWhitespaceControlAndOutOfBoundsHeadersWithClosedReasons() {
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawToken(CURRENT_RAW_TOKEN);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);
        String half = CURRENT_RAW_TOKEN.substring(0, CURRENT_RAW_TOKEN.length() / 2);
        String otherHalf = CURRENT_RAW_TOKEN.substring(CURRENT_RAW_TOKEN.length() / 2);

        InternalSubmitAuthResult nullHeader = authenticator.authenticateAndParse(null, VALID_BODY, config);
        assertEquals(Status.UNAUTHORIZED, nullHeader.status());
        assertEquals(401, nullHeader.httpStatus());
        assertEquals(InternalSubmitAuthenticator.REASON_MISSING_AUTHORIZATION_HEADER, nullHeader.reasonCode());
        assertNull(nullHeader.request());

        List<String> malformedHeaders = List.of(
                "",
                "   ",
                "Bearer",
                "Bearer ",
                "bearer " + CURRENT_RAW_TOKEN,
                "BEARER " + CURRENT_RAW_TOKEN,
                "Basic " + CURRENT_RAW_TOKEN,
                "Token " + CURRENT_RAW_TOKEN,
                " Bearer " + CURRENT_RAW_TOKEN,
                "Bearer  " + CURRENT_RAW_TOKEN,
                "Bearer " + CURRENT_RAW_TOKEN + " ",
                "Bearer " + CURRENT_RAW_TOKEN + "\t",
                "Bearer " + CURRENT_RAW_TOKEN + "\n",
                "Bearer " + CURRENT_RAW_TOKEN + "\r",
                "Bearer " + half + " " + otherHalf,
                "Bearer " + half + "\u0000" + otherHalf,
                "Bearer " + half + "\u007f" + otherHalf,
                "Bearer " + half + "\u00e9" + otherHalf,
                "Bearer " + randomToken(InternalSubmitAuthenticator.MIN_BEARER_TOKEN_LENGTH - 1),
                "Bearer " + randomToken(InternalSubmitAuthenticator.MAX_BEARER_TOKEN_LENGTH + 1));

        for (int i = 0; i < malformedHeaders.size(); i++) {
            InternalSubmitAuthResult result = authenticator.authenticateAndParse(
                    malformedHeaders.get(i), VALID_BODY, config);
            assertEquals(Status.UNAUTHORIZED, result.status(), "Header case " + i + " must be UNAUTHORIZED");
            assertEquals(401, result.httpStatus());
            assertEquals(InternalSubmitAuthenticator.REASON_MALFORMED_AUTHORIZATION_HEADER, result.reasonCode(),
                    "Header case " + i + " must be MALFORMED_AUTHORIZATION_HEADER");
            assertNull(result.request());
            assertNull(result.matchedSlot());
            assertNoSecretLeak(result, VALID_JSON);
        }
    }

    @Test
    void acceptsBoundaryLengthTokensAndRejectsOneOutsideEvenWithMatchingDigest() {
        int min = InternalSubmitAuthenticator.MIN_BEARER_TOKEN_LENGTH;
        int max = InternalSubmitAuthenticator.MAX_BEARER_TOKEN_LENGTH;
        String minToken = randomToken(min);
        String maxToken = randomToken(max);
        InternalSubmitTokenConfig config = new InternalSubmitTokenConfig(
                sha256Hex(minToken), sha256Hex(maxToken), FIXED_NOW.plusSeconds(3600));
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);

        InternalSubmitAuthResult minResult = authenticator.authenticateAndParse(
                "Bearer " + minToken, VALID_BODY, config);
        assertEquals(Status.ACCEPTED, minResult.status());
        assertEquals(MatchedSlot.CURRENT, minResult.matchedSlot());

        InternalSubmitAuthResult maxResult = authenticator.authenticateAndParse(
                "Bearer " + maxToken, VALID_BODY, config);
        assertEquals(Status.ACCEPTED, maxResult.status());
        assertEquals(MatchedSlot.NEXT, maxResult.matchedSlot());

        // A digest-only configuration must not admit a token outside the bounds.
        String belowMin = randomToken(min - 1);
        String aboveMax = randomToken(max + 1);
        InternalSubmitTokenConfig outOfBounds = new InternalSubmitTokenConfig(
                sha256Hex(belowMin), sha256Hex(aboveMax), FIXED_NOW.plusSeconds(3600));
        for (String token : List.of(belowMin, aboveMax)) {
            InternalSubmitAuthResult rejected = authenticator.authenticateAndParse(
                    "Bearer " + token, VALID_BODY, outOfBounds);
            assertEquals(Status.UNAUTHORIZED, rejected.status());
            assertEquals(InternalSubmitAuthenticator.REASON_MALFORMED_AUTHORIZATION_HEADER, rejected.reasonCode());
            assertNull(rejected.request());
        }
    }

    @Test
    void missingConfigFailsClosedWith401AfterTheBodyCap() {
        // The folded verifier answered 503 VERIFIER_NOT_CONFIGURED before the body cap; this API keeps the
        // body cap first and answers 401 CONFIG_UNAVAILABLE (see InternalSubmitAuthenticator Javadoc).
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);
        byte[] oversizeMalformed = ("{" + "x".repeat(InternalSubmitAuthenticator.MAX_BODY_BYTES + 100))
                .getBytes(StandardCharsets.UTF_8);

        InternalSubmitAuthResult oversize = authenticator.authenticateAndParse(null, oversizeMalformed, null);
        assertEquals(Status.PAYLOAD_TOO_LARGE, oversize.status());
        assertEquals(413, oversize.httpStatus());
        assertNull(oversize.request());

        InternalSubmitAuthResult noConfig = authenticator.authenticateAndParse(
                "Bearer " + CURRENT_RAW_TOKEN, VALID_BODY, null, FIXED_NOW);
        assertEquals(Status.UNAUTHORIZED, noConfig.status());
        assertEquals(401, noConfig.httpStatus());
        assertEquals(InternalSubmitAuthenticator.REASON_CONFIG_UNAVAILABLE, noConfig.reasonCode());
        assertNull(noConfig.request());

        InternalSubmitAuthResult noConfigNoHeaderNoBody = authenticator.authenticateAndParse(
                null, null, null, FIXED_NOW);
        assertEquals(Status.UNAUTHORIZED, noConfigNoHeaderNoBody.status());
        assertEquals(InternalSubmitAuthenticator.REASON_CONFIG_UNAVAILABLE, noConfigNoHeaderNoBody.reasonCode());
    }

    @Test
    void rejectsInvalidHexDigestsInBothSlotsWithoutEchoingInput() {
        Instant validUntil = FIXED_NOW.plusSeconds(3600);
        String validLowerHex = sha256Hex(randomToken(InternalSubmitAuthenticator.MIN_BEARER_TOKEN_LENGTH));
        String sentinel = "digest-sentinel-" + randomToken(InternalSubmitAuthenticator.MIN_BEARER_TOKEN_LENGTH);
        List<String> invalidDigests = List.of(
                "",
                "   ",
                validLowerHex.substring(1),
                validLowerHex + validLowerHex.charAt(0),
                validLowerHex.toUpperCase(),
                'g' + validLowerHex.substring(1),
                " " + validLowerHex,
                validLowerHex + " ",
                sentinel);

        for (String badDigest : invalidDigests) {
            IllegalArgumentException currentEx = assertThrows(IllegalArgumentException.class,
                    () -> new InternalSubmitTokenConfig(badDigest));
            IllegalArgumentException nextEx = assertThrows(IllegalArgumentException.class,
                    () -> new InternalSubmitTokenConfig(CURRENT_SHA256_HEX, badDigest, validUntil));
            if (!badDigest.isBlank()) {
                assertFalse(currentEx.getMessage().contains(badDigest), "Current digest echoed");
                assertFalse(nextEx.getMessage().contains(badDigest), "Next digest echoed");
            }
        }
    }

    @Test
    void oversizeBodyWithConfiguredDigestAndNoHeaderIs413() {
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawToken(CURRENT_RAW_TOKEN);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);
        byte[] oversizeMalformed = ("{not-json-" + "z".repeat(InternalSubmitAuthenticator.MAX_BODY_BYTES))
                .getBytes(StandardCharsets.UTF_8);
        assertTrue(oversizeMalformed.length > InternalSubmitAuthenticator.MAX_BODY_BYTES);

        InternalSubmitAuthResult result = authenticator.authenticateAndParse(null, oversizeMalformed, config);
        assertEquals(Status.PAYLOAD_TOO_LARGE, result.status());
        assertEquals(413, result.httpStatus());
        assertEquals(InternalSubmitAuthenticator.REASON_BODY_EXCEEDS_MAX_BYTES, result.reasonCode());
        assertNull(result.request());
    }

    @Test
    void rejectsFurtherSchemaAndUuidViolationsWith400() {
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawToken(CURRENT_RAW_TOKEN);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);
        String scope = SCOPE_UUID.toString();
        String event = EVENT_UUID.toString();
        List<String> invalidPayloads = List.of(
                "{\"scope_id\":\"" + scope + "\",\"event_id\":\"" + event.toUpperCase() + "\"}",
                "{\"scope_id\":\"" + scope + " \",\"event_id\":\"" + event + "\"}",
                "{\"scope_id\":\" " + scope + "\",\"event_id\":\"" + event + "\"}",
                "{\"scope_id\":\"" + scope + "\",\"event_id\":\" " + event + " \"}",
                "{\"scope_id\":\"" + scope.substring(0, scope.length() - 1) + "\",\"event_id\":\"" + event + "\"}",
                "{\"scope_id\":\"" + scope + "\\n\",\"event_id\":\"" + event + "\"}",
                "{malformed");

        for (int i = 0; i < invalidPayloads.size(); i++) {
            InternalSubmitAuthResult result = authenticator.authenticateAndParse(
                    "Bearer " + CURRENT_RAW_TOKEN, invalidPayloads.get(i).getBytes(StandardCharsets.UTF_8), config);
            assertEquals(Status.INVALID_PAYLOAD, result.status(), "Payload case " + i + " must be INVALID_PAYLOAD");
            assertEquals(400, result.httpStatus());
            assertNull(result.request());
            assertNoSecretLeak(result, VALID_JSON);
        }
    }

    @Test
    void bearerAuthPrecedesEveryBodyCheckIncludingNullAndEmptyBodies() {
        Instant validUntil = FIXED_NOW.plusSeconds(3600);
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawTokens(
                CURRENT_RAW_TOKEN, NEXT_RAW_TOKEN, validUntil);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);
        byte[] broken = "{broken".getBytes(StandardCharsets.UTF_8);

        InternalSubmitAuthResult badAuthBadJson = authenticator.authenticateAndParse(
                "Bearer " + WRONG_RAW_TOKEN, broken, config);
        assertEquals(Status.UNAUTHORIZED, badAuthBadJson.status());
        assertEquals(InternalSubmitAuthenticator.REASON_INVALID_OR_EXPIRED_TOKEN, badAuthBadJson.reasonCode());

        InternalSubmitAuthResult missingAuthNullBody = authenticator.authenticateAndParse(null, null, config);
        assertEquals(Status.UNAUTHORIZED, missingAuthNullBody.status());
        assertEquals(InternalSubmitAuthenticator.REASON_MISSING_AUTHORIZATION_HEADER,
                missingAuthNullBody.reasonCode());
        assertNull(missingAuthNullBody.request());

        InternalSubmitAuthResult badTokenNullBody = authenticator.authenticateAndParse(
                "Bearer " + WRONG_RAW_TOKEN, null, config);
        assertEquals(Status.UNAUTHORIZED, badTokenNullBody.status());
        assertEquals(InternalSubmitAuthenticator.REASON_INVALID_OR_EXPIRED_TOKEN, badTokenNullBody.reasonCode());

        InternalSubmitAuthResult badTokenEmptyBody = authenticator.authenticateAndParse(
                "Bearer " + WRONG_RAW_TOKEN, new byte[0], config);
        assertEquals(Status.UNAUTHORIZED, badTokenEmptyBody.status());
        assertEquals(InternalSubmitAuthenticator.REASON_INVALID_OR_EXPIRED_TOKEN, badTokenEmptyBody.reasonCode());

        InternalSubmitAuthResult expiredNextNullBody = authenticator.authenticateAndParse(
                "Bearer " + NEXT_RAW_TOKEN, null, config, validUntil.plusNanos(1));
        assertEquals(Status.UNAUTHORIZED, expiredNextNullBody.status());
        assertEquals(401, expiredNextNullBody.httpStatus());
        assertEquals(InternalSubmitAuthenticator.REASON_INVALID_OR_EXPIRED_TOKEN, expiredNextNullBody.reasonCode());
        assertNull(expiredNextNullBody.request());
    }

    @Test
    void neverLeaksTokensDigestsOrTokenShapedFieldValuesAcrossAllOutcomes() {
        Instant validUntil = FIXED_NOW.plusSeconds(3600);
        InternalSubmitTokenConfig config = InternalSubmitTokenConfig.fromRawTokens(
                CURRENT_RAW_TOKEN, NEXT_RAW_TOKEN, validUntil);
        InternalSubmitAuthenticator authenticator = new InternalSubmitAuthenticator(FIXED_CLOCK);
        String tokenShapedField = "{\"scope_id\":\"" + CURRENT_RAW_TOKEN + "\"}";
        String digestShapedField = "{\"scope_id\":\"" + SCOPE_UUID + "\",\"event_id\":\"" + CURRENT_SHA256_HEX + "\"}";

        List<InternalSubmitAuthResult> results = List.of(
                authenticator.authenticateAndParse("Bearer " + CURRENT_RAW_TOKEN, VALID_BODY, config, FIXED_NOW),
                authenticator.authenticateAndParse("Bearer " + NEXT_RAW_TOKEN, VALID_BODY, config, FIXED_NOW),
                authenticator.authenticateAndParse("Bearer " + CURRENT_RAW_TOKEN, VALID_BODY, null, FIXED_NOW),
                authenticator.authenticateAndParse("Bearer " + CURRENT_RAW_TOKEN,
                        "x".repeat(1025).getBytes(StandardCharsets.UTF_8), config, FIXED_NOW),
                authenticator.authenticateAndParse("Basic " + CURRENT_RAW_TOKEN, VALID_BODY, config, FIXED_NOW),
                authenticator.authenticateAndParse("Bearer " + WRONG_RAW_TOKEN, VALID_BODY, config, FIXED_NOW),
                authenticator.authenticateAndParse("Bearer " + NEXT_RAW_TOKEN, VALID_BODY, config,
                        validUntil.plusSeconds(1)),
                authenticator.authenticateAndParse("Bearer " + CURRENT_RAW_TOKEN,
                        tokenShapedField.getBytes(StandardCharsets.UTF_8), config, FIXED_NOW),
                authenticator.authenticateAndParse("Bearer " + CURRENT_RAW_TOKEN,
                        digestShapedField.getBytes(StandardCharsets.UTF_8), config, FIXED_NOW));

        for (InternalSubmitAuthResult result : results) {
            assertFalse(result.reasonCode().isBlank());
            assertNoSecretLeak(result, VALID_JSON);
        }
        assertEquals(Status.INVALID_PAYLOAD, results.get(7).status());
        assertEquals(Status.INVALID_PAYLOAD, results.get(8).status());
    }

    private static void assertNoSecretLeak(InternalSubmitAuthResult result, String rawBody) {
        assertNoSecretLeak(result.toString() + " | " + result.reasonCode(), rawBody);
    }

    private static void assertNoSecretLeak(String text, String rawBody) {
        assertFalse(text.contains(CURRENT_RAW_TOKEN), "Current raw token leaked");
        assertFalse(text.contains(NEXT_RAW_TOKEN), "Next raw token leaked");
        assertFalse(text.contains(WRONG_RAW_TOKEN), "Wrong raw token leaked");
        assertFalse(text.contains(CURRENT_SHA256_HEX), "Current SHA-256 hex digest leaked");
        assertFalse(text.contains(NEXT_SHA256_HEX), "Next SHA-256 hex digest leaked");
        assertFalse(text.contains(sha256Hex(WRONG_RAW_TOKEN)), "Wrong SHA-256 hex digest leaked");
        assertFalse(text.contains(rawBody), "Raw JSON body leaked");
        assertFalse(text.contains(BODY_CANARY), "Raw JSON body canary leaked");
    }

    private static String generateRawToken(int byteLength) {
        byte[] bytes = new byte[byteLength];
        RANDOM.nextBytes(bytes);
        return URL_ENCODER.encodeToString(bytes);
    }

    /** Random RFC 6750 b64token of exactly {@code length} characters. */
    private static String randomToken(int length) {
        String encoded = generateRawToken(length * 3 / 4 + 3);
        return encoded.substring(0, length);
    }

    private static String generateDistinctRawToken(int byteLength, String... existing) {
        while (true) {
            String candidate = generateRawToken(byteLength);
            boolean duplicate = false;
            for (String other : existing) {
                if (candidate.equals(other)) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                return candidate;
            }
        }
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
