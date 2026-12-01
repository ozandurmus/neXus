package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.ParseOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.Vendor;

/**
 * Strict HTTPS webhook verifier and closed-schema parser ({@code Q1 = 1B}, {@code RELAY_HTTPS}).
 *
 * <p>Security invariants enforced fail-closed in order:</p>
 * <ol>
 *   <li>Raw body size cap ({@code <= 8192} bytes) enforced on the {@link InputStream} / {@code byte[]}
 *       <em>before</em> HMAC computation or JSON deserialization ({@link VerificationStatus#OVERSIZE}).</li>
 *   <li>Required header validation: {@code X-Signal-Key-Id}, {@code X-Signal-Timestamp}
 *       ({@code abs(now - ts) <= 300} s), {@code X-Signal-Nonce} ({@code 16..128} chars
 *       {@code [A-Za-z0-9_.-]+}), and {@code X-Signal-Signature} ({@code sha256=<64 hex chars>}).</li>
 *   <li>Dual-key rotation lookup ({@code current_kid} or non-expired {@code next_kid} against
 *       {@code next_valid_until}) and constant-time {@link MessageDigest#isEqual} verification of
 *       HMAC-SHA256 over {@code ASCII(timestamp + "." + nonce + ".") || rawBodyBytes}.</li>
 *   <li>Strict Jackson deserialization with {@link DeserializationFeature#FAIL_ON_UNKNOWN_PROPERTIES}
 *       enabled into the closed 8-field schema, rejecting unknown properties and hostname-only
 *       fields ({@code host}, {@code dvc}, {@code device_name}, {@code hostname}) fail-closed.</li>
 * </ol>
 */
public final class EventIntakeWebhookVerifier {

    public static final String HEADER_KEY_ID = "X-Signal-Key-Id";
    public static final String HEADER_TIMESTAMP = "X-Signal-Timestamp";
    public static final String HEADER_NONCE = "X-Signal-Nonce";
    public static final String HEADER_SIGNATURE = "X-Signal-Signature";

    public static final int MAX_BODY_BYTES = 8192;
    public static final long MAX_CLOCK_SKEW_SECONDS = 300L;

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWERCASE_HEX = HexFormat.of();

    private static final Pattern KID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,128}$");
    private static final Pattern EPOCH_SECONDS_PATTERN = Pattern.compile("^[0-9]{1,19}$");
    private static final Pattern NONCE_PATTERN = Pattern.compile("^[A-Za-z0-9_.-]{16,128}$");
    private static final Pattern SIGNATURE_PATTERN = Pattern.compile("^sha256=([0-9a-fA-F]{64})$");
    private static final Pattern OPAQUE_TOKEN_PATTERN = Pattern.compile("^[A-Za-z0-9._:@/-]{1,128}$");
    private static final Pattern DEVICE_EVENT_TIME_PATTERN = Pattern.compile("^[0-9A-Za-z :T+._/-]{1,64}$");

    private static final ObjectMapper STRICT_MAPPER = createStrictMapper();

    public enum MessageType {
        CHANGE_EVENT,
        HEARTBEAT
    }

    public enum VerificationStatus {
        VERIFIED,
        OVERSIZE,
        MISSING_HEADER,
        INVALID_TIMESTAMP,
        CLOCK_SKEW_EXCEEDED,
        INVALID_NONCE,
        INVALID_SIGNATURE_FORMAT,
        UNKNOWN_KEY_ID,
        EXPIRED_KEY_ID,
        SIGNATURE_MISMATCH,
        INVALID_JSON,
        INVALID_SCHEMA
    }

    /**
     * Enrolled HMAC key ring for one {@code RELAY_HTTPS} {@code event_source}, supporting
     * zero-downtime dual-{@code kid} rotation. Secret arrays are defensively copied and redacted
     * from {@link #toString()}.
     */
    public static final class WebhookKeyMaterial {

        private final String eventSourceId;
        private final String currentKid;
        private final byte[] currentSecret;
        private final String nextKid;
        private final byte[] nextSecret;
        private final Instant nextValidUntil;

        public WebhookKeyMaterial(
                String eventSourceId,
                String currentKid,
                byte[] currentSecret,
                String nextKid,
                byte[] nextSecret,
                Instant nextValidUntil) {
            if (eventSourceId == null || eventSourceId.isBlank()) {
                throw new IllegalArgumentException("eventSourceId must not be null or blank");
            }
            if (currentKid == null || currentKid.isBlank()) {
                throw new IllegalArgumentException("currentKid must not be null or blank");
            }
            if (currentSecret == null || currentSecret.length == 0) {
                throw new IllegalArgumentException("currentSecret must not be null or empty");
            }
            if (nextKid != null) {
                if (nextKid.isBlank()) {
                    throw new IllegalArgumentException("nextKid must not be blank when provided");
                }
                if (nextKid.equals(currentKid)) {
                    throw new IllegalArgumentException("nextKid must differ from currentKid");
                }
                if (nextSecret == null || nextSecret.length == 0) {
                    throw new IllegalArgumentException("nextSecret must not be null or empty when nextKid is set");
                }
            } else if (nextSecret != null && nextSecret.length > 0) {
                throw new IllegalArgumentException("nextKid must be set when nextSecret is provided");
            }

            this.eventSourceId = eventSourceId;
            this.currentKid = currentKid;
            this.currentSecret = currentSecret.clone();
            this.nextKid = nextKid;
            this.nextSecret = nextSecret == null ? null : nextSecret.clone();
            this.nextValidUntil = nextValidUntil;
        }

        public static WebhookKeyMaterial fromBase64Secrets(
                String eventSourceId,
                String currentKid,
                String currentSecretBase64,
                String nextKid,
                String nextSecretBase64,
                Instant nextValidUntil) {
            byte[] current = decodeBase64Required("currentSecretBase64", currentSecretBase64);
            byte[] next = nextKid == null ? null : decodeBase64Required("nextSecretBase64", nextSecretBase64);
            try {
                return new WebhookKeyMaterial(eventSourceId, currentKid, current, nextKid, next, nextValidUntil);
            } finally {
                Arrays.fill(current, (byte) 0);
                if (next != null) {
                    Arrays.fill(next, (byte) 0);
                }
            }
        }

        public String eventSourceId() {
            return eventSourceId;
        }

        public String currentKid() {
            return currentKid;
        }

        public String nextKid() {
            return nextKid;
        }

        public Instant nextValidUntil() {
            return nextValidUntil;
        }

        private byte[] currentSecretCopy() {
            return currentSecret.clone();
        }

        private byte[] nextSecretCopy() {
            return nextSecret == null ? null : nextSecret.clone();
        }

        private static byte[] decodeBase64Required(String name, String value) {
            if (value == null || value.isBlank()) {
                throw new IllegalArgumentException(name + " must not be null or blank");
            }
            byte[] decoded = Base64.getDecoder().decode(value.strip());
            if (decoded.length == 0) {
                throw new IllegalArgumentException(name + " must not decode to zero bytes");
            }
            return decoded;
        }

        @Override
        public String toString() {
            return "WebhookKeyMaterial[eventSourceId=" + eventSourceId
                    + ", currentKid=" + currentKid
                    + ", nextKid=" + nextKid
                    + ", nextValidUntil=" + nextValidUntil
                    + "]";
        }
    }

    /**
     * Required HTTP webhook authentication headers.
     */
    public record WebhookHeaders(String keyId, String timestamp, String nonce, String signature) {

        public static WebhookHeaders fromMap(Map<String, String> headers) {
            Objects.requireNonNull(headers, "headers");
            String keyId = null;
            String timestamp = null;
            String nonce = null;
            String signature = null;
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                if (entry.getKey() == null) {
                    continue;
                }
                String lower = entry.getKey().toLowerCase(Locale.ROOT);
                switch (lower) {
                    case "x-signal-key-id" -> keyId = entry.getValue();
                    case "x-signal-timestamp" -> timestamp = entry.getValue();
                    case "x-signal-nonce" -> nonce = entry.getValue();
                    case "x-signal-signature" -> signature = entry.getValue();
                    default -> {
                        // Ignore unrelated HTTP headers.
                    }
                }
            }
            return new WebhookHeaders(keyId, timestamp, nonce, signature);
        }
    }

    /**
     * Closed immutable outcome of webhook verification and parsing.
     */
    public record VerificationResult(
            VerificationStatus status,
            String signalId,
            MessageType messageType,
            String nonce,
            Long timestampEpochSeconds,
            String matchedKeyId,
            ParsedPolicyChangeEvent event) {

        public VerificationResult {
            Objects.requireNonNull(status, "status");
            if (status == VerificationStatus.VERIFIED) {
                Objects.requireNonNull(signalId, "signalId");
                Objects.requireNonNull(messageType, "messageType");
                Objects.requireNonNull(nonce, "nonce");
                Objects.requireNonNull(timestampEpochSeconds, "timestampEpochSeconds");
                Objects.requireNonNull(matchedKeyId, "matchedKeyId");
                Objects.requireNonNull(event, "event");
            } else if (event != null || signalId != null || messageType != null || nonce != null
                    || matchedKeyId != null || timestampEpochSeconds != null) {
                throw new IllegalArgumentException("non-VERIFIED result must not carry parsed fields");
            }
        }

        public boolean isVerified() {
            return status == VerificationStatus.VERIFIED;
        }

        public ParseOutcome toParseOutcome() {
            return switch (status) {
                case VERIFIED -> ParseOutcome.PARSED;
                case OVERSIZE -> ParseOutcome.OVERSIZE;
                default -> ParseOutcome.UNPARSABLE;
            };
        }

        public static VerificationResult verified(
                String signalId,
                MessageType messageType,
                String nonce,
                long timestampEpochSeconds,
                String matchedKeyId,
                ParsedPolicyChangeEvent event) {
            return new VerificationResult(
                    VerificationStatus.VERIFIED,
                    signalId,
                    messageType,
                    nonce,
                    timestampEpochSeconds,
                    matchedKeyId,
                    event);
        }

        public static VerificationResult rejected(VerificationStatus status) {
            if (status == VerificationStatus.VERIFIED) {
                throw new IllegalArgumentException("rejected status cannot be VERIFIED");
            }
            return new VerificationResult(status, null, null, null, null, null, null);
        }
    }

    /**
     * Closed 8-field JSON schema for {@code POST /api/v1/event-intake/events}.
     */
    private record WebhookPayloadDto(
            @JsonProperty("signal_id") String signalId,
            @JsonProperty("message_type") MessageType messageType,
            @JsonProperty("vendor") Vendor vendor,
            @JsonProperty("event_class") EventClass eventClass,
            @JsonProperty("event_outcome") EventOutcome eventOutcome,
            @JsonProperty("opaque_emitter_key") String opaqueEmitterKey,
            @JsonProperty("opaque_target_id") String opaqueTargetId,
            @JsonProperty("device_event_time") String deviceEventTime) {}

    private final PolicyChangeDedupeHasher dedupeHasher;
    private final Clock clock;

    public EventIntakeWebhookVerifier(PolicyChangeDedupeHasher dedupeHasher) {
        this(dedupeHasher, Clock.systemUTC());
    }

    public EventIntakeWebhookVerifier(PolicyChangeDedupeHasher dedupeHasher, Clock clock) {
        this.dedupeHasher = Objects.requireNonNull(dedupeHasher, "dedupeHasher");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Enforces the {@value #MAX_BODY_BYTES}-byte cap on {@code bodyStream} before reading further
     * or attempting JSON deserialization, verifies HMAC headers, and parses the closed JSON schema.
     */
    public VerificationResult verifyAndParse(
            WebhookHeaders headers,
            InputStream bodyStream,
            WebhookKeyMaterial keyMaterial,
            String resolvedScopeRef) throws IOException {
        Objects.requireNonNull(headers, "headers");
        Objects.requireNonNull(bodyStream, "bodyStream");
        Objects.requireNonNull(keyMaterial, "keyMaterial");

        byte[] rawBody = readBoundedBody(bodyStream);
        if (rawBody == null) {
            return VerificationResult.rejected(VerificationStatus.OVERSIZE);
        }
        try {
            return verifyAndParse(headers, rawBody, keyMaterial, resolvedScopeRef);
        } finally {
            Arrays.fill(rawBody, (byte) 0);
        }
    }

    public VerificationResult verifyAndParse(
            WebhookHeaders headers,
            byte[] rawBody,
            WebhookKeyMaterial keyMaterial) {
        return verifyAndParse(headers, rawBody, keyMaterial, null);
    }

    /**
     * Enforces the {@value #MAX_BODY_BYTES}-byte cap on {@code rawBody}, verifies required headers,
     * validates dual-{@code kid} HMAC-SHA256 in constant time, and parses the closed JSON schema.
     */
    public VerificationResult verifyAndParse(
            WebhookHeaders headers,
            byte[] rawBody,
            WebhookKeyMaterial keyMaterial,
            String resolvedScopeRef) {
        Objects.requireNonNull(headers, "headers");
        Objects.requireNonNull(keyMaterial, "keyMaterial");

        if (rawBody == null) {
            return VerificationResult.rejected(VerificationStatus.INVALID_JSON);
        }
        if (rawBody.length > MAX_BODY_BYTES) {
            return VerificationResult.rejected(VerificationStatus.OVERSIZE);
        }

        if (isBlank(headers.keyId()) || isBlank(headers.timestamp())
                || isBlank(headers.nonce()) || isBlank(headers.signature())) {
            return VerificationResult.rejected(VerificationStatus.MISSING_HEADER);
        }

        String kid = headers.keyId().trim();
        String timestampStr = headers.timestamp().trim();
        String nonce = headers.nonce().trim();
        String signature = headers.signature().trim();

        if (!EPOCH_SECONDS_PATTERN.matcher(timestampStr).matches()) {
            return VerificationResult.rejected(VerificationStatus.INVALID_TIMESTAMP);
        }
        long timestampSec;
        try {
            timestampSec = Long.parseLong(timestampStr);
        } catch (NumberFormatException e) {
            return VerificationResult.rejected(VerificationStatus.INVALID_TIMESTAMP);
        }

        Instant now = clock.instant();
        long nowSec = now.getEpochSecond();
        if (exceedsClockSkew(nowSec, timestampSec)) {
            return VerificationResult.rejected(VerificationStatus.CLOCK_SKEW_EXCEEDED);
        }

        if (!NONCE_PATTERN.matcher(nonce).matches()) {
            return VerificationResult.rejected(VerificationStatus.INVALID_NONCE);
        }

        var sigMatcher = SIGNATURE_PATTERN.matcher(signature);
        if (!sigMatcher.matches()) {
            return VerificationResult.rejected(VerificationStatus.INVALID_SIGNATURE_FORMAT);
        }
        byte[] providedDigest = LOWERCASE_HEX.parseHex(sigMatcher.group(1).toLowerCase(Locale.ROOT));

        if (!KID_PATTERN.matcher(kid).matches()) {
            return VerificationResult.rejected(VerificationStatus.UNKNOWN_KEY_ID);
        }

        byte[] selectedSecret = null;
        try {
            if (kid.equals(keyMaterial.currentKid())) {
                selectedSecret = keyMaterial.currentSecretCopy();
            } else if (keyMaterial.nextKid() != null && kid.equals(keyMaterial.nextKid())) {
                if (keyMaterial.nextValidUntil() != null && now.isAfter(keyMaterial.nextValidUntil())) {
                    return VerificationResult.rejected(VerificationStatus.EXPIRED_KEY_ID);
                }
                selectedSecret = keyMaterial.nextSecretCopy();
            } else {
                return VerificationResult.rejected(VerificationStatus.UNKNOWN_KEY_ID);
            }

            byte[] expectedDigest = computeDigest(timestampStr, nonce, rawBody, selectedSecret);
            if (!MessageDigest.isEqual(expectedDigest, providedDigest)) {
                return VerificationResult.rejected(VerificationStatus.SIGNATURE_MISMATCH);
            }
        } finally {
            if (selectedSecret != null) {
                Arrays.fill(selectedSecret, (byte) 0);
            }
        }

        return parseClosedJson(rawBody, keyMaterial.eventSourceId(), resolvedScopeRef, kid, timestampSec, nonce);
    }

    /**
     * Computes {@code "sha256=<64 lowercase hex chars>"} over
     * {@code ASCII(timestamp + "." + nonce + ".") || rawBodyBytes}.
     */
    public static String computeSignature(String timestamp, String nonce, byte[] rawBody, byte[] secret) {
        Objects.requireNonNull(timestamp, "timestamp");
        Objects.requireNonNull(nonce, "nonce");
        Objects.requireNonNull(rawBody, "rawBody");
        Objects.requireNonNull(secret, "secret");
        return "sha256=" + LOWERCASE_HEX.formatHex(computeDigest(timestamp, nonce, rawBody, secret));
    }

    private VerificationResult parseClosedJson(
            byte[] rawBody,
            String eventSourceId,
            String resolvedScopeRef,
            String matchedKid,
            long timestampSec,
            String nonce) {
        if (rawBody.length == 0) {
            return VerificationResult.rejected(VerificationStatus.INVALID_JSON);
        }
        WebhookPayloadDto dto;
        try {
            dto = STRICT_MAPPER.readValue(rawBody, WebhookPayloadDto.class);
        } catch (UnrecognizedPropertyException e) {
            return VerificationResult.rejected(VerificationStatus.INVALID_SCHEMA);
        } catch (JsonProcessingException e) {
            return VerificationResult.rejected(VerificationStatus.INVALID_JSON);
        } catch (IOException e) {
            return VerificationResult.rejected(VerificationStatus.INVALID_JSON);
        }

        if (dto == null) {
            return VerificationResult.rejected(VerificationStatus.INVALID_JSON);
        }
        if (dto.signalId() == null || dto.messageType() == null || dto.vendor() == null
                || dto.eventClass() == null || dto.eventOutcome() == null) {
            return VerificationResult.rejected(VerificationStatus.INVALID_SCHEMA);
        }

        if (!isValidToken(dto.signalId(), OPAQUE_TOKEN_PATTERN, ParsedPolicyChangeEvent.MAX_OPAQUE_TOKEN_LENGTH)) {
            return VerificationResult.rejected(VerificationStatus.INVALID_SCHEMA);
        }
        if (dto.messageType() == MessageType.HEARTBEAT && dto.eventClass() != EventClass.HEARTBEAT) {
            return VerificationResult.rejected(VerificationStatus.INVALID_SCHEMA);
        }
        if (dto.messageType() == MessageType.CHANGE_EVENT && dto.eventClass() == EventClass.HEARTBEAT) {
            return VerificationResult.rejected(VerificationStatus.INVALID_SCHEMA);
        }
        if (dto.opaqueEmitterKey() != null && !isValidToken(
                dto.opaqueEmitterKey(), OPAQUE_TOKEN_PATTERN, ParsedPolicyChangeEvent.MAX_OPAQUE_TOKEN_LENGTH)) {
            return VerificationResult.rejected(VerificationStatus.INVALID_SCHEMA);
        }
        if (dto.opaqueTargetId() != null && !isValidToken(
                dto.opaqueTargetId(), OPAQUE_TOKEN_PATTERN, ParsedPolicyChangeEvent.MAX_OPAQUE_TOKEN_LENGTH)) {
            return VerificationResult.rejected(VerificationStatus.INVALID_SCHEMA);
        }
        if (dto.deviceEventTime() != null && !isValidToken(
                dto.deviceEventTime(), DEVICE_EVENT_TIME_PATTERN, ParsedPolicyChangeEvent.MAX_DEVICE_EVENT_TIME_LENGTH)) {
            return VerificationResult.rejected(VerificationStatus.INVALID_SCHEMA);
        }

        String dedupeKey = dedupeHasher.computeDedupeKey(
                eventSourceId, resolvedScopeRef, dto.eventClass(), dto.signalId());

        ParsedPolicyChangeEvent event = new ParsedPolicyChangeEvent(
                dto.vendor(),
                dto.eventClass(),
                dto.eventOutcome(),
                null,
                dto.opaqueEmitterKey(),
                dto.opaqueTargetId(),
                dto.deviceEventTime(),
                dedupeKey);

        return VerificationResult.verified(
                dto.signalId(),
                dto.messageType(),
                nonce,
                timestampSec,
                matchedKid,
                event);
    }

    /**
     * Reads at most {@value #MAX_BODY_BYTES} bytes from {@code in}. Returns {@code null} immediately
     * if the stream contains a {@code (MAX_BODY_BYTES + 1)}-th byte, without buffering further, and
     * zeroes its temporary buffers in a {@code finally} block.
     */
    private static byte[] readBoundedBody(InputStream in) throws IOException {
        ZeroableByteArrayOutputStream out = new ZeroableByteArrayOutputStream(Math.min(1024, MAX_BODY_BYTES));
        byte[] chunk = new byte[1024];
        int total = 0;
        try {
            while (true) {
                int remainingAllowed = MAX_BODY_BYTES - total;
                int toRead = Math.min(chunk.length, remainingAllowed + 1);
                int read = in.read(chunk, 0, toRead);
                if (read == -1) {
                    return out.toByteArray();
                }
                if (total + read > MAX_BODY_BYTES) {
                    return null;
                }
                out.write(chunk, 0, read);
                total += read;
            }
        } finally {
            Arrays.fill(chunk, (byte) 0);
            out.zero();
        }
    }

    private static final class ZeroableByteArrayOutputStream extends ByteArrayOutputStream {
        ZeroableByteArrayOutputStream(int size) {
            super(size);
        }

        void zero() {
            Arrays.fill(this.buf, (byte) 0);
        }
    }

    private static byte[] computeDigest(String timestamp, String nonce, byte[] rawBody, byte[] secret) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secret, HMAC_ALGORITHM));
            byte[] prefix = (timestamp + "." + nonce + ".").getBytes(StandardCharsets.US_ASCII);
            mac.update(prefix);
            mac.update(rawBody);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("webhook HMAC-SHA256 verification failed", e);
        }
    }

    private static boolean exceedsClockSkew(long nowSec, long timestampSec) {
        long diff = nowSec >= timestampSec ? nowSec - timestampSec : timestampSec - nowSec;
        return diff < 0 || diff > MAX_CLOCK_SKEW_SECONDS;
    }

    private static boolean isValidToken(String value, Pattern pattern, int maxLength) {
        if (value.isEmpty() || value.length() > maxLength) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return false;
            }
        }
        return pattern.matcher(value).matches();
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private static ObjectMapper createStrictMapper() {
        ObjectMapper mapper = JsonMapper.builder()
                .disable(MapperFeature.ALLOW_COERCION_OF_SCALARS)
                .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
                .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
                .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
                .build();
        mapper.getFactory().setStreamReadConstraints(StreamReadConstraints.builder()
                .maxNestingDepth(8)
                .maxStringLength(MAX_BODY_BYTES)
                .build());
        return mapper;
    }
}
