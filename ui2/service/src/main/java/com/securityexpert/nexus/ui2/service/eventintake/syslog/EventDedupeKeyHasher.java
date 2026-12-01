package com.securityexpert.nexus.ui2.service.eventintake.syslog;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Keyed HMAC-SHA256 deduplication key generator for policy-change event intake
 * ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §4.7).
 *
 * <p>Uses a caller-supplied 32-byte secret key (matching {@code UI2_HOSTNAME_FINGERPRINT_KEY_FILE})
 * with domain separation under {@link #DOMAIN} ({@code "policy-event-dedupe-v1"}) and unambiguous
 * length-prefixed framing of {@code (eventSourceId, resolvedScopeRef, eventClass,
 * vendorUniqueOrSessionToken)} so concatenated boundaries such as {@code ("ab", "c")} and
 * {@code ("a", "bc")} can never collide.</p>
 */
public final class EventDedupeKeyHasher {

    public static final String DOMAIN = "policy-event-dedupe-v1";
    public static final int REQUIRED_KEY_LENGTH_BYTES = 32;
    public static final String OUTPUT_PREFIX = "hmac-sha256:";

    private static final String ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWERCASE_HEX = HexFormat.of();

    private final SecretKeySpec keySpec;
    private final byte[] domainUtf8;

    public EventDedupeKeyHasher(byte[] key) {
        this(key, DOMAIN);
    }

    EventDedupeKeyHasher(byte[] key, String domain) {
        Objects.requireNonNull(key, "key");
        if (key.length != REQUIRED_KEY_LENGTH_BYTES) {
            throw new IllegalArgumentException(
                    "HMAC key must be exactly " + REQUIRED_KEY_LENGTH_BYTES + " bytes");
        }
        if (domain == null || domain.isEmpty() || domain.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("domain must be non-empty and contain no NUL");
        }
        this.keySpec = new SecretKeySpec(key.clone(), ALGORITHM);
        this.domainUtf8 = domain.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Builds a hasher from a base64-encoded 32-byte key (as stored in
     * {@code UI2_HOSTNAME_FINGERPRINT_KEY_FILE}).
     */
    public static EventDedupeKeyHasher fromBase64Key(String base64Key) {
        Objects.requireNonNull(base64Key, "base64Key");
        byte[] decoded = Base64.getDecoder().decode(base64Key.strip());
        return new EventDedupeKeyHasher(decoded);
    }

    /**
     * Computes {@code hmac-sha256:<64-lowercase-hex>} over length-prefixed
     * {@code (eventSourceId, resolvedScopeRef, eventClass.name(), vendorUniqueOrSessionToken)}.
     *
     * @return the key, or {@code null} when {@code vendorUniqueOrSessionToken} is {@code null}: an
     *         event with no token and no parsable event time is never deduplicated, because a
     *         constant key would make every such event of one scope a "duplicate" for 24 hours.
     */
    public String compute(
            String eventSourceId,
            String resolvedScopeRef,
            SyslogEventParseResult.EventClass eventClass,
            String vendorUniqueOrSessionToken
    ) {
        Objects.requireNonNull(eventClass, "eventClass");
        return compute(eventSourceId, resolvedScopeRef, eventClass.name(), vendorUniqueOrSessionToken);
    }

    /**
     * Computes {@code hmac-sha256:<64-lowercase-hex>} over length-prefixed
     * {@code (eventSourceId, resolvedScopeRef, eventClass, vendorUniqueOrSessionToken)}.
     *
     * @return the key, or {@code null} when {@code vendorUniqueOrSessionToken} is {@code null}
     *         (never deduplicate such an event; see {@link SyslogEventParseResult#dedupable()}).
     */
    public String compute(
            String eventSourceId,
            String resolvedScopeRef,
            String eventClass,
            String vendorUniqueOrSessionToken
    ) {
        Objects.requireNonNull(eventSourceId, "eventSourceId");
        Objects.requireNonNull(resolvedScopeRef, "resolvedScopeRef");
        Objects.requireNonNull(eventClass, "eventClass");
        if (vendorUniqueOrSessionToken == null) {
            return null;
        }

        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(keySpec);
            updateLengthPrefixedBytes(mac, domainUtf8);
            updateLengthPrefixedString(mac, eventSourceId);
            updateLengthPrefixedString(mac, resolvedScopeRef);
            updateLengthPrefixedString(mac, eventClass);
            updateLengthPrefixedString(mac, vendorUniqueOrSessionToken);
            byte[] digest = mac.doFinal();
            return OUTPUT_PREFIX + LOWERCASE_HEX.formatHex(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    private static void updateLengthPrefixedString(Mac mac, String value) {
        mac.update((byte) 0x01);
        updateLengthPrefixedBytes(mac, value.getBytes(StandardCharsets.UTF_8));
    }

    private static void updateLengthPrefixedBytes(Mac mac, byte[] bytes) {
        int len = bytes.length;
        mac.update((byte) (len >>> 24));
        mac.update((byte) (len >>> 16));
        mac.update((byte) (len >>> 8));
        mac.update((byte) len);
        mac.update(bytes);
    }
}
