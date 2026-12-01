package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventClass;

/**
 * Domain-separated, keyed HMAC-SHA256 dedupe-key generator for policy-change events.
 *
 * <p>Mirrors {@code HostnameFingerprint}: key material is loaded explicitly from base64 (or raw
 * bytes supplied by a secret loader) with zero hardcoded literals or fallback keys. Every input
 * field is length-prefixed with a presence marker so values can never collide across field
 * boundaries or conflate {@code null} with an empty string.</p>
 */
public final class PolicyChangeDedupeHasher {

    private static final String ALGORITHM = "HmacSHA256";
    public static final String DOMAIN = "policy-event-dedupe-v1";

    private static final byte TAG_PRIMARY = 0x01;
    private static final byte TAG_FALLBACK = 0x02;
    private static final byte FIELD_NULL = 0x00;
    private static final byte FIELD_PRESENT = 0x01;

    private static final HexFormat LOWERCASE_HEX = HexFormat.of();

    private final SecretKeySpec key;

    private PolicyChangeDedupeHasher(SecretKeySpec key) {
        this.key = key;
    }

    /**
     * Constructs a hasher from a base64-encoded HMAC key (e.g. from
     * {@code UI2_HOSTNAME_FINGERPRINT_KEY_FILE}). Never uses a default or fallback key.
     */
    public static PolicyChangeDedupeHasher fromBase64Key(String base64Key) {
        if (base64Key == null || base64Key.isBlank()) {
            throw new IllegalArgumentException("policy change dedupe key must not be null or blank");
        }
        byte[] raw = Base64.getDecoder().decode(base64Key.strip());
        try {
            if (raw.length == 0) {
                throw new IllegalArgumentException("policy change dedupe key must not decode to zero bytes");
            }
            return new PolicyChangeDedupeHasher(new SecretKeySpec(raw, ALGORITHM));
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    /**
     * Constructs a hasher from raw secret key bytes without retaining a reference to the caller's array.
     */
    public static PolicyChangeDedupeHasher fromRawKey(byte[] rawKey) {
        if (rawKey == null || rawKey.length == 0) {
            throw new IllegalArgumentException("policy change dedupe key must not be null or empty");
        }
        return new PolicyChangeDedupeHasher(new SecretKeySpec(rawKey, ALGORITHM));
    }

    /**
     * Computes a 64-character lowercase hex HMAC-SHA256 dedupe key over
     * {@code (eventSourceId, resolvedScopeRef, eventClass, vendorUniqueOrSessionToken)}
     * under domain {@value #DOMAIN} with length-prefixed framing.
     */
    public String computeDedupeKey(
            String eventSourceId,
            String resolvedScopeRef,
            EventClass eventClass,
            String vendorUniqueOrSessionToken) {
        Objects.requireNonNull(eventSourceId, "eventSourceId");
        Objects.requireNonNull(eventClass, "eventClass");

        Mac mac = newInitializedMac();
        updateLengthPrefixed(mac, DOMAIN);
        mac.update(TAG_PRIMARY);
        updateLengthPrefixed(mac, eventSourceId);
        updateLengthPrefixed(mac, resolvedScopeRef);
        updateLengthPrefixed(mac, eventClass.name());
        updateLengthPrefixed(mac, vendorUniqueOrSessionToken);
        return LOWERCASE_HEX.formatHex(mac.doFinal());
    }

    /**
     * Computes a domain-separated fallback dedupe key when a vendor audit stream lacks a native
     * unique log ID (e.g. Check Point {@code sk144192} events falling back to
     * {@code operationNo}, verbatim {@code deviceEventTime}, and {@code session_name}).
     *
     * <p>Tagged distinctly from {@link #computeDedupeKey} so fallback tuples can never collide with
     * primary unique-ID keys, and zeroing temporary UTF-8 buffers immediately after updating the
     * MAC so raw session names do not linger in heap arrays.</p>
     */
    public String computeFallbackDedupeKey(
            String eventSourceId,
            String resolvedScopeRef,
            EventClass eventClass,
            Integer operationNo,
            String deviceEventTime,
            String sessionOrEmitterToken) {
        Objects.requireNonNull(eventSourceId, "eventSourceId");
        Objects.requireNonNull(eventClass, "eventClass");

        Mac mac = newInitializedMac();
        updateLengthPrefixed(mac, DOMAIN);
        mac.update(TAG_FALLBACK);
        updateLengthPrefixed(mac, eventSourceId);
        updateLengthPrefixed(mac, resolvedScopeRef);
        updateLengthPrefixed(mac, eventClass.name());
        updateLengthPrefixed(mac, operationNo == null ? null : operationNo.toString());
        updateLengthPrefixed(mac, deviceEventTime);
        updateLengthPrefixed(mac, sessionOrEmitterToken);
        return LOWERCASE_HEX.formatHex(mac.doFinal());
    }

    private Mac newInitializedMac() {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(key);
            return mac;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("policy change dedupe HMAC could not be initialized", e);
        }
    }

    private static void updateLengthPrefixed(Mac mac, String value) {
        if (value == null) {
            mac.update(FIELD_NULL);
            return;
        }
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        try {
            mac.update(FIELD_PRESENT);
            int len = utf8.length;
            mac.update((byte) (len >>> 24));
            mac.update((byte) (len >>> 16));
            mac.update((byte) (len >>> 8));
            mac.update((byte) len);
            mac.update(utf8);
        } finally {
            Arrays.fill(utf8, (byte) 0);
        }
    }
}
