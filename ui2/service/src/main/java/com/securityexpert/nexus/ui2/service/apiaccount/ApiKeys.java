package com.securityexpert.nexus.ui2.service.apiaccount;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Pattern;

import com.fasterxml.jackson.annotation.JsonValue;

/**
 * The key of an API account (contract section 2): {@code owk_<key id>_<secret>}, read by position. The key id is 16 lower-case
 * hex characters and not secret; the secret is 32 random bytes as 43 base64url characters. Only the SHA-256 of the whole key is
 * ever stored.
 */
public final class ApiKeys {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern IN_TEXT = Pattern.compile("(?i)owk_[0-9a-f]{16}_");

    /** The key text for the one answer that shows it: written to JSON as the text, printed anywhere else as nothing. */
    public record Shown(String text) {
        @Override
        @JsonValue
        public String text() {
            return text;
        }

        @Override
        public String toString() {
            return "[key shown once]";
        }
    }

    public record Minted(String keyId, Shown key, String digest) {
        @Override
        public String toString() {
            return "Minted[redacted]";
        }
    }

    private ApiKeys() {
    }

    static Minted mint() {
        byte[] id = new byte[8];
        byte[] secret = new byte[32];
        RANDOM.nextBytes(id);
        RANDOM.nextBytes(secret);
        String keyId = HexFormat.of().formatHex(id);
        String key = "owk_" + keyId + "_" + Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
        return new Minted(keyId, new Shown(key), digest(key));
    }

    /** SHA-256 of the whole key, lower-case hex, as stored in {@code api_account_key.key_digest}. */
    static String digest(String key) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** Whether a typed text holds a key, so that none is stored or audited by a slip of the clipboard. */
    static boolean isIn(String text) {
        return IN_TEXT.matcher(text).find();
    }
}
