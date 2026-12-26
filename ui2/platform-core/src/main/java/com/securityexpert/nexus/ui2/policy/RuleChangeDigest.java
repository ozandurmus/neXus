package com.securityexpert.nexus.ui2.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * The digest an approval of a rule change job binds (docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md section 5); the content
 * digest of one rule comes from {@link RuleComparison}. SHA-256 over length-prefixed parts, so no two different inputs read the same; no
 * value is case-folded, reordered or otherwise normalised. Every later step that compares a rule or a job uses this class.
 */
public final class RuleChangeDigest {

    /** One rule of the job, in job order. */
    public record Rule(String managerId, String target, String uid, String name, String layerOrOwner, String contentDigest) {
    }

    private RuleChangeDigest() {
    }

    /**
     * In the contract's order: action, manager and target (with each rule, since a job may span policies), credential
     * reference, settings, the approved request lines, and per rule UID, name, layer or owner group and content digest.
     *
     * @param credentialReference null until the account choice exists
     * @param settings            in a fixed order (the caller's map must iterate in it)
     * @param requestLines        empty until requests are built
     */
    public static String job(String action, String credentialReference, Map<String, String> settings,
            List<String> requestLines, List<Rule> rules) {
        MessageDigest digest = sha256();
        put(digest, "job", action, credentialReference, Integer.toString(settings.size()));
        settings.forEach((key, value) -> put(digest, key, value));
        put(digest, Integer.toString(requestLines.size()));
        requestLines.forEach(line -> put(digest, line));
        put(digest, Integer.toString(rules.size()));
        for (Rule rule : rules) {
            put(digest, rule.managerId(), rule.target(), rule.uid(), rule.name(), rule.layerOrOwner(), rule.contentDigest());
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    /** A null part is written as {@code -}, so it never equals an empty one. */
    private static void put(MessageDigest digest, String... parts) {
        for (String part : parts) {
            if (part == null) {
                digest.update((byte) '-');
                continue;
            }
            byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
            digest.update((bytes.length + ":").getBytes(StandardCharsets.US_ASCII));
            digest.update(bytes);
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }
}
