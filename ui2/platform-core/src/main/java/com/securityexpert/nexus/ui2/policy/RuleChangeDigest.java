package com.securityexpert.nexus.ui2.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * The digests of a rule change job (docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md section 5): the content digest of one
 * rule and the digest an approval binds. SHA-256 over length-prefixed parts, so no two different inputs read the same; no
 * value is case-folded, reordered or otherwise normalised. Every later step that compares a rule or a job uses this class.
 */
public final class RuleChangeDigest {

    /** Extras that say who touched a rule and when, or how it was read: not the content of the rule. */
    private static final java.util.Set<String> NOT_CONTENT = java.util.Set.of("last-modified", "last-modifier",
            "time-uncollected");

    /** One rule of the job, in job order. */
    public record Rule(String managerId, String target, String uid, String name, String layerOrOwner, String contentDigest) {
    }

    private RuleChangeDigest() {
    }

    /**
     * What the stored rule says: identity, state, action, cells, log, comment and vendor extras. Its number (position) and hit
     * counters are not content.
     */
    public static String content(PolicySnapshot.Rule rule) {
        MessageDigest digest = sha256();
        put(digest, "rule", rule.uuid(), rule.name(), rule.enabled() == null ? null : rule.enabled().toString(), rule.action());
        for (PolicySnapshot.Cell cell : new PolicySnapshot.Cell[] {rule.source(), rule.destination(), rule.service(),
                rule.application()}) {
            if (cell == null) {
                put(digest, (String) null);
                continue;
            }
            put(digest, Boolean.toString(cell.negated()), Integer.toString(cell.refs().size()));
            cell.refs().forEach(ref -> put(digest, ref));
        }
        put(digest, rule.log(), rule.comment());
        // Rule keeps its extras in sorted key order.
        rule.extras().forEach((key, values) -> {
            if (NOT_CONTENT.contains(key)) return;
            put(digest, key, Integer.toString(values.size()));
            values.forEach(value -> put(digest, value));
        });
        return HexFormat.of().formatHex(digest.digest());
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
