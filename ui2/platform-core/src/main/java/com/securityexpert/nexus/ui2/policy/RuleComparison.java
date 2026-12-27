package com.securityexpert.nexus.ui2.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

/**
 * Is a rule on the manager still the rule that was checked and approved? (RULE_CHANGE_JOBS_CONTRACT sections 5 and 6: a rule
 * whose content digest differs from the approval is skipped.) The check knows a rule from the stored policy, the run knows it
 * from the manager's answer: two different forms. Both sides therefore fill the same {@link Content} by hand and compare
 * {@link #digest}. A digest of the manager's raw text, or of a stored rule with its object references, can never be equal
 * between the two and must not be used here.
 *
 * <p>Object cells hold the objects' names as the manager writes them, in its order; nothing is folded, sorted or guessed. A
 * reference that has no name in the stored policy is {@link #UNREADABLE}: such a rule has no digest and is not approvable.</p>
 */
public final class RuleComparison {
    /** One cell: its names in the manager's order. */
    public record Cell(boolean negated, List<String> names) {
        public Cell {
            names = List.copyOf(names);
        }
    }

    /**
     * What is compared, and nothing else.
     *
     * @param uid         the vendor's rule UID, as given
     * @param name        empty when the rule has none
     * @param enabled     never null: a rule of unknown state cannot be compared
     * @param application Palo Alto applications; Check Point: an empty, not negated cell
     * @param from        Palo Alto source zones; Check Point: empty
     * @param to          Palo Alto destination zones; Check Point: empty
     * @param comment     Palo Alto description, Check Point comments; empty when there is none
     * @param log         Palo Alto: log at start and end, and the log setting; Check Point: the track
     * @param appliesTo   Palo Alto: the target; Check Point: install-on
     * @param time        Palo Alto: the schedule; Check Point: the time objects
     */
    public record Content(String uid, String name, boolean enabled, String action, Cell source, Cell destination,
            Cell service, Cell application, List<String> from, List<String> to, String comment, List<String> log,
            List<String> appliesTo, List<String> time) {
        public Content {
            Objects.requireNonNull(uid, "uid");
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(action, "action");
            Objects.requireNonNull(source, "source");
            Objects.requireNonNull(destination, "destination");
            Objects.requireNonNull(service, "service");
            Objects.requireNonNull(application, "application");
            Objects.requireNonNull(comment, "comment");
            from = List.copyOf(from);
            to = List.copyOf(to);
            log = List.copyOf(log);
            appliesTo = List.copyOf(appliesTo);
            time = List.copyOf(time);
        }

        @Override
        public String toString() {
            return "Content";
        }
    }

    public static final String UNREADABLE = "\u0000unreadable";

    private RuleComparison() {
    }

    /** SHA-256 over length-prefixed parts, so no two different contents read the same. */
    public static String digest(Content rule) {
        MessageDigest digest = sha256();
        put(digest, "rule-comparison-2");
        put(digest, rule.uid());
        put(digest, rule.name());
        put(digest, Boolean.toString(rule.enabled()));
        put(digest, rule.action());
        for (Cell cell : List.of(rule.source(), rule.destination(), rule.service(), rule.application())) {
            put(digest, Boolean.toString(cell.negated()));
            put(digest, cell.names());
        }
        put(digest, rule.from());
        put(digest, rule.to());
        put(digest, rule.comment());
        put(digest, rule.log());
        put(digest, rule.appliesTo());
        put(digest, rule.time());
        return HexFormat.of().formatHex(digest.digest());
    }

    private static void put(MessageDigest digest, List<String> values) {
        put(digest, Integer.toString(values.size()));
        values.forEach(value -> put(digest, value));
    }

    private static void put(MessageDigest digest, String value) {
        if (UNREADABLE.equals(value)) {
            throw new IllegalArgumentException("a rule with an unreadable reference has no digest");
        }
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        digest.update((bytes.length + ":").getBytes(StandardCharsets.US_ASCII));
        digest.update(bytes);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }
}
