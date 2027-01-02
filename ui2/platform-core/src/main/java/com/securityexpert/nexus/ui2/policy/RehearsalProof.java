package com.securityexpert.nexus.ui2.policy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Whether a rehearsal leaves a fact open that a real run of the same order depends on
 * ({@code RULE_CHANGE_JOBS_CONTRACT_V2} sections 3.3 and 6): a real step does not start while one of T1-T9 is open. The
 * service asks at approval, the change program again when it starts. A fact that was not observed is open, and so is
 * {@code NO}, {@code NOT_SEEN} or {@code UNKNOWN}. T3 (a refusal or warning stops any run) and T10 (no publish) cannot be
 * required. The sentences hold code words only, never a name.
 */
public final class RehearsalProof {

    /** A rehearsal counts this many days from the moment it ended. */
    public static final int DAYS = 7;

    public static final String NONE = "A rehearsal of this same order that ended Done in the last " + DAYS
            + " days is needed before a real run.";

    /**
     * What a rehearsal showed: {@code facts} by {@code "T6 PLACED_ABOVE"}, and the names of the planned new objects it
     * found on the manager and therefore did not create.
     */
    public record Rehearsal(Map<String, String> facts, Set<String> reusedObjects) {
        public Rehearsal {
            facts = Map.copyOf(facts);
            reusedObjects = Set.copyOf(reusedObjects);
        }
    }

    private static final Set<String> NOT_SETTLED = Set.of("NO", "NOT_SEEN", "UNKNOWN");
    private static final String LOCKED = "LOCKED_BY_OTHER_SESSION";

    private RehearsalProof() {
    }

    /** One sentence per open fact the order depends on; empty: a real run of this order may start. */
    public static List<String> open(RuleChangeDigest.Write order, Rehearsal seen) {
        Objects.requireNonNull(order, "order");
        Objects.requireNonNull(seen, "seen");
        Map<String, String> needed = new LinkedHashMap<>();
        needed.put("T8 SESSIONS_UNDERSTOOD", "an earlier session of the account can be seen");
        for (RuleChangeDigest.WriteObject object : order.objects()) {
            // An existing object is not created, so nothing of its creation has to be seen.
            if (object.type() == null || object.reusedUid() != null || seen.reusedObjects().contains(object.name())) {
                continue;
            }
            String type = object.type().toUpperCase(Locale.ROOT).replace('-', '_');
            String word = object.type().replace('-', ' ');
            needed.put("T1 NAME_SEARCH_ANSWERED", "the manager answers a search by object name");
            needed.put("T2 READ_" + type, "a " + word + " object is read as it stands on the manager");
            if (object.type().startsWith("service-")) {
                needed.put("T5 " + type + "_MATCH_FOR_ANY_FALSE", "a new " + word + " does not match Any");
                needed.put("T5 " + type + "_PLAIN_PORT", "a new " + word + " is a plain port");
            } else {
                needed.put("T4 " + type + "_READ_BACK_SAME", "a new " + word + " reads back as sent");
            }
        }
        boolean merge = order.merge() != null;
        if (!order.rules().isEmpty()) {
            needed.put("T6 PLACED_ABOVE", merge ? "the merged rule lands directly above the first old rule"
                    : "a new rule lands directly above the narrowed rule");
            needed.put("T6 NAME_KEPT", "a new rule keeps its name");
            needed.put("T6 COMMENT_KEPT", "a comment is kept in full");
            needed.put("T6 UNSENT_TIME_IS_ANY", "a time that is not sent is Any");
            needed.put("T6 UNSENT_VPN_IS_ANY", "a VPN that is not sent is Any");
            needed.put("T6 UNSENT_CONTENT_IS_ANY", "a content that is not sent is Any");
        }
        if (order.anchorComment() != null) {
            needed.put("T7 LOCK_SEEN_BY_OTHERS", "another session sees the narrowed rule locked");
        }
        if (merge) {
            needed.put("T6 DISABLED_BESIDE_NEW_RULE", "an old rule can be disabled in the session that holds the new rule");
            needed.put("T6 OLD_RULES_ONLY_DISABLED", "an old rule changes only in its enabled state and its comment");
            needed.put("T7 LOCK_SEEN_BY_OTHERS", "another session sees the old rules locked");
        }
        needed.put("T9 LOCK_RELEASED", "a discard frees the lock");
        needed.put("T9 RULES_GONE", "a discard removes the new rules");
        if (!merge) {
            needed.put("T9 OBJECTS_GONE", "a discard removes the new objects");
        }

        List<String> open = new ArrayList<>();
        needed.forEach((key, question) -> {
            String value = seen.facts().get(key);
            boolean settled = key.startsWith("T7 ") ? LOCKED.equals(value) : "YES".equals(value);
            if (!settled) {
                open.add(sentence(key, question, value));
            }
        });
        if (merge) {
            // A merge creates no object, and an object its proofs need and cannot read stops every run by itself.
            return List.copyOf(open);
        }
        // An object that could not be read was one the rehearsal looked at, so the order depends on it.
        seen.facts().entrySet().stream()
                .filter(fact -> fact.getKey().startsWith("T2 ") && !needed.containsKey(fact.getKey())
                        && NOT_SETTLED.contains(fact.getValue()))
                .map(Map.Entry::getKey).sorted()
                .forEach(key -> open.add(sentence(key, "every object of the order is read as it stands", "NO")));
        return List.copyOf(open);
    }

    private static String sentence(String key, String question, String value) {
        return "Open fact " + key.substring(0, key.indexOf(' ')) + ": " + question + " ("
                + (value == null ? "the rehearsal did not observe it" : "the rehearsal saw " + value) + ").";
    }
}
