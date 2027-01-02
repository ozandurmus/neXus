package com.securityexpert.nexus.ui2.policy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Predicate;

/**
 * What a Panorama rehearsal has to show before a real run of the same order
 * ({@code RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27} sections 5.2 and 9): one fact per request line that is still to be
 * proven in the rehearsal (P1-P4, P6, P7, Q1-Q5, A1-A7), with the validation (V2) and the proven take back. An order asks
 * only for the lines it would send. The partial commit (P9) is never sent in a rehearsal, so no fact stands for it.
 *
 * <p>The service asks at approval and the job page, the change program again when it starts. The rehearsal records each
 * fact under a test of section 6. {@code YES} is proven; the validation also counts when a person accepted its warning
 * ({@link #WARNED_ACCEPTED}). The words hold no name.</p>
 */
public final class PanRehearsalFacts {

    /**
     * One fact: the test and fact word it is recorded under, the request lines it proves and, in plain words, what it
     * shows.
     */
    public record Fact(String test, String fact, String lines, String words) {
        public String key() {
            return test + " " + fact;
        }
    }

    /**
     * The value of {@link #VALIDATED} when the validation ended OK with warning lines and a person chose to go on. It is
     * not {@code YES}: the job page says it was warned and accepted, not clean. It opens the real run like a clean one
     * ({@code PO_DECISION_RECORD_2027_01_01_PAN_REAL_RUN_ON}), which validates and asks again.
     */
    public static final String WARNED_ACCEPTED = "WARNED_ACCEPTED";

    public static final Fact SIGN_IN = fact("T1", "SIGN_IN", "P1", "The change account can sign in to Panorama");
    public static final Fact PENDING_AND_LOCKS = fact("T1", "PENDING_AND_LOCKS_READ", "P2",
            "Changes that are not committed and locks are read");
    public static final Fact LOCK_LISTED = fact("T3", "LOCK_LISTED", "P4",
            "The configuration lock is added and shows in the list of locks");
    public static final Fact HIERARCHY = fact("T2", "HIERARCHY_READ", "Q1", "The device group hierarchy is read");
    public static final Fact OBJECTS_READ = fact("T2", "OBJECT_CONTAINERS_READ", "Q2-Q5",
            "Address, address group, service and service group objects are read in every scope");
    public static final Fact RULEBASES = fact("T5", "RULEBASES_READ", "P3",
            "Both security rulebases of the device group are read");
    public static final Fact ADDRESS_CREATED = fact("T4", "ADDRESS_READ_BACK_SAME", "A1",
            "A new host or network object reads back as sent");
    public static final Fact RANGE_CREATED = fact("T4", "RANGE_READ_BACK_SAME", "A2",
            "A new address range object reads back as sent");
    public static final Fact SERVICE_CREATED = fact("T4", "SERVICE_READ_BACK_SAME", "A3",
            "A new service object reads back as sent");
    public static final Fact RULE_CREATED = fact("T5", "RULE_READ_BACK_SAME", "A4", "A new rule reads back as sent");
    public static final Fact RULE_PLACED = fact("T5", "PLACED_ABOVE", "A5",
            "A new rule stands directly above the narrowed rule");
    public static final Fact LABEL_WRITTEN = fact("T6", "LABEL_READ_BACK_SAME", "A6",
            "The label reads back as sent in the description of the narrowed rule");
    public static final Fact VALIDATED = fact("T10", "VALIDATE_OK", "V2",
            "Panorama validates the change without an error or a warning");
    public static final Fact LABEL_RESTORED = fact("T7", "LABEL_PUT_BACK", "P6",
            "The old description of the narrowed rule is put back");
    public static final Fact RULES_DELETED = fact("T7", "NEW_RULES_DELETED", "P7", "The new rules are deleted again");
    public static final Fact OBJECTS_DELETED = fact("T7", "NEW_OBJECTS_DELETED", "A7",
            "The new objects are deleted again");
    public static final Fact TAKEN_BACK = fact("T7", "TAKE_BACK_PROVEN", "P6, P7, A7",
            "After the take back the rules and objects of the device group are as they were before the job");
    public static final Fact LOCK_REMOVED = fact("T3", "LOCK_REMOVED", "P4", "The configuration lock is removed again");

    private PanRehearsalFacts() {
    }

    private static Fact fact(String test, String fact, String lines, String words) {
        return new Fact(test, fact, lines, words);
    }

    /** The facts a real run of the order depends on, in the order the rehearsal meets them. */
    public static List<Fact> needed(RuleChangeDigest.Write order) {
        Objects.requireNonNull(order, "order");
        Predicate<String> creates = type -> order.objects().stream()
                .anyMatch(object -> object.reusedUid() == null && type.equals(object.type()));
        boolean address = creates.test("host") || creates.test("network");
        boolean range = creates.test("address-range");
        boolean service = creates.test("service-tcp") || creates.test("service-udp");
        boolean rules = !order.rules().isEmpty();
        boolean label = order.anchorComment() != null;
        List<Fact> needed = new ArrayList<>(List.of(SIGN_IN, PENDING_AND_LOCKS, LOCK_LISTED, HIERARCHY, OBJECTS_READ,
                RULEBASES));
        if (address) needed.add(ADDRESS_CREATED);
        if (range) needed.add(RANGE_CREATED);
        if (service) needed.add(SERVICE_CREATED);
        if (rules) needed.addAll(List.of(RULE_CREATED, RULE_PLACED));
        if (label) needed.add(LABEL_WRITTEN);
        needed.add(VALIDATED);
        if (label) needed.add(LABEL_RESTORED);
        if (rules) needed.add(RULES_DELETED);
        if (address || range || service) needed.add(OBJECTS_DELETED);
        needed.addAll(List.of(TAKEN_BACK, LOCK_REMOVED));
        return List.copyOf(needed);
    }

    /** One sentence per open fact the order depends on; empty: a real run of this order may start. */
    public static List<String> open(RuleChangeDigest.Write order, Map<String, String> facts) {
        Objects.requireNonNull(facts, "facts");
        return needed(order).stream().filter(fact -> !shown(fact, facts.get(fact.key()))).map(fact -> {
            String value = facts.get(fact.key());
            return "Open fact " + fact.lines() + ": " + fact.words() + " ("
                    + (value == null ? "the rehearsal did not observe it" : "the rehearsal saw " + value) + ").";
        }).toList();
    }

    private static boolean shown(Fact fact, String value) {
        return "YES".equals(value) || fact.equals(VALIDATED) && WARNED_ACCEPTED.equals(value);
    }
}
