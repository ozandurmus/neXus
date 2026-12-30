package com.securityexpert.nexus.ui2.service.change;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * What an edit order would write, as {@link EditCompiler} computed it from stored data. Nothing in it was read from a manager
 * now and nothing in it is stored or sent. It holds object names and addresses as the policy has them: a caller that shows
 * it has to mask it.
 *
 * @param policyCollectedAt  when the stored policy was collected
 * @param objectsCollectedAt the oldest stored object list of the policy's own domain that was read; null when there is none
 * @param rules              the planned new rules, in the order of the operations; a refused rule is not among them,
 *                           except one refused as wider than its anchor, which stays with that answer
 * @param newObjects         every object that would be created, once each
 */
record EditPlan(String policyCollectedAt, String objectsCollectedAt, List<RulePlan> rules, List<Label> labels,
        List<NewObject> newObjects, List<Notice> warnings, List<Notice> refusals, Total notWider) {

    EditPlan {
        rules = List.copyOf(rules);
        labels = List.copyOf(labels);
        newObjects = List.copyOf(newObjects);
        warnings = List.copyOf(warnings);
        refusals = List.copyOf(refusals);
    }

    /** CANNOT_TELL: at least one entry could not be decided, so the rule is not yet writable as shown. */
    enum RuleState {
        TO_WRITE, ALREADY_THERE, CANNOT_TELL
    }

    enum EntryState {
        FOUND, NEW, SAME, CANNOT_TELL
    }

    /**
     * One new rule above its anchor. For {@code ALREADY_THERE}, {@code existing} is the rule that stands there, and name and
     * comment are its own.
     *
     * @param action    the anchor's action
     * @param track     the anchor's track: type and settings
     * @param installOn the anchor's install-on names
     * @param notWider  whether the rule is proven not wider than its anchor
     */
    record RulePlan(RuleState state, String name, String comment, String action, List<String> track,
            List<String> installOn, List<Entry> source, List<Entry> destination, List<Entry> service, Place place,
            Existing existing, Proof notWider) {
        RulePlan {
            track = List.copyOf(track);
            installOn = List.copyOf(installOn);
            source = List.copyOf(source);
            destination = List.copyOf(destination);
            service = List.copyOf(service);
        }
    }

    /**
     * The answer of {@code Containment} for one rule: INSIDE, WIDER or CANNOT_TELL; {@code cell} is source, destination,
     * service or other, null for INSIDE. {@code verdict} repeats {@code state} under the name the preview page reads.
     */
    record Proof(String state, String cell, String reason, String verdict) {
    }

    /** The answer for the whole plan: the worst of its rules and how many gave each; CANNOT_TELL when there is no rule. */
    record Total(String state, int inside, int wider, int cannotTell) {
    }

    /** Directly above this rule; number and name are those of the stored policy, number is null when it has none. */
    record Place(String anchorUid, Integer number, String name, String layer) {
    }

    record Existing(String uid, Integer number, String name) {
    }

    /**
     * One entry of a cell. FOUND: an existing object ({@code name}, {@code uid}); {@code others} are further objects with the
     * same value. NEW: {@code name} by format. SAME: the anchor's own cell, {@code anchorObjects} are its names.
     * CANNOT_TELL: {@code name} is the wanted name and {@code why} says what is missing. {@code handler}: only of a FOUND
     * service that was chosen although it has a protocol handler; it is left out of the stored plan when there is none.
     */
    record Entry(EntryState state, String type, String value, String name, String uid, List<Other> others,
            List<String> anchorObjects, String why, @JsonInclude(JsonInclude.Include.NON_NULL) String handler) {
        Entry {
            others = List.copyOf(others);
            anchorObjects = List.copyOf(anchorObjects);
        }

        Entry(EntryState state, String type, String value, String name, String uid, List<Other> others,
                List<String> anchorObjects, String why) {
            this(state, type, value, name, uid, others, anchorObjects, why, null);
        }
    }

    record Other(String name, String uid) {
    }

    /** The comment the anchor would get; {@code changed} is false when the label already stands there. */
    record Label(String anchorUid, Integer number, String name, String comment, boolean changed) {
    }

    record NewObject(String name, String type, String value) {
    }

    /** A warning or a refusal: a closed code, what it is about, and the reason in words. */
    record Notice(String code, String subject, String text) {
    }
}
