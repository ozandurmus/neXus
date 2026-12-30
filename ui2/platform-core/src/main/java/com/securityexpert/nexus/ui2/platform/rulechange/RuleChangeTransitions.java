package com.securityexpert.nexus.ui2.platform.rulechange;

import java.util.Map;
import java.util.Set;

/**
 * The permitted state changes of a job, a batch and a rule (contract section 4). The database holds the same table
 * ({@code ui2_rule_change_transition_allowed}, V466) and is what enforces it; an integration test keeps the two equal.
 * Staying in a state is always permitted.
 */
public final class RuleChangeTransitions {

    /**
     * The code of a job that waits for a person's answer to a validation warning. Unlike every other wait for a person,
     * the run that asked is still going and holds its session and its lock.
     */
    public static final String WAITING_FOR_VALIDATION_ANSWER = "WAITING_FOR_VALIDATION_ANSWER";

    public static final Map<String, Set<String>> JOB = Map.of(
            "DRAFT", Set.of("CHECKED", "CANCELLED"),
            "CHECKED", Set.of("DRAFT", "APPROVED", "CANCELLED"),
            "APPROVED", Set.of("CHECKED", "DRAFT", "RUNNING", "CANCELLED"),
            "RUNNING", Set.of("WAITING_FOR_PERSON", "DONE", "STOPPED", "UNCLEAR", "CANCELLED"),
            "WAITING_FOR_PERSON", Set.of("RUNNING", "STOPPED", "UNCLEAR", "CANCELLED"),
            "DONE", Set.of(),
            "STOPPED", Set.of(),
            "UNCLEAR", Set.of("STOPPED"),
            "CANCELLED", Set.of());

    public static final Map<String, Set<String>> BATCH = Map.of(
            "PLANNED", Set.of("WRITING", "DONE", "STOPPED", "UNCLEAR"),
            "WRITING", Set.of("PLANNED", "PROVING_CANDIDATE", "DONE", "STOPPED", "UNCLEAR"),
            "PROVING_CANDIDATE", Set.of("PLANNED", "WRITING", "COMMITTING", "DONE", "STOPPED", "UNCLEAR"),
            "COMMITTING", Set.of("PLANNED", "PROVING_CANDIDATE", "PROVING_RUNNING", "DONE", "STOPPED", "UNCLEAR"),
            "PROVING_RUNNING", Set.of("PLANNED", "PROVING_CANDIDATE", "COMMITTING", "DONE", "STOPPED", "UNCLEAR"),
            "DONE", Set.of(),
            "STOPPED", Set.of("PLANNED", "WRITING", "PROVING_CANDIDATE", "COMMITTING", "DONE", "UNCLEAR"),
            "UNCLEAR", Set.of("PLANNED", "WRITING", "PROVING_CANDIDATE", "COMMITTING", "DONE", "STOPPED"));

    public static final Map<String, Set<String>> RULE = Map.of(
            "PLANNED", Set.of("SKIPPED", "INTENT", "REFUSED", "UNCLEAR"),
            "SKIPPED", Set.of("PLANNED", "INTENT", "UNCLEAR"),
            "INTENT", Set.of("PLANNED", "WRITTEN", "REFUSED", "UNCLEAR", "PROVEN", "TAKEN_BACK"),
            "WRITTEN", Set.of("PLANNED", "REFUSED", "UNCLEAR", "PROVEN", "TAKEN_BACK"),
            "REFUSED", Set.of("PLANNED", "SKIPPED", "INTENT", "UNCLEAR"),
            "UNCLEAR", Set.of("PLANNED", "WRITTEN", "REFUSED", "PROVEN", "TAKEN_BACK"),
            "PROVEN", Set.of("UNCLEAR", "TAKEN_BACK"),
            "TAKEN_BACK", Set.of());

    private RuleChangeTransitions() {
    }

    /**
     * The state of an item of a write job: the transitions of a rule, and an item found on the manager already (SKIPPED)
     * that this read proves ({@code ui2_rule_change_write_item_state_guard}, V474).
     */
    public static boolean writeItemAllowed(String from, String to) {
        return "SKIPPED".equals(from) && "PROVEN".equals(to) || allowed(RULE, from, to);
    }

    public static boolean allowed(Map<String, Set<String>> table, String from, String to) {
        return from.equals(to) || table.getOrDefault(from, Set.of()).contains(to);
    }
}
