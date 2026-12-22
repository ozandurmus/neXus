package com.securityexpert.nexus.ui2.service.policy;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * The stage gate of a cleanup run (design POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md section 3.4): the five checks
 * an item passes before it may enter the next stage. Pure: every input is stored evidence, nothing is read or written here. Each
 * check answers {@code PASS}, {@code HOLD} or {@code UNKNOWN} (treated as a hold) with a closed reason; an incomplete collection
 * concludes nothing.
 * <ol>
 *   <li><b>OBSERVED</b>: the stage's change (the rule disabled) was observed in a complete collection.</li>
 *   <li><b>WAITED</b>: the latest complete collection was collected at least the waiting days after the observing collection, so
 *       the hit check below has evidence that covers the waiting period (the age of the evidence, never the click time).</li>
 *   <li><b>UNCHANGED</b>: rule and object hashes equal those observed with the change, and nothing but the enabled flag moved.</li>
 *   <li><b>NO_NEW_HITS</b>: the last-hit time is not later than the observing collection and the hit count did not increase. A
 *       decreasing Check Point count is noted, never read as a reset; a decreasing Palo Alto count is UNKNOWN.</li>
 *   <li><b>EXPECTED_STATE</b>: the rule is still disabled.</li>
 * </ol>
 */
final class PolicyCleanupGate {
    static final String PASS = "PASS", HOLD = "HOLD", UNKNOWN = "UNKNOWN";

    static final String NOT_OBSERVED_YET = "NOT_OBSERVED_YET", DRIFTED = "DRIFTED", ALREADY_REMOVED = "ALREADY_REMOVED",
            RULE_AMBIGUOUS = "RULE_AMBIGUOUS", INCOMPLETE_COLLECTION = "INCOMPLETE_COLLECTION", WAITING_PERIOD = "WAITING_PERIOD",
            NO_OBSERVATION_PIN = "NO_OBSERVATION_PIN", CHANGED_SINCE_OBSERVATION = "CHANGED_SINCE_OBSERVATION",
            CHANGED_BEYOND_DISABLE = "CHANGED_BEYOND_DISABLE", OBJECTS_HASH_UNKNOWN = "OBJECTS_HASH_UNKNOWN", NEW_HITS = "NEW_HITS",
            NO_COUNTER = "NO_COUNTER", TARGET_NOT_ANSWERED = "TARGET_NOT_ANSWERED", UNREADABLE_LAST_HIT = "UNREADABLE_LAST_HIT",
            COUNTER_RESET_POSSIBLE = "COUNTER_RESET_POSSIBLE", COUNT_DECREASED = "COUNT_DECREASED", RE_ENABLED = "RE_ENABLED",
            SHADOWED_BUT_HIT = "SHADOWED_BUT_HIT";

    static final List<String> REASONS = List.of(NOT_OBSERVED_YET, DRIFTED, ALREADY_REMOVED, RULE_AMBIGUOUS, INCOMPLETE_COLLECTION,
            WAITING_PERIOD, NO_OBSERVATION_PIN, CHANGED_SINCE_OBSERVATION, CHANGED_BEYOND_DISABLE, OBJECTS_HASH_UNKNOWN, NEW_HITS,
            NO_COUNTER, TARGET_NOT_ANSWERED, UNREADABLE_LAST_HIT, COUNTER_RESET_POSSIBLE, COUNT_DECREASED, RE_ENABLED, SHADOWED_BUT_HIT);

    private PolicyCleanupGate() {
    }

    /** What the run recorded when the change was observed. */
    record Pin(String ruleHash, String objectsHash, boolean changedBeyondDisable, Long hits, String lastHit) {
    }

    /** The rule as the latest stored snapshot has it. */
    record Current(boolean complete, Instant collectedAt, boolean present, boolean ambiguous, Boolean enabled, String ruleHash,
            String objectsHash, Long hits, String lastHit, boolean targetMissing, String vendor) {
    }

    record Check(String check, String result, String reason) {
    }

    /** {@code earliestNextStage} is the observing collection time plus the waiting days; null before the change is observed. */
    record Result(String result, String reason, String note, Instant earliestNextStage, List<Check> checks) {
    }

    static Result evaluate(String itemObservation, Instant observedAt, int waitDays, Pin pin, Current current) {
        List<Check> checks = new ArrayList<>();
        Instant earliest = observedAt == null ? null : observedAt.plus(Duration.ofDays(waitDays));
        if (!current.complete() || current.collectedAt() == null) {
            checks.add(new Check("OBSERVED", UNKNOWN, INCOMPLETE_COLLECTION));
            return result(checks, null, earliest);
        }
        if (!current.present()) {
            checks.add(new Check("EXPECTED_STATE", HOLD, ALREADY_REMOVED));
            return result(checks, null, earliest);
        }
        if (current.ambiguous()) {
            checks.add(new Check("UNCHANGED", UNKNOWN, RULE_AMBIGUOUS));
            return result(checks, null, earliest);
        }
        if (!"DISABLE_OBSERVED".equals(itemObservation) || observedAt == null) {
            checks.add(new Check("OBSERVED", HOLD, "DRIFTED".equals(itemObservation) ? DRIFTED : NOT_OBSERVED_YET));
            return result(checks, null, earliest);
        }
        checks.add(new Check("OBSERVED", PASS, null));
        checks.add(current.collectedAt().isBefore(earliest) ? new Check("WAITED", HOLD, WAITING_PERIOD) : new Check("WAITED", PASS, null));
        checks.add(unchanged(pin, current));
        String[] note = new String[1];
        checks.add(noNewHits(observedAt, pin, current, note));
        checks.add(Boolean.FALSE.equals(current.enabled()) ? new Check("EXPECTED_STATE", PASS, null)
                : new Check("EXPECTED_STATE", current.enabled() == null ? UNKNOWN : HOLD, RE_ENABLED));
        return result(checks, note[0], earliest);
    }

    private static Check unchanged(Pin pin, Current current) {
        if (pin == null) return new Check("UNCHANGED", UNKNOWN, NO_OBSERVATION_PIN);
        if (pin.changedBeyondDisable()) return new Check("UNCHANGED", HOLD, CHANGED_BEYOND_DISABLE);
        if (pin.ruleHash() == null || !pin.ruleHash().equals(current.ruleHash())) {
            return new Check("UNCHANGED", HOLD, CHANGED_SINCE_OBSERVATION);
        }
        if (RuleVersion.UNKNOWN.equals(pin.objectsHash()) || RuleVersion.UNKNOWN.equals(current.objectsHash())) {
            return new Check("UNCHANGED", UNKNOWN, OBJECTS_HASH_UNKNOWN);
        }
        return pin.objectsHash() != null && pin.objectsHash().equals(current.objectsHash())
                ? new Check("UNCHANGED", PASS, null) : new Check("UNCHANGED", HOLD, CHANGED_SINCE_OBSERVATION);
    }

    private static Check noNewHits(Instant observedAt, Pin pin, Current current, String[] note) {
        if (current.targetMissing()) return new Check("NO_NEW_HITS", UNKNOWN, TARGET_NOT_ANSWERED);
        if (current.lastHit() != null) {
            Instant last;
            try {
                last = Instant.parse(current.lastHit());
            } catch (RuntimeException unreadable) {
                return new Check("NO_NEW_HITS", UNKNOWN, UNREADABLE_LAST_HIT);
            }
            if (last.isAfter(observedAt)) return new Check("NO_NEW_HITS", HOLD, NEW_HITS);
        }
        if (current.hits() == null) return new Check("NO_NEW_HITS", UNKNOWN, NO_COUNTER);
        if (pin == null || pin.hits() == null) return new Check("NO_NEW_HITS", UNKNOWN, NO_COUNTER);
        if (current.hits() > pin.hits()) return new Check("NO_NEW_HITS", HOLD, NEW_HITS);
        if (current.hits() < pin.hits()) {
            if (!"CP".equals(current.vendor())) return new Check("NO_NEW_HITS", UNKNOWN, COUNTER_RESET_POSSIBLE);
            note[0] = COUNT_DECREASED;
        }
        return new Check("NO_NEW_HITS", PASS, null);
    }

    /**
     * A fully shadowed rule cannot be hit in stored intent (design 5.3, Q20). A hit after the collection the rule was selected
     * on holds it, ahead of every other reason: stored intent and the gateway disagree.
     */
    static Result shadowedButHit(Result result, Long selectedHits, Instant selectedAt, Current current) {
        boolean hit = selectedHits != null && current.hits() != null && current.hits() > selectedHits;
        if (!hit && selectedAt != null && current.lastHit() != null) {
            try {
                hit = Instant.parse(current.lastHit()).isAfter(selectedAt);
            } catch (RuntimeException unreadable) {
                hit = false; // already UNKNOWN through the no-new-hits check
            }
        }
        if (!hit) return result;
        List<Check> checks = new ArrayList<>();
        checks.add(new Check("SHADOWED_BUT_HIT", HOLD, SHADOWED_BUT_HIT));
        checks.addAll(result.checks());
        return result(checks, result.note(), result.earliestNextStage());
    }

    /** A hold wins over an unknown; an item passes only when every check passed. */
    private static Result result(List<Check> checks, String note, Instant earliest) {
        String result = PASS, reason = null;
        for (Check check : checks) {
            if (HOLD.equals(check.result())) {
                result = HOLD;
                reason = check.reason();
                break;
            }
            if (UNKNOWN.equals(check.result()) && PASS.equals(result)) {
                result = UNKNOWN;
                reason = check.reason();
            }
        }
        return new Result(result, reason, note, earliest, List.copyOf(checks));
    }
}
