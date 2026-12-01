package com.securityexpert.nexus.ui2.service.policy;

import java.time.LocalDate;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * Policy Insight I13 "Unused member inside a used rule" (docs/design/RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md,
 * FROZEN, section 12 I13 row; rules ROU-L5, ROU-L8, ROU-L9; threshold D1). A pure evaluator: it reads the ledger's
 * per-member and per-rule facts that the caller already holds and decides whether one object member of one rule yields an
 * I13 finding. It opens no store, contacts no device and writes nothing.
 *
 * <p>An I13 is returned only when all of these hold: the member is {@link MemberState#NOT_SEEN} for at least
 * {@link #MIN_COVERED_DAYS} covered days (D1, ROU-L8); the rule carries traffic or counter evidence; the member's state is
 * not {@code UNKNOWN}, {@code NOT_AUDITABLE}, {@code NOT_LOGGED}, {@code LOG_UNKNOWN} or {@code ASA} (ROU-L5, ROU-L9).
 * Below the threshold the member is the state "Under observation" and no insight is produced. Every I13 carries the
 * contract wording {@link #EVIDENCE} and the proposal {@link #PROPOSAL}; it is graded {@link #GRADE} (SUPPORTED).
 *
 * <p>Identifiers are opaque: {@code objectId} is compared and carried exactly as given (identity law).
 */
final class PolicyInsightsUnusedMember {
    private PolicyInsightsUnusedMember() {}

    /** D1: a member needs this many covered days of not being seen before I13 appears (ROU-L8). */
    static final int MIN_COVERED_DAYS = 90;
    static final String TYPE = "I13", GRADE = "SUPPORTED";
    /** The contract wording of every I13 (amendment section 12). */
    static final String EVIDENCE = "Not seen in the covered period. This is not proof that the object is unused.";
    /** The proposal of every I13 (amendment section 12). */
    static final String PROPOSAL = "remove the member from the rule's cell (or from the group, when the group is used only by this rule)";

    /**
     * The ledger state of one member of one rule. {@code SEEN}: traffic on at least one covered day inside the window.
     * {@code NOT_SEEN}: no traffic on any covered day since {@code max(lastSeen, memberSince)}. The rest are the states that
     * never count toward D1 (ROU-L5, ROU-L9).
     */
    enum MemberState { SEEN, NOT_SEEN, UNKNOWN, NOT_AUDITABLE, NOT_LOGGED, LOG_UNKNOWN, ASA }

    /**
     * One member of one rule.
     *
     * @param objectId the member's opaque object id (never parsed or normalized)
     * @param state the member's ledger state
     * @param notSeenCoveredDays covered days on which the member was not seen (ROU-L8); must not be negative
     * @param windowFrom first day of the counted window ({@code max(lastSeen day, memberSince)}), or null when unknown
     * @param windowTo last covered day of the counted window, or null when unknown
     */
    record Member(String objectId, MemberState state, int notSeenCoveredDays, LocalDate windowFrom, LocalDate windowTo) {
        Member {
            if (objectId == null || state == null) throw new IllegalArgumentException("objectId and state are required");
            if (notSeenCoveredDays < 0) throw new IllegalArgumentException("notSeenCoveredDays must not be negative");
        }
    }

    /**
     * The rule-level facts the member is judged against.
     *
     * @param ruleKey the opaque ledger rule key
     * @param coveredDays covered days of the rule (COVERED, and COUNTER_COVERED once that contract is frozen; ROU-L4, ROU-L8)
     * @param trafficOrCounterEvidence true when the rule carries traffic (log rows) or counter evidence
     * @param coverageGaps count per non-covering word of the rule-days (for example {@code PARTIAL_GATEWAYS}); never null
     */
    record Rule(String ruleKey, int coveredDays, boolean trafficOrCounterEvidence, Map<String, Integer> coverageGaps) {
        Rule {
            if (ruleKey == null) throw new IllegalArgumentException("ruleKey is required");
            if (coveredDays < 0) throw new IllegalArgumentException("coveredDays must not be negative");
            coverageGaps = coverageGaps == null ? Map.of() : Map.copyOf(coverageGaps);
        }
    }

    /**
     * One I13 finding. {@code coveredDays} is the rule's covered-day count, {@code notSeenCoveredDays} the member's;
     * {@code coverageGaps} is sorted by word so the output is deterministic.
     */
    record Finding(String type, String grade, String ruleKey, String objectId, int coveredDays, int notSeenCoveredDays,
            LocalDate windowFrom, LocalDate windowTo, Map<String, Integer> coverageGaps, String evidence, String proposal) {}

    /** The I13 finding of one member of one rule, or empty when the member is not an I13 candidate. */
    static Optional<Finding> evaluate(Rule rule, Member member) {
        if (rule == null || member == null) throw new IllegalArgumentException("rule and member are required");
        if (member.state() != MemberState.NOT_SEEN) return Optional.empty();
        if (member.notSeenCoveredDays() < MIN_COVERED_DAYS) return Optional.empty();
        if (rule.coveredDays() < MIN_COVERED_DAYS) return Optional.empty();
        if (!rule.trafficOrCounterEvidence()) return Optional.empty();
        return Optional.of(new Finding(TYPE, GRADE, rule.ruleKey(), member.objectId(), rule.coveredDays(), member.notSeenCoveredDays(),
                member.windowFrom(), member.windowTo(), new TreeMap<>(rule.coverageGaps()), EVIDENCE, PROPOSAL));
    }
}
