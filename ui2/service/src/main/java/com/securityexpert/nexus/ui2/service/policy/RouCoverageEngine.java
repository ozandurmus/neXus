package com.securityexpert.nexus.ui2.service.policy;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayCoverage.RuleLogSetting;

/**
 * The rule-day coverage engine (amendment sections 6.4, 6.6, 6.7; step L6; acceptance ROU-L4 and ROU-L5): a pure function
 * from one rule's facts and one day's evidence to exactly one {@link CoverageWord}. It reads no store and writes nothing.
 *
 * <p>Words produced: {@code NOT_LOGGED}, {@code LOG_UNKNOWN}, {@code RULE_CHANGED}, {@code PARTIAL_GATEWAYS},
 * {@code DEGRADED}, {@code COVERED}. {@code COUNTER_COVERED} and {@code LOG_COUNTER_MISMATCH} need counter samples (step L11)
 * and are applied after this verdict by {@link RouCounterCoverage}.</p>
 *
 * <p><b>Precedence</b> when several conditions hold (section 6.4 gives conditions, not an order; this order is pinned by
 * {@code RouCoverageEngineTest}): the rule-level causes first, then the gateway causes.</p>
 * <ol>
 *   <li>{@code NOT_LOGGED}: the rule's log setting is off (6.5) - nothing in the upload can make the rule evaluable.</li>
 *   <li>{@code LOG_UNKNOWN}: the log setting is empty or not in the vendor's closed table.</li>
 *   <li>{@code RULE_CHANGED}: the rule was added or modified inside the day.</li>
 *   <li>{@code LOG_UNKNOWN} again when the rule has no known enforcing gateway: whether its traffic could reach the export
 *       is unknown, and "every enforcing gateway covered" must never hold vacuously (the same choice as
 *       {@link RouLedgerDayCoverage#ruleDay}).</li>
 *   <li>{@code PARTIAL_GATEWAYS}: at least one enforcing gateway is in no upload's covered set that day. Missing is UNKNOWN,
 *       never covered (PO 2026-11-30 22:10: a gateway with no rows is not "covered with no traffic").</li>
 *   <li>{@code DEGRADED}: an enforcing gateway has unattributable rows (6.7) above the caller's tolerance.</li>
 *   <li>{@code COVERED}: none of the above.</li>
 * </ol>
 * The number of enforcing gateways the day does not cover is returned with every verdict, not only {@code PARTIAL_GATEWAYS}.
 * Gateway ids are opaque and compared exactly (identity law).
 */
public final class RouCoverageEngine {
    private RouCoverageEngine() {}

    /** What the day contributes: the union of the covered gateway sets of the day's uploads and the unattributable-row counts per gateway. */
    public record DayEvidence(Set<String> coveredGateways, Map<String, Long> unattributableByGateway) {
        public DayEvidence {
            coveredGateways = Collections.unmodifiableSet(new LinkedHashSet<>(coveredGateways));
            unattributableByGateway = Collections.unmodifiableMap(new TreeMap<>(unattributableByGateway));
        }

        /** The evidence of a day whose uploads cover the given sets (one set per upload); a day with no upload covers nothing. */
        public static DayEvidence of(Collection<? extends Collection<String>> coveredSetsOfUploads, Map<String, Long> unattributableByGateway) {
            Set<String> union = new LinkedHashSet<>();
            for (Collection<String> set : coveredSetsOfUploads) union.addAll(set);
            return new DayEvidence(union, unattributableByGateway);
        }
    }

    /** One rule's facts for one day. {@code enforcing} is the rule's enforcing gateway device ids (6.6). */
    public record RuleFacts(RuleLogSetting log, Set<String> enforcing, boolean changedThatDay) {
        public RuleFacts {
            Objects.requireNonNull(log, "log");
            enforcing = Collections.unmodifiableSet(new LinkedHashSet<>(enforcing));
        }
    }

    /** The word and the number of enforcing gateways the day does not cover. */
    public record Verdict(CoverageWord word, int missingGateways) {}

    public static Verdict evaluate(RuleFacts rule, DayEvidence day) {
        Objects.requireNonNull(rule, "rule");
        Objects.requireNonNull(day, "day");
        List<String> missing = new ArrayList<>();
        for (String gateway : rule.enforcing()) if (!day.coveredGateways().contains(gateway)) missing.add(gateway);
        CoverageWord word;
        if (rule.log() == RuleLogSetting.OFF) word = CoverageWord.NOT_LOGGED;
        else if (rule.log() == RuleLogSetting.UNKNOWN) word = CoverageWord.LOG_UNKNOWN;
        else if (rule.changedThatDay()) word = CoverageWord.RULE_CHANGED;
        else if (rule.enforcing().isEmpty()) word = CoverageWord.LOG_UNKNOWN;
        else if (!missing.isEmpty()) word = CoverageWord.PARTIAL_GATEWAYS;
        else if (degraded(rule.enforcing(), day)) word = CoverageWord.DEGRADED;
        else word = CoverageWord.COVERED;
        return new Verdict(word, missing.size());
    }

    private static boolean degraded(Set<String> enforcing, DayEvidence day) {
        for (String gateway : enforcing) if (day.unattributableByGateway().getOrDefault(gateway, 0L) > 0) return true;
        return false;
    }
}
