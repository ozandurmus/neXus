package com.securityexpert.nexus.ui2.service.policy;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageSummaryRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * The evidence readiness of one policy as a whole (amendment D1, sections 6.4, 6.8 and 13): how many rules have reached the
 * {@value #COVERED_DAY_THRESHOLD} covered days that unlock removal proposals, how many are still under observation, and why the
 * rest cannot count. The per-rule answer is {@link RouRuleLedgerView}; this one never loops over it. It reads the stored snapshot
 * once, the grouped coverage of the scope once ({@code coverageSummary}) and the usage of the scope once ({@code usage}), then
 * sorts every rule of the snapshot into exactly one bucket with two map lookups: O(rules), no per-rule query.
 *
 * <p><b>Buckets</b> (they sum to {@code rulesInPolicy}): {@code ready} (covered days at or above the threshold),
 * {@code underObservation} (1 to threshold-1), {@code noCoveredDay} (coverage rows exist, none of them {@code COVERED}; the word of the
 * rule's latest day is counted in {@code noCoveredDayByLatestWord}), {@code noLedgerDays} (a keyed rule with no coverage row yet) and
 * {@code notKeyed} (no stable ledger key, a key two rules share, or a Cisco ASA rule, which phase 1 does not key). Only the word
 * {@code COVERED} is a covered day. The rule key comes from {@link RouRuleKeys} exactly as {@link RouRuleLedgerView#rules} uses it.</p>
 *
 * <p><b>Fail-closed.</b> An unreadable snapshot or ledger, or a policy above {@link #MAX_RULES} rules, answers {@code UNKNOWN} with a
 * reason word and nothing else: no zero ever stands for "nothing found". <b>Explicit time:</b> the answer holds stored days only
 * ({@code newestLedgerDay}), never an age computed from a clock. No rule name, rule id, gateway value or upload digest is in the answer.</p>
 */
@Service
public class RouLedgerReadiness {
    /** D1: covered days needed before a removal is proposed. */
    public static final int COVERED_DAY_THRESHOLD = PolicyInsightsUnusedMember.MIN_COVERED_DAYS;
    /** The most rules of one snapshot the roll-up counts; above it the answer is {@code UNKNOWN}, never a partial count. */
    static final int MAX_RULES = 50_000;

    /** The two states of an answer. */
    public enum State { KNOWN, UNKNOWN }

    /** Why the answer is {@link State#UNKNOWN}; a closed word. */
    public enum Reason { SNAPSHOT_UNREADABLE, LEDGER_UNREADABLE, POLICY_TOO_LARGE }

    /** Why a rule has no ledger key; a closed word. */
    public enum NotKeyed { NO_STABLE_KEY, SHARED_KEY, ASA_NOT_KEYED }

    /** The answer. For {@link State#UNKNOWN} only {@code reason} is set; every other field is null. */
    public record Answer(State state, Reason reason, Integer rulesInPolicy, Integer ready, Integer underObservation, Integer noCoveredDay,
            Map<CoverageWord, Integer> noCoveredDayByLatestWord, Integer noLedgerDays, Integer notKeyed, Map<NotKeyed, Integer> notKeyedReasons,
            Integer rulesSeenInLogs, LocalDate newestLedgerDay) {}

    private final RouLedgerRepository repository;
    private final RouRuleLedgerView.Snapshots snapshots;

    @Autowired
    public RouLedgerReadiness(TransactionBoundary transactions, PolicyQueryService policies) {
        this(new JooqRouLedgerRepository(transactions), policies::find);
    }

    public RouLedgerReadiness(RouLedgerRepository repository, RouRuleLedgerView.Snapshots snapshots) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.snapshots = Objects.requireNonNull(snapshots, "snapshots");
    }

    public Answer readiness(String policyId) {
        Objects.requireNonNull(policyId, "policyId");
        PolicySnapshot snapshot;
        try {
            snapshot = snapshots.find(policyId).orElse(null);
        } catch (RuntimeException unreadable) {
            snapshot = null;
        }
        if (snapshot == null) return unknown(Reason.SNAPSHOT_UNREADABLE);
        long total = 0;
        for (Section section : snapshot.sections()) total += section.rules().size();
        if (total > MAX_RULES) return unknown(Reason.POLICY_TOO_LARGE);

        // One pass over the snapshot: the key of every rule, and how many rules share each key.
        List<Optional<String>> keys = new ArrayList<>((int) total);
        Map<String, Integer> keyCount = new HashMap<>();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) {
                Optional<String> key = RouRuleKeys.of(snapshot, section, rule);
                keys.add(key);
                key.ifPresent(k -> keyCount.merge(k, 1, Integer::sum));
            }
        }

        Map<String, CoverageSummaryRow> coverageByKey = new HashMap<>();
        Map<String, UsageRow> usageByKey = new HashMap<>();
        LocalDate newest = null;
        try {
            for (CoverageSummaryRow row : repository.coverageSummary(policyId)) {
                coverageByKey.putIfAbsent(row.ruleKey(), row);
                if (row.lastDay() != null && (newest == null || row.lastDay().isAfter(newest))) newest = row.lastDay();
            }
            for (UsageRow row : repository.usage(policyId, null)) {
                if (row.dimension() == Dimension.RULE) usageByKey.putIfAbsent(row.ruleKey(), row);
            }
        } catch (RuntimeException unreadable) {
            return unknown(Reason.LEDGER_UNREADABLE);
        }

        boolean asa = "ASA".equals(snapshot.metadata().vendor());
        int ready = 0, under = 0, noCovered = 0, noDays = 0, notKeyed = 0, seen = 0, rules = 0;
        Map<CoverageWord, Integer> byWord = new EnumMap<>(CoverageWord.class);
        for (CoverageWord word : CoverageWord.values()) if (word != CoverageWord.COVERED) byWord.put(word, 0);
        Map<NotKeyed, Integer> byNotKeyed = new EnumMap<>(NotKeyed.class);
        for (NotKeyed why : NotKeyed.values()) byNotKeyed.put(why, 0);
        for (Optional<String> keyOf : keys) {
            rules++;
            if (keyOf.isEmpty()) {
                notKeyed++;
                byNotKeyed.merge(asa ? NotKeyed.ASA_NOT_KEYED : NotKeyed.NO_STABLE_KEY, 1, Integer::sum);
                continue;
            }
            String key = keyOf.get();
            if (keyCount.get(key) > 1) {
                notKeyed++;
                byNotKeyed.merge(NotKeyed.SHARED_KEY, 1, Integer::sum);
                continue;
            }
            UsageRow usage = usageByKey.get(key);
            if (usage != null && usage.lastSeen() != null) seen++;
            CoverageSummaryRow coverage = coverageByKey.get(key);
            if (coverage == null) noDays++;
            else if (coverage.coveredDays() >= COVERED_DAY_THRESHOLD) ready++;
            else if (coverage.coveredDays() >= 1) under++;
            else {
                noCovered++;
                // A rule with no covered day has a latest word other than COVERED by construction (COVERED would be a covered day).
                if (coverage.latestWord() != CoverageWord.COVERED) byWord.merge(coverage.latestWord(), 1, Integer::sum);
            }
        }
        return new Answer(State.KNOWN, null, rules, ready, under, noCovered, byWord, noDays, notKeyed, byNotKeyed, seen, newest);
    }

    private static Answer unknown(Reason reason) {
        return new Answer(State.UNKNOWN, reason, null, null, null, null, null, null, null, null, null, null);
    }

    /**
     * The answer as the route renders it: dates, counts and closed words only. An {@code UNKNOWN} answer carries its state and
     * reason and no count at all.
     */
    public static Map<String, Object> render(Answer answer) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("state", answer.state().name());
        if (answer.state() == State.UNKNOWN) {
            out.put("reason", answer.reason().name());
            return out;
        }
        out.put("rulesInPolicy", answer.rulesInPolicy());
        out.put("ready", answer.ready());
        out.put("underObservation", answer.underObservation());
        out.put("noCoveredDay", answer.noCoveredDay());
        Map<String, Object> byWord = new LinkedHashMap<>();
        for (CoverageWord word : CoverageWord.values()) if (word != CoverageWord.COVERED) byWord.put(word.name(), answer.noCoveredDayByLatestWord().get(word));
        out.put("noCoveredDayByLatestWord", byWord);
        out.put("noLedgerDays", answer.noLedgerDays());
        out.put("notKeyed", answer.notKeyed());
        Map<String, Object> byNotKeyed = new LinkedHashMap<>();
        for (NotKeyed why : NotKeyed.values()) byNotKeyed.put(why.name(), answer.notKeyedReasons().get(why));
        out.put("notKeyedReasons", byNotKeyed);
        out.put("rulesSeenInLogs", answer.rulesSeenInLogs());
        out.put("coveredDayThreshold", COVERED_DAY_THRESHOLD);
        out.put("newestLedgerDay", answer.newestLedgerDay() == null ? null : answer.newestLedgerDay().toString());
        out.put("countedWords", List.of("COVERED"));
        return out;
    }
}
