package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * What the usage ledger knows about the rules of one page of a policy, for the rule table's "Seen in logs" column (amendment
 * section 13; ROU-L8, ROU-L11). Read-only: one {@code usage} read for the policy, then the coverage rows of each requested rule.
 * Nothing here is merged with the hit counters of the snapshot: this is log evidence only, and the caller shows it beside the
 * counter evidence, never in place of it.
 *
 * <p><b>States.</b> {@link State#SEEN}: the ledger holds a rule row with a last-seen time. {@link State#NOT_SEEN_IN_COVERED_PERIOD}:
 * no traffic, the rule's latest coverage word is {@code COVERED} and it has at least one covered day (only {@code COVERED}
 * days count, 6.8). {@link State#NOT_EVALUABLE}: no traffic and the latest word is anything but {@code COVERED}
 * (the word is kept: a rule that does not log is never "not seen", ROU-L8). {@link State#NO_LEDGER_DAYS}: no usage and no
 * coverage row. {@link State#UNKNOWN}: the question could not be answered (an unreadable ledger or snapshot, a rule with no
 * ledger key, a key shared by two rules); never {@code NO_LEDGER_DAYS}, because an unreadable ledger proves nothing about
 * uploads.</p>
 *
 * <p><b>Never in an upload (amendment 6.5, last paragraph).</b> {@code neverInExport} is true only for a
 * {@link State#NOT_SEEN_IN_COVERED_PERIOD} rule (it logs) for which the ledger holds no RULE usage row at all (not one flow, not one
 * day seen) and which has at least {@link PolicyInsightsUnusedMember#MIN_COVERED_DAYS} covered days (D1, the one window constant).
 * It is a flag on that state, not a state: the state, the log-state filter and its counts do not change. It says "check the export
 * query includes this rule's traffic", never "unused".</p>
 *
 * <p><b>Identity.</b> The ledger key comes from {@link RouRuleKeys} only; a rule is never joined to the ledger by its name or
 * number, so a re-created rule (another key) inherits no history.</p>
 */
@Service
public class RouRuleLedgerView {
    /** The closed states of one rule. */
    public enum State { SEEN, NOT_SEEN_IN_COVERED_PERIOD, NOT_EVALUABLE, NO_LEDGER_DAYS, UNKNOWN }

    /** Why a rule is {@link State#UNKNOWN}; a closed word, never a message. */
    public enum Reason { LEDGER_UNREADABLE, SNAPSHOT_UNREADABLE, RULE_NOT_IN_SNAPSHOT, NO_LEDGER_KEY, SHARED_LEDGER_KEY }

    /** The ledger facts of one rule. Every field not known is null; counts are 0 only when the ledger said 0 or holds nothing. */
    public record RuleLedger(String ruleId, State state, Reason reason, Instant lastSeen, Instant firstSeen, long flowCount, int daysSeen,
            int coveredDays, int calendarSpanDays, CoverageWord latestCoverageWord, LocalDate latestCoverageDay, int missingGateways,
            boolean identityFallback, boolean neverInExport) {}

    /** The covered days a logging rule needs, with no upload row at all, to be flagged {@code neverInExport}: the D1 window. */
    static final int NEVER_IN_EXPORT_MIN_COVERED_DAYS = PolicyInsightsUnusedMember.MIN_COVERED_DAYS;

    /** Port: the stored snapshot of a policy. */
    @FunctionalInterface
    public interface Snapshots {
        Optional<PolicySnapshot> find(String policyId);
    }

    private final RouLedgerRepository repository;
    private final RouCoverageService coverage;
    private final Snapshots snapshots;

    @Autowired
    public RouRuleLedgerView(TransactionBoundary transactions, PolicyQueryService policies, RouCoverageService coverage) {
        this(new JooqRouLedgerRepository(transactions), coverage, policies::find);
    }

    public RouRuleLedgerView(RouLedgerRepository repository, RouCoverageService coverage, Snapshots snapshots) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.coverage = Objects.requireNonNull(coverage, "coverage");
        this.snapshots = Objects.requireNonNull(snapshots, "snapshots");
    }

    /** One entry per distinct requested rule id, in request order. One usage read, then the coverage rows of each requested rule. */
    public List<RuleLedger> rules(String policyId, List<String> ruleIds) {
        return build(policyId, stored(policyId), ruleIds, false);
    }

    /**
     * The same answer as {@link #rules} for a whole policy (the rules.csv export): a fixed number of repository reads, one
     * {@code usage} read and one {@code coverage} read of the policy grouped by rule key in memory, however many rules are asked
     * for. Each entry equals the one {@link #rules} gives for that rule; an unreadable coverage read makes every rule UNKNOWN.
     */
    public List<RuleLedger> rulesForPolicy(String policyId, List<String> ruleIds) {
        return build(policyId, stored(policyId), ruleIds, true);
    }

    /** {@link #rulesForPolicy} for a caller that holds the policy's snapshot already, so it is not read a second time. */
    public List<RuleLedger> rulesForPolicy(PolicySnapshot snapshot, List<String> ruleIds) {
        return build(snapshot.metadata().id(), snapshot, ruleIds, true);
    }

    private PolicySnapshot stored(String policyId) {
        Objects.requireNonNull(policyId, "policyId");
        try {
            return snapshots.find(policyId).orElse(null);
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    private List<RuleLedger> build(String policyId, PolicySnapshot snapshot, List<String> ruleIds, boolean bulk) {
        List<String> ids = new ArrayList<>(new LinkedHashSet<>(ruleIds));
        if (snapshot == null) return all(ids, Reason.SNAPSHOT_UNREADABLE);

        Map<String, Rule> byId = new HashMap<>();
        Map<String, String> keyOfRule = new HashMap<>();
        Map<String, Integer> keyCount = new HashMap<>();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) {
                byId.putIfAbsent(rule.id(), rule);
                Optional<String> key = RouRuleKeys.of(snapshot, section, rule);
                if (key.isEmpty()) continue;
                keyOfRule.putIfAbsent(rule.id(), key.get());
                keyCount.merge(key.get(), 1, Integer::sum);
            }
        }

        Map<String, UsageRow> usageByKey;
        try {
            usageByKey = new HashMap<>();
            for (UsageRow row : repository.usage(policyId, null)) {
                if (row.dimension() == Dimension.RULE) usageByKey.putIfAbsent(row.ruleKey(), row);
            }
        } catch (RuntimeException unreadable) {
            return all(ids, Reason.LEDGER_UNREADABLE);
        }

        Map<String, List<CoverageRow>> coverageByKey = null;
        if (bulk) {
            try {
                coverageByKey = new HashMap<>();
                for (CoverageRow row : repository.coverage(policyId, null)) coverageByKey.computeIfAbsent(row.ruleKey(), k -> new ArrayList<>()).add(row);
            } catch (RuntimeException unreadable) {
                return all(ids, Reason.LEDGER_UNREADABLE);
            }
        }

        List<RuleLedger> result = new ArrayList<>();
        for (String id : ids) {
            Rule rule = byId.get(id);
            if (rule == null) { result.add(unknown(id, Reason.RULE_NOT_IN_SNAPSHOT, false)); continue; }
            boolean fallback = RouRuleKeys.identityFallback(snapshot, rule);
            String key = keyOfRule.get(id);
            if (key == null) { result.add(unknown(id, Reason.NO_LEDGER_KEY, fallback)); continue; }
            if (keyCount.get(key) > 1) { result.add(unknown(id, Reason.SHARED_LEDGER_KEY, fallback)); continue; }
            try {
                List<CoverageRow> rows = coverageByKey == null ? coverage.days(policyId, key, null)
                    : coverageByKey.getOrDefault(key, List.of()).stream().sorted(Comparator.comparing(CoverageRow::day)).toList();
                result.add(one(id, fallback, usageByKey.get(key), rows));
            } catch (RuntimeException unreadable) {
                result.add(unknown(id, Reason.LEDGER_UNREADABLE, fallback));
            }
        }
        return result;
    }

    private static RuleLedger one(String id, boolean fallback, UsageRow usage, List<CoverageRow> days) {
        var covered = RouCoverageService.coveredDaysOf(days);
        CoverageRow latest = days.stream().max(Comparator.comparing(CoverageRow::day)).orElse(null);
        boolean seen = usage != null && usage.lastSeen() != null;
        State state;
        if (seen) state = State.SEEN;
        else if (latest == null) state = State.NO_LEDGER_DAYS;
        else if (latest.word() == CoverageWord.COVERED && covered.coveredDays() >= 1) state = State.NOT_SEEN_IN_COVERED_PERIOD;
        else state = State.NOT_EVALUABLE;
        boolean neverInExport = state == State.NOT_SEEN_IN_COVERED_PERIOD && usage == null
            && covered.coveredDays() >= NEVER_IN_EXPORT_MIN_COVERED_DAYS;
        return new RuleLedger(id, state, null, seen ? usage.lastSeen() : null, usage == null ? null : usage.firstSeen(),
            usage == null ? 0L : usage.flowCount(), usage == null ? 0 : usage.daysSeen(), covered.coveredDays(), covered.calendarSpanDays(),
            latest == null ? null : latest.word(), latest == null ? null : latest.day(), latest == null ? 0 : latest.missingGateways(), fallback, neverInExport);
    }

    private static List<RuleLedger> all(List<String> ids, Reason reason) {
        List<RuleLedger> result = new ArrayList<>();
        for (String id : ids) result.add(unknown(id, reason, false));
        return result;
    }

    private static RuleLedger unknown(String id, Reason reason, boolean fallback) {
        return new RuleLedger(id, State.UNKNOWN, reason, null, null, 0L, 0, 0, 0, null, null, 0, fallback, false);
    }

    /** The answer of one call as the route renders it: a closed field set, no gateway, device, digest or name. */
    public static Map<String, Object> render(RuleLedger rule) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ruleId", rule.ruleId());
        out.put("state", rule.state().name());
        out.put("reason", rule.reason() == null ? null : rule.reason().name());
        out.put("lastSeen", rule.lastSeen() == null ? null : rule.lastSeen().toString());
        out.put("firstSeen", rule.firstSeen() == null ? null : rule.firstSeen().toString());
        out.put("flowCount", rule.flowCount());
        out.put("daysSeen", rule.daysSeen());
        out.put("coveredDays", rule.coveredDays());
        out.put("calendarSpanDays", rule.calendarSpanDays());
        out.put("latestCoverageWord", rule.latestCoverageWord() == null ? null : rule.latestCoverageWord().name());
        out.put("latestCoverageDay", rule.latestCoverageDay() == null ? null : rule.latestCoverageDay().toString());
        out.put("missingGateways", rule.missingGateways());
        out.put("identityFallback", rule.identityFallback());
        out.put("neverInExport", rule.neverInExport());
        return out;
    }
}
