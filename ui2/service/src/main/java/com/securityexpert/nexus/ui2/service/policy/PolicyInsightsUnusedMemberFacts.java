package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMember.Member;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMember.MemberState;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * Builds the I13 inputs of {@link PolicyInsightsUnusedMember} from the usage ledger (docs/design/
 * RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md, FROZEN: sections 6.4, 6.8, 7.1, 12; rules ROU-L5, ROU-L8, ROU-L9;
 * D1 = 90 covered days) for the rules of one snapshot. Read only: it calls the ledger's two read methods and nothing else,
 * contacts no device and stores nothing.
 *
 * <p>Per rule: the ledger rule key comes from {@link RuleKeys} (a rule without a key has no ledger history and gives no
 * I13); {@code coveredDays} is the number of {@code COVERED} rule-days ({@code COUNTER_COVERED} counts only after the
 * counter-samples contract freezes, section 6.4); every other coverage word is a coverage gap, counted per word; the rule
 * carries traffic evidence when its own ledger row has a flow count. A rule whose latest rule-day is {@code NOT_LOGGED} or
 * {@code LOG_UNKNOWN} gives its members that state, never {@code NOT_SEEN} (ROU-L5).
 *
 * <p>Per member (a non-removed ledger row of a source, destination, service or application object of the rule): the counted
 * days are the covered days on or after {@code memberSince} and after the day of {@code lastSeen} (section 6.8: since
 * {@code max(lastSeen day, memberSince)}; the last seen day itself had traffic, so it is not a not-seen day). A member with
 * no {@code memberSince}, or with no covered day to count and never seen, is {@code UNKNOWN}: no evidence is never "not
 * seen". Days are UTC ledger days until the installation setting of D8 exists, the day clock of the ledger maintenance.
 * Identifiers (rule keys, object ids) are compared and carried exactly as stored.
 */
final class PolicyInsightsUnusedMemberFacts {
    private PolicyInsightsUnusedMemberFacts() {}

    /** Why the I13 of a package is not evaluated when the ledger cannot be read: a read failure is not "no finding". */
    static final String LEDGER_UNREADABLE = "The usage ledger could not be read; unused members inside used rules are not evaluated.";

    /** Why I13 is not evaluated when the ledger holds no usage rows (the intake that fills it is not delivered): no rows is not "no finding". */
    static final String LEDGER_EMPTY = "The usage ledger holds no usage rows for this package; unused members inside used rules are not evaluated.";
    /** Why I13 is not evaluated for rules that have no ledger rule key (vendor without a key here, or a rule without the identifier the key needs). */
    static final String RULE_KEY_MISSING = "A usage ledger rule key cannot be built for these rules from the stored snapshot; unused members inside them are not evaluated.";

    /** The ledger reads this builder uses. */
    interface Ledger {
        /** Cumulative usage rows of the whole scope. */
        List<UsageRow> usage(String scope);

        /** The rule-day coverage rows of one rule. */
        List<CoverageRow> coverage(String scope, String ruleKey);

        static Ledger of(RouLedgerRepository repository) {
            return new Ledger() {
                @Override public List<UsageRow> usage(String scope) { return repository.usage(scope, null); }
                @Override public List<CoverageRow> coverage(String scope, String ruleKey) { return repository.coverage(scope, ruleKey); }
            };
        }
    }

    /**
     * The ledger rule key of a snapshot rule, or empty when the snapshot does not carry what the key is built from. The rule's
     * section is passed because the writer's key function takes it; the lookup stays one call per rule.
     */
    @FunctionalInterface
    interface RuleKeys {
        Optional<String> keyOf(PolicySnapshot snapshot, PolicySnapshot.Section section, PolicySnapshot.Rule rule);
    }

    /**
     * The keys the stored snapshot can give (amendment 7.1): exactly the key {@link RouLedgerRuleKeys#key} returns, the function
     * that wrote the usage rows ({@link RouLedgerDayIntake}), never rebuilt a second way. Check Point: {@code ref("cp", policy id,
     * rule uid)} (the layer uid adds nothing a Check Point rule uid does not already prove, and the stored snapshot does not carry
     * it). Palo Alto: {@code ref("pan", policy id, rule uuid)}; a Palo Alto rule without a uuid has only the name-fallback key,
     * which is flagged {@code identityFallback} (a rename is a new rule) and is not used for I13, so it has no key here. A rule
     * without a uid or uuid has no key. FortiGate and ASA are out of Insights ({@link PolicyInsights#VENDORS}).
     */
    static final RuleKeys SNAPSHOT_KEYS = (snapshot, section, rule) -> {
        if (!PolicyInsights.VENDORS.contains(snapshot.metadata().vendor())) return Optional.empty();
        return RouLedgerRuleKeys.key(snapshot, section, rule).filter(k -> !k.identityFallback()).map(RouLedgerRuleKeys.Keyed::key);
    };

    /** One I13 finding with the rule it belongs to and the cell dimension of the member. */
    record Item(String ruleId, Dimension dimension, PolicyInsightsUnusedMember.Finding finding) {}

    /**
     * The findings; whether the ledger could not be read (then no item is returned); and {@code notEvaluable}, the fixed reason
     * I13 is not evaluated for {@code notEvaluableRules} rules ({@code null} rules = the whole package), or {@code null}.
     * The package says "not evaluated" for the last two; an empty item list alone means "evaluated, nothing found".
     */
    record Result(List<Item> items, boolean unreadable, String notEvaluable, Integer notEvaluableRules) {
        static final Result NONE = new Result(List.of(), false, null, null);
        Result { items = List.copyOf(items); }
        Result(List<Item> items, boolean unreadable) { this(items, unreadable, null, null); }
    }

    /** Covered days needed before a member can possibly reach D1; below this the ledger's coverage rows are not even read. */
    private static final int D1 = PolicyInsightsUnusedMember.MIN_COVERED_DAYS;

    static Result build(PolicySnapshot snapshot, Ledger ledger, RuleKeys keys, LocalDate today) {
        var meta = snapshot.metadata();
        if (!PolicyInsights.VENDORS.contains(meta.vendor())) return Result.NONE;
        List<Item> items = new ArrayList<>();
        try {
            List<UsageRow> usage = ledger.usage(meta.id());
            if (usage == null || usage.isEmpty()) return new Result(List.of(), false, LEDGER_EMPTY, null);
            Map<String, List<UsageRow>> byKey = new LinkedHashMap<>();
            for (UsageRow row : usage) byKey.computeIfAbsent(row.ruleKey(), k -> new ArrayList<>()).add(row);
            // One pass keys every rule once (the key function runs once per rule); a key two rules of the snapshot share cannot be
            // told apart, so neither rule gives an I13 (the writer drops such a key from both: RouLedgerRuleKeys.keyedRules).
            record Keyed(PolicySnapshot.Rule rule, String key) {}
            List<Keyed> keyed = new ArrayList<>();
            Map<String, Integer> occurrences = new HashMap<>();
            int evaluableRules = 0, keyless = 0;
            for (var section : snapshot.sections()) {
                if (PolicySnapshot.outsideSecurityEvaluation(meta, section)) continue;
                for (var rule : section.rules()) {
                    var key = keys.keyOf(snapshot, section, rule);
                    key.ifPresent(k -> occurrences.merge(k, 1, Integer::sum));
                    if (Boolean.FALSE.equals(rule.enabled())) continue;
                    evaluableRules++;
                    if (key.isEmpty()) keyless++;
                    else keyed.add(new Keyed(rule, key.get()));
                }
            }
            for (var k : keyed) {
                if (occurrences.get(k.key()) > 1 || !byKey.containsKey(k.key())) continue;
                ruleItems(meta.id(), meta.vendor(), k.rule().id(), k.key(), byKey.get(k.key()), ledger, today, items);
            }
            if (keyless == 0) return new Result(items, false);
            return new Result(items, false, RULE_KEY_MISSING, keyless == evaluableRules ? null : keyless);
        } catch (RuntimeException unreadable) {
            // A failed read gives no findings at all: partial items next to a failure would read as a complete answer.
            return new Result(List.of(), true);
        }
    }

    private static void ruleItems(String scope, String vendor, String ruleId, String key, List<UsageRow> rows, Ledger ledger, LocalDate today, List<Item> out) {
        boolean traffic = false;
        List<UsageRow> candidates = new ArrayList<>();
        for (UsageRow row : rows) {
            if (row.dimension() == Dimension.RULE) { traffic |= row.flowCount() > 0; continue; }
            if (row.memberRemoved() || row.removedOn() != null) continue;
            if (couldReachD1(row, today)) candidates.add(row);
        }
        // No traffic evidence or no member old enough: the coverage rows cannot change the answer, so they are not read.
        if (!traffic || candidates.isEmpty()) return;
        List<CoverageRow> coverage = ledger.coverage(scope, key);
        if (coverage == null || coverage.isEmpty()) return;
        List<LocalDate> covered = new ArrayList<>();
        Map<String, Integer> gaps = new TreeMap<>();
        CoverageRow latest = null;
        for (CoverageRow row : coverage) {
            if (row.word() == CoverageWord.COVERED) covered.add(row.day());
            else if (row.word() != CoverageWord.COUNTER_COVERED) gaps.merge(row.word().name(), 1, Integer::sum);
            if (latest == null || row.day().isAfter(latest.day())) latest = row;
        }
        MemberState ruleState = latest.word() == CoverageWord.NOT_LOGGED ? MemberState.NOT_LOGGED
            : latest.word() == CoverageWord.LOG_UNKNOWN ? MemberState.LOG_UNKNOWN : "ASA".equals(vendor) ? MemberState.ASA : null;
        var rule = new PolicyInsightsUnusedMember.Rule(key, covered.size(), traffic, gaps);
        for (UsageRow row : candidates) {
            Member member = member(row, covered, ruleState);
            PolicyInsightsUnusedMember.evaluate(rule, member).ifPresent(f -> out.add(new Item(ruleId, row.dimension(), f)));
        }
    }

    /** A member needs at least D1 calendar days since its clock started before D1 covered days can exist. */
    private static boolean couldReachD1(UsageRow row, LocalDate today) {
        if (row.memberSince() == null || row.memberSince().isAfter(today.minusDays(D1 - 1))) return false;
        LocalDate lastSeenDay = day(row);
        return lastSeenDay == null || !lastSeenDay.isAfter(today.minusDays(D1));
    }

    private static LocalDate day(UsageRow row) {
        return row.lastSeen() == null ? null : row.lastSeen().atOffset(ZoneOffset.UTC).toLocalDate();
    }

    /** The ledger state and counted covered days of one member (amendment 6.8); the rule's own non-covering state wins (ROU-L5). */
    static Member member(UsageRow row, List<LocalDate> covered, MemberState ruleState) {
        LocalDate since = row.memberSince(), lastSeenDay = day(row);
        if (since == null) return new Member(row.objectId(), MemberState.UNKNOWN, 0, null, null);
        LocalDate from = lastSeenDay != null && lastSeenDay.isAfter(since) ? lastSeenDay : since;
        if (ruleState != null) return new Member(row.objectId(), ruleState, 0, from, null);
        int counted = 0;
        LocalDate last = null;
        for (LocalDate d : covered) {
            if (d.isBefore(since) || (lastSeenDay != null && !d.isAfter(lastSeenDay))) continue;
            counted++;
            if (last == null || d.isAfter(last)) last = d;
        }
        if (counted > 0) return new Member(row.objectId(), MemberState.NOT_SEEN, counted, from, last);
        return new Member(row.objectId(), lastSeenDay != null ? MemberState.SEEN : MemberState.UNKNOWN, 0, from, null);
    }
}
