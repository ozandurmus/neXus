package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.RouRuleLedgerView.Reason;
import com.securityexpert.nexus.ui2.service.policy.RouRuleLedgerView.RuleLedger;
import com.securityexpert.nexus.ui2.service.policy.RouRuleLedgerView.State;

/**
 * The whole-policy path of the ledger view ({@code rulesForPolicy}, used by the rules.csv export): a fixed number of repository
 * reads however many rules the file holds, and an entry for every rule equal to the per-rule path. Synthetic data only; days are
 * fixed calendar days, no clock is read.
 */
class RouRuleLedgerViewBulkTest {
    private static final String POLICY = "policy-1";
    private static final Cell NONE = new Cell(List.of(), false);
    private static final LocalDate D1 = LocalDate.parse("2026-11-28"), D2 = LocalDate.parse("2026-11-29"), D3 = LocalDate.parse("2026-11-30");

    /** A ledger that answers like the database (a null rule key reads the whole scope) and counts every call. */
    static final class Counting {
        final List<UsageRow> usage = new ArrayList<>();
        final List<CoverageRow> coverage = new ArrayList<>();
        int usageCalls, coverageCalls;
        boolean failCoverage;

        RouLedgerRepository port() {
            return (RouLedgerRepository) Proxy.newProxyInstance(RouLedgerRepository.class.getClassLoader(),
                new Class<?>[] {RouLedgerRepository.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "usage" -> { usageCalls++; yield args[1] == null ? usage : usage.stream().filter(u -> u.ruleKey().equals(args[1])).toList(); }
                    case "coverage" -> {
                        coverageCalls++;
                        if (failCoverage) throw new IllegalStateException("synthetic ledger outage");
                        yield coverage.stream().filter(c -> args[1] == null || c.ruleKey().equals(args[1])).toList();
                    }
                    default -> throw new AssertionError("unexpected port call " + method.getName());
                });
        }
    }

    private static Rule rule(String id, String uuid, String name) {
        return new Rule(id, uuid, 1, name, true, NONE, NONE, NONE, NONE, "Accept", "Log", "", Map.of());
    }

    private static PolicySnapshot snapshot(List<Rule> rules) {
        var meta = new Metadata(POLICY, "src-1", "SRC", "PAN", "c-1", "C", "POLICY-ALPHA", "2026-11-01T00:00:00Z", "a",
            List.of(new Target("dev-1", "FW-TANGO-04", "", "IN_SYNC")));
        return new PolicySnapshot(meta, List.of(new Section("s-1", "S", "PAN pre-rulebase", null, rules)), Map.of(), List.of());
    }

    private static String key(String uuid) { return PolicySnapshot.ref("pan", POLICY, uuid); }
    private static CoverageRow cov(String key, LocalDate day, CoverageWord word, int missing) {
        return new CoverageRow(key, day, word, missing, SnapshotBasis.SNAPSHOT_IN_FORCE);
    }
    private static UsageRow seen(String key, String first, String last, long flows, int days) {
        return new UsageRow(key, Dimension.RULE, "", Instant.parse(first), Instant.parse(last), flows, days, null, null, false);
    }

    private static RouRuleLedgerView view(Counting ledger, PolicySnapshot snapshot) {
        var coverage = new RouCoverageService(ledger.port(), id -> Optional.of(snapshot), (id, from, to) -> List.of(), new RouLogSettingTable(), 0.0);
        return new RouRuleLedgerView(ledger.port(), coverage, id -> Optional.of(snapshot));
    }

    @Test
    void theWholePolicyPathEqualsThePerRulePathForEveryStateAndFailureKind() {
        var ledger = new Counting();
        // seen (with a later PARTIAL day), not seen in a covered period, not evaluable, no ledger days, shared key (two rules), no key, name-only key
        ledger.usage.add(seen(key("uid-seen"), "2026-11-28T09:00:00Z", "2026-11-29T17:30:00Z", 42, 2));
        ledger.coverage.addAll(List.of(cov(key("uid-seen"), D1, CoverageWord.COVERED, 0), cov(key("uid-seen"), D2, CoverageWord.COVERED, 0),
            cov(key("uid-seen"), D3, CoverageWord.PARTIAL_GATEWAYS, 2),
            cov(key("uid-quiet"), D1, CoverageWord.COVERED, 0), cov(key("uid-quiet"), D2, CoverageWord.COVERED, 0),
            cov(key("uid-dark"), D1, CoverageWord.NOT_LOGGED, 0), cov(key("uid-dark"), D2, CoverageWord.NOT_LOGGED, 0),
            cov(PolicySnapshot.ref("pan-name", POLICY, "PAN pre-rulebase", "RULE-NAMEONLY"), D2, CoverageWord.COVERED, 0)));
        var rules = List.of(rule("r-seen", "uid-seen", "RULE-SEEN"), rule("r-quiet", "uid-quiet", "RULE-QUIET"), rule("r-dark", "uid-dark", "RULE-DARK"),
            rule("r-none", "uid-none", "RULE-NONE"), rule("r-twin-1", "uid-twin", "RULE-TWIN-1"), rule("r-twin-2", "uid-twin", "RULE-TWIN-2"),
            rule("r-nokey", "", ""), rule("r-nameonly", "", "RULE-NAMEONLY"));
        var view = view(ledger, snapshot(rules));
        List<String> ids = new ArrayList<>(rules.stream().map(Rule::id).toList());
        ids.add("r-missing");

        List<RuleLedger> perRule = view.rules(POLICY, ids);
        List<RuleLedger> whole = view.rulesForPolicy(POLICY, ids);

        assertEquals(perRule, whole);
        assertEquals(List.of(State.SEEN, State.NOT_SEEN_IN_COVERED_PERIOD, State.NOT_EVALUABLE, State.NO_LEDGER_DAYS, State.UNKNOWN, State.UNKNOWN,
            State.UNKNOWN, State.NOT_SEEN_IN_COVERED_PERIOD, State.UNKNOWN), whole.stream().map(RuleLedger::state).toList());
        assertEquals(Reason.SHARED_LEDGER_KEY, whole.get(4).reason());
        assertEquals(Reason.NO_LEDGER_KEY, whole.get(6).reason());
        assertTrue(whole.get(7).identityFallback(), "a name-only key is flagged");
        assertEquals(Reason.RULE_NOT_IN_SNAPSHOT, whole.get(8).reason());
        assertEquals(2, whole.get(0).coveredDays(), "only COVERED days count");
    }

    @Test
    void fiveThousandRulesCostTwoRepositoryReadsOnTheWholePolicyPathAndTheSameAnswerAsPerRule() {
        var ledger = new Counting();
        List<Rule> rules = new ArrayList<>();
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 5000; i++) {
            rules.add(rule("r-" + i, "uid-" + i, "RULE-" + i));
            ids.add("r-" + i);
            if (i % 3 == 0) ledger.usage.add(seen(key("uid-" + i), "2026-11-28T09:00:00Z", "2026-11-29T17:30:00Z", i, 2));
            if (i % 2 == 0) {
                ledger.coverage.add(cov(key("uid-" + i), D1, CoverageWord.COVERED, 0));
                ledger.coverage.add(cov(key("uid-" + i), D2, i % 4 == 0 ? CoverageWord.COVERED : CoverageWord.PARTIAL_GATEWAYS, 1));
            }
        }
        var view = view(ledger, snapshot(rules));

        List<RuleLedger> whole = view.rulesForPolicy(POLICY, ids);
        assertEquals(1, ledger.usageCalls);
        assertEquals(1, ledger.coverageCalls);
        assertEquals(5000, whole.size());

        List<RuleLedger> perRule = view.rules(POLICY, ids.subList(0, 200));
        assertEquals(perRule, whole.subList(0, 200));
        assertTrue(whole.stream().map(RuleLedger::state).distinct().count() >= 3, "the sample covers several states");
    }

    @Test
    void anUnreadableCoverageReadMakesEveryRuleUnknownLedgerUnreadable() {
        var ledger = new Counting();
        ledger.failCoverage = true;
        var view = view(ledger, snapshot(List.of(rule("r-a", "uid-a", "RULE-A"), rule("r-b", "uid-b", "RULE-B"))));
        List<RuleLedger> whole = view.rulesForPolicy(POLICY, List.of("r-a", "r-b"));
        assertEquals(List.of(State.UNKNOWN, State.UNKNOWN), whole.stream().map(RuleLedger::state).toList());
        assertEquals(List.of(Reason.LEDGER_UNREADABLE, Reason.LEDGER_UNREADABLE), whole.stream().map(RuleLedger::reason).toList());
    }
}
