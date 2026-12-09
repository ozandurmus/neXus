package com.securityexpert.nexus.ui2.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * Rule counts by rulebase (PO 2026-12-09, section 9 item 4): access rules, NAT rules and the other rulebases are counted apart;
 * a section is classified from fixed mapper-given words only, never from a user-controlled section name.
 */
class PolicyRuleCountsTest {
    private static List<Rule> rules(String prefix, int n) {
        var cell = new Cell(List.of(), false);
        List<Rule> list = new ArrayList<>();
        for (int i = 0; i < n; i++) list.add(new Rule(prefix + i, prefix + "u" + i, i + 1, "RULE-TEST-" + prefix + i, true, cell, cell, cell, cell, "Accept", "Log", "", Map.of()));
        return list;
    }
    private static Metadata metadata(String vendor, String container) {
        return new Metadata("p1", "s1", "MGR-BRAVO-01", vendor, container, container, "POL-ALPHA-01", "2026-12-09T00:00:00Z", "a1", List.of());
    }

    @Test void aCheckPointPackageCountsAccessInlineAndNatApart() {
        var snapshot = new PolicySnapshot(metadata("CP", "DOM-TANGO-01"), List.of(
            new Section("a", "Network", "CP access layer", null, rules("a", 5)),
            new Section("b", "Inline layer", "CP access layer", "a1", rules("b", 3)),
            // A Check Point section named like a Palo Alto NAT section is still an access section: its name is user-controlled.
            new Section("c", PAN_PRE_NAT, "CP access layer", null, rules("c", 2)),
            new Section("n", "NAT", "CP NAT rulebase", null, rules("n", 4))), Map.of());
        var counts = snapshot.ruleCounts();
        assertEquals(new RuleCounts(10, 3, 4, 0, 0, 0), counts);
        assertEquals(14, counts.total());
        assertEquals(snapshot.ruleCount(), counts.total(), "the single number code uses is the sum of the rulebases");
    }

    @Test void aPaloAltoDeviceGroupSeparatesNatDefaultAndTheInheritedPart() {
        var snapshot = new PolicySnapshot(metadata("PAN", "DG-TANGO-02"), List.of(
            new Section("1", "Pre rules", "Shared", null, rules("s", 2)),
            new Section("2", "Pre rules", "DG-TANGO-02", null, rules("d", 3)),
            new Section("3", PAN_PRE_NAT, "Shared", null, rules("n", 1)),
            new Section("4", PAN_POST_NAT, "DG-TANGO-02", null, rules("m", 2)),
            new Section("5", PAN_POST_DEFAULT, "Shared", null, rules("x", 2))), Map.of());
        // Inherited access and NAT: the parts that come from Shared or an ancestor, apart; default rules are not part of either.
        assertEquals(new RuleCounts(5, 0, 3, 2, 2, 1), snapshot.ruleCounts());
    }

    @Test void aLocalPaloAltoPolicyHasNoInheritedRulesAndAnEmptySnapshotCountsZero() {
        var local = new PolicySnapshot(metadata("PAN", "vsys1"), List.of(
            new Section("1", PAN_LOCAL_RULES, "vsys1", null, rules("l", 4)),
            new Section("2", PAN_LOCAL_NAT, "vsys1", null, rules("n", 2))), Map.of());
        assertEquals(new RuleCounts(4, 0, 2, 0, 0, 0), local.ruleCounts());
        assertEquals(RuleCounts.ZERO, new PolicySnapshot(metadata("CP", "c"), List.of(), Map.of()).ruleCounts());
    }

    @Test void aSnapshotOfAnotherVendorKeepsItsNatAndNotEvaluatedSectionsOutOfTheAccessCount() {
        assertEquals(RulebaseKind.NAT, rulebaseKind("ASA", "ASA NAT section 1", "ASA NAT"));
        assertEquals(RulebaseKind.NAT, rulebaseKind("FGT", "VIP", "FGT NAT"));
        assertEquals(RulebaseKind.OTHER, rulebaseKind("ASA", "ASA security-level default", "ASA implicit"));
        assertEquals(RulebaseKind.OTHER, rulebaseKind("FGT", "implicit deny", "FGT not evaluated"));
        assertEquals(RulebaseKind.ACCESS, rulebaseKind("ASA", "outside_in", "ASA ACL"));
        assertEquals(RulebaseKind.ACCESS, rulebaseKind(null, null, null));
        // A Palo Alto section name means nothing for another vendor.
        assertEquals(RulebaseKind.ACCESS, rulebaseKind("FGT", PAN_PRE_NAT, "FGT policy"));
    }

    @Test void sectionContributionsAddUp() {
        var one = RuleCounts.ofSection("CP", "DOM", "NAT", "CP NAT rulebase", false, 7).plus(RuleCounts.ofSection("CP", "DOM", "X", "CP access layer", true, 2));
        assertEquals(new RuleCounts(2, 2, 7, 0, 0, 0), one);
    }
}
