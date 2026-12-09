package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.*;
import org.junit.jupiter.api.Test;

/** The catalog view and the rule page carry the rules by rulebase, so no screen has to add NAT rules to access rules (PO 2026-12-09). */
class PolicyRuleCountsViewTest {
    final ObjectMapper mapper = new ObjectMapper();
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), mapper,
        new TopologyNamePseudonymizer(new byte[32]), null, new SubnetPreservingIpMasker(new byte[32]));

    static List<Rule> rules(String prefix, int n) {
        var cell = new Cell(List.of(), false);
        List<Rule> list = new ArrayList<>();
        for (int i = 0; i < n; i++) list.add(new Rule(prefix + i, prefix + "-uid-" + i, i + 1, "RULE-PLANT-" + prefix + i, true, cell, cell, cell, cell, "Accept", "Log", "", Map.of()));
        return list;
    }
    PolicySnapshot snapshot() {
        var metadata = new Metadata("p1", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-ALPHA", "2026-12-09T08:00:00Z", "a1", List.of());
        return new PolicySnapshot(metadata, List.of(
            new Section("sec1", "SECTION-PLANT-ONE", "CP access layer", null, rules("a", 3)),
            new Section("sec2", "SECTION-PLANT-INLINE", "CP access layer", "a0", rules("i", 2)),
            new Section("sec3", "NAT", "CP NAT rulebase", null, rules("n", 4))), Map.of());
    }

    @Test void theCatalogViewCarriesEveryRulebaseAndTheRulePageCarriesTheWholePolicyNotTheMatch() {
        var view = new LinkedHashMap<String, Object>();
        PolicyQueryService.putRuleCounts(view, snapshot().ruleCounts());
        assertEquals(5, view.get("accessRuleCount"));
        assertEquals(2, view.get("inlineLayerRuleCount"));
        assertEquals(4, view.get("natRuleCount"));
        assertEquals(0, view.get("otherRuleCount"));
        assertEquals(0, view.get("inheritedAccessRuleCount"));
        assertEquals(0, view.get("inheritedNatRuleCount"));

        var body = query.page(snapshot(), 0, "RULE-PLANT-n", false).body();
        assertEquals(4, body.get("total"), "the total is the matching rules, the NAT ones here");
        var counts = (Map<?, ?>) body.get("ruleCounts");
        assertEquals(5, counts.get("accessRuleCount"), "the counts stay those of the whole policy whatever the query matched");
        assertEquals(4, counts.get("natRuleCount"));
    }
}
