package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PanPacket;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PanSynthetic;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.util.*;

/**
 * Shared by the four Palo Alto differential classes ({@code Policy*PanDifferentialTest}): the random small Panorama
 * rulebases of {@link PolicyUnionCoverTest#randomPanRulebase} (zones ZONE-ALPHA-01, ZONE-BRAVO-02, ZONE-CHARLIE-03 and one
 * zone no rule names; eight address and four service shapes; Shared / device group pre and post sections; application
 * rules, targeted rules, user rules, schedules, intrazone and mixed-zone rules, unresolved objects, disabled rules;
 * profile group and log setting differing between rules), the brute-force packet sets that decide them, and the work
 * budgets the limited runs sweep. A rulebase here is fixed by its seed alone.
 */
final class PolicyPanDifferentialSupport {
    private PolicyPanDifferentialSupport() {}

    /** Work limit and per-rule limit pairs: from nothing to more than a small rulebase needs. */
    static final int[][] BUDGETS = {{0, 0}, {1, 1}, {5, 3}, {20, 10}, {60, 25}, {150, 60}, {400, 120}};

    /** One random rulebase with the packet set of every rule over the extended zone world (the outside zone only {@code any} reaches). */
    record Trial(int index, PolicySnapshot snapshot, List<PanSynthetic> items, Map<String, PanSynthetic> byId, Map<String, Set<PanPacket>> pts) {
        PolicyHygiene.Result hygiene() { return PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, 250_000); }
        int position(String id) { for (int i = 0; i < items.size(); i++) if (items.get(i).rule().id().equals(id)) return i; return -1; }
        /** Whether one single earlier readable rule's packets hold all of {@code k}'s. */
        boolean singleCovered(int k) {
            for (int j = 0; j < k; j++) if (items.get(j).readable() && pts.get(items.get(j).rule().id()).containsAll(pts.get(items.get(k).rule().id()))) return true;
            return false;
        }
        boolean unionCovered(int k) {
            Set<PanPacket> acc = new HashSet<>();
            for (int j = 0; j < k; j++) if (items.get(j).readable()) acc.addAll(pts.get(items.get(j).rule().id()));
            return acc.containsAll(pts.get(items.get(k).rule().id()));
        }
    }

    static Trial trial(Random random, int index, boolean multiSection) {
        var realized = PolicyUnionCoverTest.panRealize(PolicyUnionCoverTest.randomPanRulebase(random, index % 2 == 0, multiSection));
        Map<String, PanSynthetic> byId = new HashMap<>();
        Map<String, Set<PanPacket>> pts = new HashMap<>();
        for (var item : realized.items()) {
            byId.put(item.rule().id(), item);
            pts.put(item.rule().id(), PolicyUnionCoverTest.panRulePackets(item.rule(), PolicyUnionCoverTest.PAN_WORLD_EXT, PolicyUnionCoverTest.PAN_WORLD_EXT));
        }
        return new Trial(index, realized.snapshot(), realized.items(), byId, pts);
    }

    /** Every packet any rule shape can match, including the address and zone no object or rule names. */
    static Set<PanPacket> universe() {
        Set<PanPacket> all = new HashSet<>(PolicyUnionCoverTest.panRulePackets(
            PolicyUnionCoverTest.panRule("u", 1, "allow", List.of("any"), List.of("any"), "any", "any", "any", Map.of()),
            PolicyUnionCoverTest.PAN_WORLD_EXT, PolicyUnionCoverTest.PAN_WORLD_EXT));
        all.addAll(PolicyUnionCoverTest.panRulePackets(
            PolicyUnionCoverTest.panRule("u2", 1, "allow", List.of("any"), List.of("any"), "other", "other", "any", Map.of()),
            PolicyUnionCoverTest.PAN_WORLD_EXT, PolicyUnionCoverTest.PAN_WORLD_EXT));
        return all;
    }
}
