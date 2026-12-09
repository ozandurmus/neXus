package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMember.Member;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMember.MemberState;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMember.Rule;
import java.time.LocalDate;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Policy Insight I13 (amendment section 12, ROU-L5, ROU-L8, ROU-L9; D1 = 90 covered days). Synthetic ids only.
 */
class PolicyInsightsUnusedMemberTest {
    private static final LocalDate FROM = LocalDate.parse("2026-08-01"), TO = LocalDate.parse("2026-11-29");
    private static final Rule USED = new Rule("rule-tango-04", 120, true, Map.of("PARTIAL_GATEWAYS", 1));

    private static Member member(MemberState state, int notSeen) {
        return new Member("obj-echo-07", state, notSeen, FROM, TO);
    }

    @Test void eightyNineCoveredDaysNotSeenGivesNoI13() {
        assertTrue(PolicyInsightsUnusedMember.evaluate(USED, member(MemberState.NOT_SEEN, 89)).isEmpty());
    }

    @Test void ninetyCoveredDaysNotSeenGivesI13WithContractWording() {
        var finding = PolicyInsightsUnusedMember.evaluate(USED, member(MemberState.NOT_SEEN, 90));
        assertTrue(finding.isPresent());
        var f = finding.get();
        assertEquals("I13", f.type());
        assertEquals("SUPPORTED", f.grade());
        assertEquals("Not seen in the covered period. This is not proof that the object is unused.", f.evidence());
        assertEquals("remove the member from the rule's cell (or from the group, when the group is used only by this rule)", f.proposal());
        assertEquals("rule-tango-04", f.ruleKey());
        assertEquals("obj-echo-07", f.objectId());
        assertEquals(120, f.coveredDays());
        assertEquals(90, f.notSeenCoveredDays());
        assertEquals(FROM, f.windowFrom());
        assertEquals(TO, f.windowTo());
        assertEquals(Map.of("PARTIAL_GATEWAYS", 1), f.coverageGaps());
    }

    @Test void memberSeenOnAnyCoveredDayGivesNoI13() {
        assertTrue(PolicyInsightsUnusedMember.evaluate(USED, member(MemberState.SEEN, 0)).isEmpty());
        assertTrue(PolicyInsightsUnusedMember.evaluate(USED, member(MemberState.SEEN, 200)).isEmpty());
    }

    @Test void unknownNotAuditableNotLoggedLogUnknownAndAsaNeverYieldI13() {
        for (var state : new MemberState[] {MemberState.UNKNOWN, MemberState.NOT_AUDITABLE, MemberState.NOT_LOGGED,
                MemberState.LOG_UNKNOWN, MemberState.ASA}) {
            assertTrue(PolicyInsightsUnusedMember.evaluate(USED, member(state, 365)).isEmpty(), state.name());
        }
    }

    @Test void ruleWithoutTrafficOrCounterEvidenceGivesNoI13() {
        var silent = new Rule("rule-tango-05", 120, false, Map.of());
        assertTrue(PolicyInsightsUnusedMember.evaluate(silent, member(MemberState.NOT_SEEN, 120)).isEmpty());
    }

    @Test void coverageGapsAreSortedAndCopied() {
        var gaps = new java.util.HashMap<String, Integer>();
        gaps.put("PARTIAL_GATEWAYS", 2);
        gaps.put("DEGRADED", 1);
        var rule = new Rule("rule-tango-06", 95, true, gaps);
        gaps.put("NOT_LOGGED", 9);
        var f = PolicyInsightsUnusedMember.evaluate(rule, member(MemberState.NOT_SEEN, 95)).orElseThrow();
        assertEquals(java.util.List.of("DEGRADED", "PARTIAL_GATEWAYS"), java.util.List.copyOf(f.coverageGaps().keySet()));
    }

    @Test void invalidInputIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> new Member("obj-echo-07", MemberState.NOT_SEEN, -1, FROM, TO));
        assertThrows(IllegalArgumentException.class, () -> new Rule("rule-tango-04", -1, true, Map.of()));
        assertThrows(IllegalArgumentException.class, () -> PolicyInsightsUnusedMember.evaluate(null, member(MemberState.NOT_SEEN, 90)));
    }

    @Test void ruleWithFewerCoveredDaysThanTheThresholdGivesNoI13() {
        var young = new Rule("rule-tango-07", 89, true, Map.of());
        assertTrue(PolicyInsightsUnusedMember.evaluate(young, member(MemberState.NOT_SEEN, 90)).isEmpty());
    }

    @Test void i13IsInTheTypesBecauseTheReportIsFedFromTheLedger() {
        assertTrue(PolicyInsights.TYPES.contains("I13"));
        assertTrue(PolicyInsights.TYPES.contains("I14"), "I14 is fed from the ledger's observed value sets (PolicyInsightsObservedNarrower)");
    }
}
