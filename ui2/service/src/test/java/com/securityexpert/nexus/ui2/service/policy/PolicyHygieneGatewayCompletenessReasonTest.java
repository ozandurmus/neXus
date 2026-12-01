package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneGatewayBoundTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.assessment;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.sections;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * A0-G1 amendment (2026-12-01): a Check Point gateway-class object (simple gateway, cluster, member) without the mapper's
 * {@code gateway-addresses: complete} marker is UNKNOWN with the one fixed reason GATEWAY_COMPLETENESS_NOT_RECORDED, in the
 * rule-level result of every rule that names it. An object with the marker keeps its former result. Synthetic names only.
 */
class PolicyHygieneGatewayCompletenessReasonTest {
    private static final String FORMER = "dynamic or unsupported object type";

    @Test void aGatewayWithoutTheMarkerGivesTheFixedReasonOnEveryRuleThatNamesIt() {
        var snapshot = cp(rule("r1", 1, "any", "gw-incomplete"), rule("r2", 2, "gw-main-only", "any"));
        for (String id : List.of("r1", "r2")) {
            var a = assessment(snapshot, id);
            assertEquals("UNKNOWN", a.shadowStatus(), a.toString());
            assertEquals(PolicyHygiene.GATEWAY_COMPLETENESS_NOT_RECORDED, a.shadowReason(), id);
            assertNull(a.coveringRuleId(), id);
        }
    }

    @Test void aGatewayWithTheMarkerKeepsTheFormerResult() {
        var a = assessment(cp(rule("r1", 1, "any", "gw")), "r1");
        assertEquals("UNKNOWN", a.shadowStatus(), a.toString());
        assertEquals(FORMER, a.shadowReason());
        assertNotEquals(PolicyHygiene.GATEWAY_COMPLETENESS_NOT_RECORDED, a.shadowReason());
    }

    @Test void everyGatewayClassTypeWithoutTheMarkerGetsTheFixedReason() {
        for (String type : List.of("gateway", "simple-gateway", "simple-cluster", "checkpoint-host", "cluster-member")) {
            var objects = objects();
            objects.put("gw-typed", new PolicyObject("gw-typed", "OBJ-GW-TYPED", type, List.of(), List.of("ipv4-address: 192.0.2.1"), "RESOLVED"));
            var base = sections("CP", cpSection("s1", null, rule("r1", 1, "any", "gw-typed")));
            var a = assessment(new PolicySnapshot(base.metadata(), base.sections(), objects), "r1");
            assertEquals(PolicyHygiene.GATEWAY_COMPLETENESS_NOT_RECORDED, a.shadowReason(), type);
            var marked = objects();
            marked.put("gw-typed", new PolicyObject("gw-typed", "OBJ-GW-TYPED", type, List.of(), List.of("ipv4-address: 192.0.2.1", "gateway-addresses: complete"), "RESOLVED"));
            var b = assessment(new PolicySnapshot(base.metadata(), base.sections(), marked), "r1");
            assertEquals(FORMER, b.shadowReason(), type);
        }
    }

    @Test void aContradictoryMarkerIsNoMarker() {
        var objects = objects();
        objects.put("gw-both", gateway("gw-both", "gateway-addresses: complete", "gateway-addresses: incomplete"));
        var base = sections("CP", cpSection("s1", null, rule("r1", 1, "any", "gw-both")));
        assertEquals(PolicyHygiene.GATEWAY_COMPLETENESS_NOT_RECORDED,
            assessment(new PolicySnapshot(base.metadata(), base.sections(), objects), "r1").shadowReason());
    }

    @Test void aGroupMemberWithoutTheMarkerIsNamedTheSameWay() {
        var objects = objects();
        objects.put("gw-group2", new PolicyObject("gw-group2", "OBJ-GROUP-GW2", "group", List.of("other-host", "gw-incomplete"), List.of(), "RESOLVED"));
        var base = sections("CP", cpSection("s1", null, rule("r1", 1, "any", "gw-group2")));
        assertEquals(PolicyHygiene.GATEWAY_COMPLETENESS_NOT_RECORDED,
            assessment(new PolicySnapshot(base.metadata(), base.sections(), objects), "r1").shadowReason());
    }

    @Test void theReasonIsInTheClosedVocabularyTheReaderProjects() {
        assertTrue(PolicyHygiene.REASONS.contains(PolicyHygiene.GATEWAY_COMPLETENESS_NOT_RECORDED));
        assertEquals("GATEWAY_COMPLETENESS_NOT_RECORDED", PolicyHygiene.GATEWAY_COMPLETENESS_NOT_RECORDED);
    }
}
