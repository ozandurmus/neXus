package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathFixtures.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator;

/** A policy its manager no longer delivers is a caveat on the hop, never another verdict. */
class PathPolicyNotDeliveredTest {
    private static PathResult run(boolean notDelivered) {
        var snapshot = PathExpiredScheduleTest.expiredRuleFirst(48);
        var prepared = HopPolicyEvaluator.prepare(snapshot, cpDevice("dev-t04"), HopPolicyEvaluator.Binding.NONE,
                HopPolicyEvaluator.DEFAULT_WORK, PathExpiredScheduleTest.AS_OF, null);
        var policies = new Policies().put("dev-t04", new HopPolicySource.Bound(prepared,
                Optional.of(Instant.parse("2026-12-01T05:00:00Z")), false, Optional.empty(), notDelivered));
        return PathEngine.analyze(graph("chain.json"), policies, PathQuery.of("198.51.100.20", "203.0.113.10", "tcp", 443), COMPUTED_AT);
    }

    @Test
    void theCaveatIsAddedAndNoVerdictChanges() {
        var delivered = run(false);
        var withdrawn = run(true);
        assertEquals(delivered.verdict(), withdrawn.verdict());
        assertEquals(delivered.reason(), withdrawn.reason());
        assertEquals(PathExpiredScheduleTest.first(delivered).verdict(), PathExpiredScheduleTest.first(withdrawn).verdict());
        assertThat(PathExpiredScheduleTest.first(withdrawn).caveats()).contains(PathReasons.POLICY_NOT_DELIVERED_BY_MANAGER);
        assertThat(PathExpiredScheduleTest.first(delivered).caveats()).doesNotContain(PathReasons.POLICY_NOT_DELIVERED_BY_MANAGER);
        assertThat(withdrawn.caveats()).contains(PathReasons.POLICY_NOT_DELIVERED_BY_MANAGER);
    }
}
