package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathFixtures.*;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathResultView;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

import jakarta.servlet.http.HttpServletRequest;

/**
 * A Trace through a Check Point gateway whose first rule is limited to a schedule that ended long ago: the hop no longer ends
 * UNKNOWN only because of that rule, says which rule it skipped and as of when, and the aiview projection masks the rule's name.
 * Time-safe: the schedule is built relative to the instant the policy is prepared at.
 */
class PathExpiredScheduleTest {

    static final Instant AS_OF = Instant.parse("2026-12-01T12:00:00Z");
    /** A real-looking rule name planted to prove the masking (never a synthetic pseudonym). */
    static final String REAL_LOOKING = "ACME-PAYMENTS-BATCH-OVERRIDE";

    static PolicySnapshot expiredRuleFirst(long endedHoursBefore) {
        String end = AS_OF.minusSeconds(endedHoursBefore * 3600).toString().replace("Z", "").substring(0, 16);
        var schedule = new PolicySchedule("one-time", "2026-01-01T00:00", end, List.of(), "UTC", false);
        var timeId = obj("t-ended");
        var base = cpAccess("r0", 1, "clients", "any", "any", "Drop");
        var extras = new HashMap<>(base.extras());
        extras.put("time", List.of(timeId));
        var limited = new Rule(base.id(), base.uuid(), base.number(), REAL_LOOKING, base.enabled(), base.source(), base.destination(), base.service(),
                base.application(), base.action(), base.log(), base.comment(), extras);
        var snapshot = checkPoint(List.of(limited, cpAccess("r1", 2, "clients", "any", "any", "Accept"),
                cpAccess("r2", 3, "any", "any", "any", "Drop")),
                List.of(cpNat("n1", 1, of("any", "public", "any"), of("original", "web", "original"))), "dev-t04");
        var objects = new HashMap<>(snapshot.objects());
        objects.put(timeId, new PolicyObject(timeId, "OBJ-TIME-ended", "time", List.of(), List.of(), "RESOLVED", schedule));
        return new PolicySnapshot(snapshot.metadata(), snapshot.sections(), objects, snapshot.failures());
    }

    static PathResult run(PolicySnapshot snapshot) { return run(snapshot, com.securityexpert.nexus.ui2.policy.PolicySchedule.DEFAULT_EXPIRING_HORIZON); }

    /** As {@link #run(PolicySnapshot)} with the stored expiring horizon the hop's policy view is prepared with. */
    static PathResult run(PolicySnapshot snapshot, java.time.Duration horizon) {
        var prepared = HopPolicyEvaluator.prepare(snapshot, cpDevice("dev-t04"), HopPolicyEvaluator.Binding.NONE,
                HopPolicyEvaluator.DEFAULT_WORK, AS_OF, null, horizon);
        var policies = new Policies().put("dev-t04", new HopPolicySource.Bound(prepared, Optional.of(Instant.parse("2026-12-01T05:00:00Z")), false));
        return PathEngine.analyze(graph("chain.json"), policies, PathQuery.of("198.51.100.20", "203.0.113.10", "tcp", 443), COMPUTED_AT);
    }

    static PathResult.Hop first(PathResult r) { return r.branches().get(0).hops().get(0); }

    @Test
    void theHopIsNoLongerUnknownOnlyBecauseOfTheExpiredRuleAndListsIt() {
        var hop = first(run(expiredRuleFirst(48)));
        assertEquals(HopPolicyEvaluator.ALLOWED, hop.ownVerdict());
        assertEquals("r1", hop.security().orElseThrow().decidingRule().orElseThrow().get("ruleId"));
        var skipped = hop.skippedExpired().orElseThrow();
        assertEquals(1, skipped.total());
        assertEquals(AS_OF.toString(), skipped.asOf());
        assertEquals(REAL_LOOKING, skipped.rules().get(0).get("name"));
    }

    @Test
    void aScheduleStillInsideTheMarginKeepsTheHopUnknownAndSkipsNothing() {
        var hop = first(run(expiredRuleFirst(2)));
        assertEquals(HopPolicyEvaluator.UNKNOWN, hop.ownVerdict());
        assertEquals(0, hop.skippedExpired().orElseThrow().total());
        assertEquals(List.of("r0"), hop.security().orElseThrow().undecidableRules().stream().map(r -> r.get("ruleId")).toList());
    }

    @Test
    void theViewCarriesTheLineAndWithholdsTheIdentityFromACallerWithoutPolicyRead() {
        var result = run(expiredRuleFirst(48));
        var hop = hopMap(PathResultView.body(result, true));
        assertEquals(1, hop.get("skipped_expired_total"));
        assertEquals(AS_OF.toString(), hop.get("skipped_expired_as_of"));
        var row = rows(hop).get(0);
        assertEquals(REAL_LOOKING, row.get("rule_name")); assertEquals("r0", row.get("rule_id")); assertEquals(1, row.get("rule_number"));
        var withheld = hopMap(PathResultView.body(result, false));
        assertEquals(1, withheld.get("skipped_expired_total"));
        assertEquals(Map.of("rule_identity", PathResultView.RULE_WITHHELD), rows(withheld).get(0));
        assertThat(withheld.toString()).doesNotContain(REAL_LOOKING);
    }

    @Test
    void aHopThatSkippedNothingReportsAnEmptyListAndAZeroCount() {
        var hop = hopMap(PathResultView.body(run(expiredRuleFirst(2)), true));
        assertEquals(0, hop.get("skipped_expired_total")); assertEquals(List.of(), rows(hop));
    }

    @Test
    void theAiviewProjectionMasksTheSkippedRuleName() {
        var body = PathResultView.body(run(expiredRuleFirst(48)), true);
        byte[] key = "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
        var advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
        var http = mock(HttpServletRequest.class);
        var request = mock(ServletServerHttpRequest.class);
        when(request.getServletRequest()).thenReturn(http);
        when(http.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        @SuppressWarnings("unchecked")
        var masked = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, request, null);
        assertThat(masked.toString()).doesNotContain(REAL_LOOKING);
        var row = rows(hopMap(masked)).get(0);
        assertThat(String.valueOf(row.get("rule_name"))).isNotEmpty().isNotEqualTo(REAL_LOOKING);
        assertEquals("r0", row.get("rule_id"));
        assertEquals(1, hopMap(masked).get("skipped_expired_total"));
        assertThat(body.toString()).contains(REAL_LOOKING);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> hopMap(Map<String, Object> body) {
        var branch = ((List<Map<String, Object>>) body.get("branches")).get(0);
        return ((List<Map<String, Object>>) branch.get("hops")).get(0);
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> rows(Map<String, Object> hop) {
        return new ArrayList<>((List<Map<String, Object>>) hop.get("skipped_expired_rules"));
    }
}
