package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathExpiredScheduleTest.AS_OF;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathExpiredScheduleTest.hopMap;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathFixtures.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathResultView;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

import jakarta.servlet.http.HttpServletRequest;

/**
 * The Trace hop carries the time state the Policy lookup stamped on the rule that decides it and on the rules that could match it
 * ({@code time_status}, {@code expiring}, {@code time_status_reason}), read as stamped at the one instant the evaluation used. A rule with
 * no time limit carries none of the keys; the schedules themselves are never part of the trace answer. Time-safe: every instant is
 * relative to {@link PathExpiredScheduleTest#AS_OF}, never the wall clock.
 */
class PathRuleTimeStateTest {

    private static final java.util.Set<String> TIME_KEYS = java.util.Set.of("time_status", "expiring", "time_status_reason");

    /** The first rule (Drop for the clients) limited to a one-time schedule that ends {@code endHoursFromAsOf} hours from AS_OF (negative: ended). */
    static PolicySnapshot limitedRuleFirst(long endHoursFromAsOf, boolean zoneKnown) {
        String end = AS_OF.plusSeconds(endHoursFromAsOf * 3600).toString().replace("Z", "").substring(0, 16);
        return limitedRuleFirst(new PolicySchedule("one-time", "2026-01-01T00:00", end, List.of(), zoneKnown ? "UTC" : PolicySchedule.UNKNOWN_ZONE, zoneKnown));
    }

    /** A recurring 11:00-13:00 window in an unknown device zone: whether it is open at 12:00 UTC depends on the zone. */
    static PolicySnapshot zoneDependentWindowFirst() {
        return limitedRuleFirst(new PolicySchedule("recurring", null, null,
                List.of(new PolicySchedule.Window(List.of(), List.of(), "11:00", "13:00")), PolicySchedule.UNKNOWN_ZONE, false));
    }

    private static PolicySnapshot limitedRuleFirst(PolicySchedule schedule) {
        var timeId = obj("t-limited");
        var base = cpAccess("r0", 1, "clients", "any", "any", "Drop");
        var extras = new HashMap<>(base.extras());
        extras.put("time", List.of(timeId));
        var limited = new Rule(base.id(), base.uuid(), base.number(), "RULE-SYNTH-LIMITED", base.enabled(), base.source(), base.destination(),
                base.service(), base.application(), base.action(), base.log(), base.comment(), extras);
        var snapshot = checkPoint(List.of(limited, cpAccess("r1", 2, "clients", "any", "any", "Accept"), cpAccess("r2", 3, "any", "any", "any", "Drop")),
                List.of(cpNat("n1", 1, of("any", "public", "any"), of("original", "web", "original"))), "dev-t04");
        var objects = new HashMap<>(snapshot.objects());
        objects.put(timeId, new PolicyObject(timeId, "OBJ-TIME-limited", "time", List.of(), List.of(), "RESOLVED", schedule));
        return new PolicySnapshot(snapshot.metadata(), snapshot.sections(), objects, snapshot.failures());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> security(Map<String, Object> hop) { return (Map<String, Object>) hop.get("security"); }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> deciding(Map<String, Object> hop) { return (Map<String, Object>) security(hop).get("deciding_rule"); }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> undecidable(Map<String, Object> hop) { return (List<Map<String, Object>>) security(hop).get("undecidable_rules"); }

    private static Map<String, Object> view(PolicySnapshot snapshot) {
        return hopMap(PathResultView.body(PathExpiredScheduleTest.run(snapshot), true));
    }

    /** A rule limited in time never decides the hop (the lookup keeps it as a rule that could match); the next rule does, with no time keys. */
    @Test
    void aRuleWhoseScheduleIsActiveAtTheInstantCouldMatchAndSaysActive() {
        var hop = view(limitedRuleFirst(24 * 60, true));
        var rule = undecidable(hop).stream().filter(r -> "r0".equals(r.get("rule_id"))).findFirst().orElseThrow();
        assertEquals("active", rule.get("time_status"));
        assertEquals(false, rule.get("expiring"));
        assertThat(rule).doesNotContainKey("time_status_reason");
        assertEquals("r1", deciding(hop).get("rule_id"));
        assertThat(deciding(hop).keySet()).doesNotContainAnyElementsOf(TIME_KEYS);
    }

    @Test
    void aRuleWhoseScheduleEndsInsideTheHorizonIsActiveAndExpiring() {
        var hop = view(limitedRuleFirst(48, true));
        var rule = undecidable(hop).stream().filter(r -> "r0".equals(r.get("rule_id"))).findFirst().orElseThrow();
        assertEquals("active", rule.get("time_status"));
        assertEquals(true, rule.get("expiring"));
    }

    @Test
    void aRuleEndedLongAgoInAKnownZoneIsSkippedListedAndNeverTheDecidingRule() {
        var hop = view(limitedRuleFirst(-27, true));
        assertEquals("r1", deciding(hop).get("rule_id"));
        assertEquals(1, hop.get("skipped_expired_total"));
        assertEquals("r0", ((List<?>) hop.get("skipped_expired_rules")).stream().map(m -> ((Map<?, ?>) m).get("rule_id")).findFirst().orElseThrow());
        assertThat(deciding(hop).keySet()).doesNotContainAnyElementsOf(TIME_KEYS);
    }

    @Test
    void aOneTimeRuleEndedTenHoursAgoInAnUnknownZoneIsKeptAndSaysUnknownWithoutAnInventedState() {
        var hop = view(limitedRuleFirst(-10, false));
        assertEquals(0, hop.get("skipped_expired_total"));
        var rule = undecidable(hop).stream().filter(r -> "r0".equals(r.get("rule_id"))).findFirst().orElseThrow();
        assertEquals("unknown", rule.get("time_status"));
        assertEquals(false, rule.get("expiring"));
        assertThat(rule).doesNotContainKey("time_status_reason");
    }

    @Test
    void aWindowWhoseOpenStateDependsOnTheUnknownZoneSaysUnknownWithTheZoneReason() {
        var hop = view(zoneDependentWindowFirst());
        var rule = undecidable(hop).stream().filter(r -> "r0".equals(r.get("rule_id"))).findFirst().orElseThrow();
        assertEquals("unknown", rule.get("time_status"));
        assertEquals("TIMEZONE_UNKNOWN", rule.get("time_status_reason"));
    }

    @Test
    void aRuleWithNoScheduleCarriesNoneOfTheThreeKeys() {
        var hop = view(limitedRuleFirst(-27, true));
        assertThat(deciding(hop).keySet()).doesNotContainAnyElementsOf(TIME_KEYS);
        var plain = checkPoint(List.of(cpAccess("r1", 1, "clients", "any", "any", "Accept")),
                List.of(cpNat("n1", 1, of("any", "public", "any"), of("original", "web", "original"))), "dev-t04");
        var plainHop = view(plain);
        assertEquals("r1", deciding(plainHop).get("rule_id"));
        assertThat(deciding(plainHop).keySet()).doesNotContainAnyElementsOf(TIME_KEYS);
    }

    @Test
    void anUndecidableRuleWithAScheduleCarriesTheKeys() {
        var hop = view(limitedRuleFirst(-2, false));
        assertEquals(List.of("r0"), undecidable(hop).stream().map(r -> r.get("rule_id")).toList());
        assertEquals("unknown", undecidable(hop).get(0).get("time_status"));
    }

    @Test
    void theSchedulesThemselvesNeverAppearInTheTraceAnswer() {
        for (var snapshot : List.of(limitedRuleFirst(24 * 60, true), limitedRuleFirst(-27, true), limitedRuleFirst(-2, false), zoneDependentWindowFirst())) {
            var body = PathResultView.body(PathExpiredScheduleTest.run(snapshot), true);
            assertThat(body.toString()).doesNotContain("schedules").doesNotContain("OBJ-TIME-limited").doesNotContain("2026-01-01T00:00");
        }
    }

    @Test
    void theThreeKeysPassTheAiviewMaskingProjectionUnchanged() {
        var body = PathResultView.body(PathExpiredScheduleTest.run(zoneDependentWindowFirst()), true);
        byte[] key = "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
        var advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
        var http = mock(HttpServletRequest.class);
        var request = mock(ServletServerHttpRequest.class);
        when(request.getServletRequest()).thenReturn(http);
        when(http.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        @SuppressWarnings("unchecked")
        var masked = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, request, null);
        var rule = undecidable(hopMap(masked)).get(0);
        assertEquals("unknown", rule.get("time_status"));
        assertEquals(false, rule.get("expiring"));
        assertEquals("TIMEZONE_UNKNOWN", rule.get("time_status_reason"));
    }
}
