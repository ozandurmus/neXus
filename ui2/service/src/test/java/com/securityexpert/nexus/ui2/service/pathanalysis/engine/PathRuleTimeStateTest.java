package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathExpiredScheduleTest.AS_OF;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathFixtures.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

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
 * The schedule state of the rules a hop names (PO 2026-12-01 items 8 and 10): the Path analysis body carries, on a rule it names
 * (deciding or could match) that has a time limit, the closed state words and the schedule projection, and on the hop the instant
 * they were judged at. A rule with no time limit gains nothing; a proven expired rule stays only in the skipped list; no verdict or
 * reason changes. Every date is built from the fixed {@code AS_OF}, never from the real today.
 */
class PathRuleTimeStateTest {

    /** A planted schedule name and comment: neither may reach the body in any form. */
    private static final String PLANTED = "ACME-SCHEDULE-FREE-TEXT-NAME";
    private static final Set<String> SCHEDULE_KEYS = Set.of("kind", "start", "end", "windows", "timezone", "timezoneKnown");
    private static final Set<String> WINDOW_KEYS = Set.of("days", "monthDays", "months", "start", "end");
    private static final Set<String> TIME_KEYS = Set.of("time_status", "expiring", "time_status_reason", "schedules");

    private static PolicySnapshot withFirstRuleTimed(PolicySchedule schedule) {
        String timeId = obj("t-limited");
        var base = cpAccess("r0", 1, "clients", "any", "any", "Drop");
        var extras = new HashMap<>(base.extras());
        extras.put("time", List.of(timeId));
        var limited = new Rule(base.id(), base.uuid(), base.number(), "RULE-r0", base.enabled(), base.source(), base.destination(),
                base.service(), base.application(), base.action(), base.log(), base.comment(), extras);
        var snapshot = checkPoint(List.of(limited, cpAccess("r1", 2, "clients", "any", "any", "Accept"),
                cpAccess("r2", 3, "any", "any", "any", "Drop")),
                List.of(cpNat("n1", 1, of("any", "public", "any"), of("original", "web", "original"))), "dev-t04");
        var objects = new HashMap<>(snapshot.objects());
        objects.put(timeId, new PolicyObject(timeId, PLANTED, "time", List.of(), List.of(), "RESOLVED", schedule));
        return new PolicySnapshot(snapshot.metadata(), snapshot.sections(), objects, snapshot.failures());
    }

    private static PolicySchedule allDayEndingInDays(int days) {
        String end = AS_OF.plusSeconds(days * 86400L).toString().replace("Z", "").substring(0, 16);
        return new PolicySchedule("recurring", null, end, List.of(new PolicySchedule.Window(List.of(), List.of(), "00:00", "23:59")), "UTC", true);
    }

    private static PolicySchedule unknownZoneWindowAroundNoon() {
        return new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "11:00", "13:00")), "UTC", false);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> undecidable(Map<String, Object> hop) {
        return (List<Map<String, Object>>) ((Map<String, Object>) hop.get("security")).get("undecidable_rules");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> deciding(Map<String, Object> hop) {
        return (Map<String, Object>) ((Map<String, Object>) hop.get("security")).get("deciding_rule");
    }

    private static Map<String, Object> couldMatchR0(Map<String, Object> hop) {
        return undecidable(hop).stream().filter(r -> "r0".equals(r.get("rule_id"))).findFirst().orElseThrow();
    }

    @Test
    void aCouldMatchRuleWithAnActiveRecurringScheduleCarriesItsStateScheduleAndTheInstant() {
        var result = PathExpiredScheduleTest.run(withFirstRuleTimed(allDayEndingInDays(3)));
        var hop = PathExpiredScheduleTest.hopMap(PathResultView.body(result, true));
        var rule = couldMatchR0(hop);
        assertEquals("active", rule.get("time_status"));
        assertEquals(true, rule.get("expiring"));
        assertFalse(rule.containsKey("time_status_reason"));
        @SuppressWarnings("unchecked")
        var schedules = (List<Map<String, Object>>) rule.get("schedules");
        assertEquals(1, schedules.size());
        var schedule = schedules.get(0);
        assertEquals(SCHEDULE_KEYS, schedule.keySet());
        assertEquals("recurring", schedule.get("kind"));
        assertEquals("2026-12-04T12:00", schedule.get("end"));
        assertEquals("UTC", schedule.get("timezone"));
        assertEquals(true, schedule.get("timezoneKnown"));
        @SuppressWarnings("unchecked")
        var window = ((List<Map<String, Object>>) schedule.get("windows")).get(0);
        assertEquals(WINDOW_KEYS, window.keySet());
        assertEquals(AS_OF.toString(), hop.get("rule_time_as_of"));
        assertThat(hop.toString()).doesNotContain(PLANTED);
    }

    @Test
    void theHopJudgesExpiringWithTheStoredHorizonAndStatesIt() {
        var snapshot = withFirstRuleTimed(allDayEndingInDays(20));
        // Horizon 30: a rule ending in 20 days is expiring and the hop says which horizon it used.
        var wide = PathExpiredScheduleTest.hopMap(PathResultView.body(PathExpiredScheduleTest.run(snapshot, java.time.Duration.ofDays(30)), true));
        assertEquals(true, couldMatchR0(wide).get("expiring"));
        assertEquals(30, wide.get("rule_time_expiring_horizon_days"));
        // Horizon 3 and the default 14: the same rule is not expiring, and the stated horizon follows.
        var narrow = PathExpiredScheduleTest.hopMap(PathResultView.body(PathExpiredScheduleTest.run(snapshot, java.time.Duration.ofDays(3)), true));
        assertEquals(false, couldMatchR0(narrow).get("expiring"));
        assertEquals(3, narrow.get("rule_time_expiring_horizon_days"));
        var plain = PathExpiredScheduleTest.hopMap(PathResultView.body(PathExpiredScheduleTest.run(snapshot), true));
        assertEquals(false, couldMatchR0(plain).get("expiring"));
        assertEquals(14, plain.get("rule_time_expiring_horizon_days"));
        // A rule ending in 5 days is expiring at the default and not at 3 days.
        var five = withFirstRuleTimed(allDayEndingInDays(5));
        assertEquals(true, couldMatchR0(PathExpiredScheduleTest.hopMap(PathResultView.body(PathExpiredScheduleTest.run(five), true))).get("expiring"));
        assertEquals(false, couldMatchR0(PathExpiredScheduleTest.hopMap(PathResultView.body(
            PathExpiredScheduleTest.run(five, java.time.Duration.ofDays(3)), true))).get("expiring"));
    }

    @Test
    void aCouldMatchRuleWithAnUnknownZoneScheduleCarriesTheClosedZoneReason() {
        var hop = PathExpiredScheduleTest.hopMap(PathResultView.body(
                PathExpiredScheduleTest.run(withFirstRuleTimed(unknownZoneWindowAroundNoon())), true));
        var rule = couldMatchR0(hop);
        assertEquals("unknown", rule.get("time_status"));
        assertEquals("TIMEZONE_UNKNOWN", rule.get("time_status_reason"));
        @SuppressWarnings("unchecked")
        var schedule = ((List<Map<String, Object>>) rule.get("schedules")).get(0);
        assertEquals(false, schedule.get("timezoneKnown"));
        assertEquals("UNKNOWN", schedule.get("timezone"));
    }

    @Test
    void aRuleWithNoTimeLimitCarriesNoneOfTheTimeKeys() {
        var hop = PathExpiredScheduleTest.hopMap(PathResultView.body(
                PathExpiredScheduleTest.run(withFirstRuleTimed(allDayEndingInDays(3))), true));
        var decider = deciding(hop);
        if (decider != null) {
            assertTrue(java.util.Collections.disjoint(decider.keySet(), TIME_KEYS), "a permanent deciding rule gains nothing");
        }
        assertTrue(undecidable(hop).stream().filter(r -> !"r0".equals(r.get("rule_id")))
                .allMatch(r -> java.util.Collections.disjoint(r.keySet(), TIME_KEYS)));
        // A path with no limited rule at all: no rule of the hop carries a time key, and the instant is still the lookup's own.
        var plain = PathExpiredScheduleTest.hopMap(PathResultView.body(
                PathExpiredScheduleTest.run(PathExpiredScheduleTest.expiredRuleFirst(2)), true));
        assertEquals(AS_OF.toString(), plain.get("rule_time_as_of"));
    }

    @Test
    void aRuleProvenExpiredStaysOnlyInTheSkippedListAndTheVerdictIsUnchanged() {
        var result = PathExpiredScheduleTest.run(PathExpiredScheduleTest.expiredRuleFirst(48));
        var hop = PathExpiredScheduleTest.hopMap(PathResultView.body(result, true));
        assertEquals(1, hop.get("skipped_expired_total"));
        assertTrue(undecidable(hop).stream().noneMatch(r -> "r0".equals(r.get("rule_id"))));
        assertTrue(deciding(hop) == null || java.util.Collections.disjoint(deciding(hop).keySet(), TIME_KEYS));
        assertEquals(AS_OF.toString(), hop.get("rule_time_as_of"));
        assertEquals(PathExpiredScheduleTest.first(result).ownVerdict(), hop.get("own_verdict"));
        assertEquals(PathExpiredScheduleTest.first(result).reason(), hop.get("verdict_reason"));
    }

    @Test
    void theStateChangesNeitherTheVerdictNorTheReason() {
        var timed = PathExpiredScheduleTest.run(withFirstRuleTimed(allDayEndingInDays(3)));
        var unreadable = PathExpiredScheduleTest.run(withFirstRuleTimed(PolicySchedule.unknown()));
        assertEquals(PathExpiredScheduleTest.first(unreadable).verdict(), PathExpiredScheduleTest.first(timed).verdict());
        assertEquals(PathExpiredScheduleTest.first(unreadable).reason(), PathExpiredScheduleTest.first(timed).reason());
        var body = PathResultView.body(timed, true);
        assertEquals(timed.verdict(), body.get("verdict"));
        assertEquals(timed.reason(), body.get("verdict_reason"));
    }

    @Test
    void theAiviewViewCarriesTheSameKeysAndNeverAScheduleOrObjectName() {
        var body = PathResultView.body(PathExpiredScheduleTest.run(withFirstRuleTimed(allDayEndingInDays(3))), true);
        byte[] key = "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
        var advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
        var http = mock(HttpServletRequest.class);
        var request = mock(ServletServerHttpRequest.class);
        when(request.getServletRequest()).thenReturn(http);
        when(http.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        @SuppressWarnings("unchecked")
        var masked = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, request, null);
        var rawHop = PathExpiredScheduleTest.hopMap(body);
        var maskedHop = PathExpiredScheduleTest.hopMap(masked);
        var raw = couldMatchR0(rawHop);
        var shown = couldMatchR0(maskedHop);
        for (String k : TIME_KEYS) {
            assertEquals(raw.containsKey(k), shown.containsKey(k), k);
        }
        assertEquals(raw.get("time_status"), shown.get("time_status"));
        assertEquals(raw.get("expiring"), shown.get("expiring"));
        assertEquals(raw.get("schedules"), shown.get("schedules"), "closed words and dates pass unchanged");
        assertEquals(rawHop.get("rule_time_as_of"), maskedHop.get("rule_time_as_of"));
        assertThat(masked.toString()).doesNotContain(PLANTED);
        assertThat(body.toString()).doesNotContain(PLANTED);
    }
}
