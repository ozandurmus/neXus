package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpObjects;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpSnapshot;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cell;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.edit;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights I9: the sub-kind of a schedule finding follows the stored expiring horizon (1 to 90 days, default 14). A rule
 * that only ends inside the horizon is {@code EXPIRING_14D} (the frozen wire name of "ends within the configured horizon"),
 * never {@code EXPIRED}. The evaluation instant is passed in; nothing here reads a clock. Synthetic fixtures only.
 */
class PolicyInsightsExpiringHorizonTest {
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static String ends(Duration fromNow) {
        return NOW.plus(fromNow).toString().replace("Z", "").substring(0, 16);   // yyyy-MM-ddTHH:mm, read as UTC
    }
    private static PolicyObject time(String id, PolicySchedule schedule) {
        return new PolicyObject(id, "OBJ-TIME-" + id, "time", List.of(), List.of(), "RESOLVED", schedule);
    }
    private static PolicySchedule until(Duration fromNow) {
        return new PolicySchedule("one-time", "2026-01-01T00:00", ends(fromNow), List.of(), "UTC", true);
    }

    /** A ended 3 days ago, B ends in 20 days, C has an incomplete schedule, D ends in 60 days. */
    private static PolicySnapshot snapshot() {
        Map<String, PolicyObject> objects = new HashMap<>(cpObjects());
        objects.put("t-a", time("t-a", until(Duration.ofDays(-3))));
        objects.put("t-b", time("t-b", until(Duration.ofDays(20))));
        objects.put("t-c", time("t-c", PolicySchedule.unknown()));
        objects.put("t-d", time("t-d", until(Duration.ofDays(60))));
        Rule a = edit(cp("r-a", 1, "Accept", "host", "any"), cell("host"), Map.of("time", List.of("t-a")));
        Rule b = edit(cp("r-b", 2, "Drop", "net", "any"), cell("net"), Map.of("time", List.of("t-b")));
        Rule c = edit(cp("r-c", 3, "Accept", "any", "any"), cell("any"), Map.of("time", List.of("t-c")));
        Rule d = edit(cp("r-d", 4, "Drop", "host", "any"), cell("host"), Map.of("time", List.of("t-d")));
        var base = cpSnapshot(new Section("sec-time", "SEC-ALPHA-01", "CP access layer", null, List.of(a, b, c, d)));
        return new PolicySnapshot(base.metadata(), base.sections(), objects);
    }

    private static PolicyInsights.Report report(int horizonDays) {
        var snapshot = snapshot();
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, 250000, snapshot.objects(), ZoneUniverse.UNKNOWN, Duration.ofDays(horizonDays));
        assertEquals(horizonDays, hygiene.expiringHorizonDays());
        return PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90);
    }
    private static Map<String, PolicyInsights.Insight> i9ByRule(PolicyInsights.Report report) {
        Map<String, PolicyInsights.Insight> byRule = new LinkedHashMap<>();
        for (var i : report.insights()) if ("I9".equals(i.type())) byRule.put(i.rules().get(0).ruleId(), i);
        return byRule;
    }
    private static String subKind(PolicyInsights.Insight insight) { return (String) insight.counter().get("scheduleSubKind"); }

    @Test void atHorizon30aRuleEndingIn20DaysIsExpiringAndNeverExpired() {
        var report = report(30);
        var rows = i9ByRule(report);
        assertEquals(PolicyInsights.EXPIRING_14D, subKind(rows.get("r-b")));
        assertEquals(30, rows.get("r-b").counter().get("expiringHorizonDays"));
        assertEquals(List.of("Stored schedule expires within 30 days."), rows.get("r-b").evidence());
        assertEquals(PolicyInsights.EXPIRED, subKind(rows.get("r-a")));
        assertNull(rows.get("r-a").counter().get("expiringHorizonDays"));
        assertEquals(PolicyInsights.SCHEDULE_UNKNOWN, subKind(rows.get("r-c")));
        assertNull(rows.get("r-c").counter().get("expiringHorizonDays"));
        assertFalse(rows.containsKey("r-d"), "ends in 60 days: outside a 30 day horizon");
        assertEquals(Map.of(PolicyInsights.EXPIRED, 1, PolicyInsights.EXPIRING_14D, 1, PolicyInsights.SCHEDULE_UNKNOWN, 1), report.byScheduleSubKind());
    }

    @Test void atTheDefaultHorizonARuleEndingIn20DaysIsNotAnI9RowAtAll() {
        var report = report(14);
        var rows = i9ByRule(report);
        assertFalse(rows.containsKey("r-b"));
        assertFalse(rows.containsKey("r-d"));
        assertEquals(PolicyInsights.EXPIRED, subKind(rows.get("r-a")));
        assertEquals(PolicyInsights.SCHEDULE_UNKNOWN, subKind(rows.get("r-c")));
        assertEquals(Map.of(PolicyInsights.EXPIRED, 1, PolicyInsights.EXPIRING_14D, 0, PolicyInsights.SCHEDULE_UNKNOWN, 1), report.byScheduleSubKind());
    }

    @Test void atHorizon1noRuleThatMerelyEndsLaterIsAnI9Row() {
        var report = report(1);
        var rows = i9ByRule(report);
        assertEquals(List.of("r-a", "r-c"), List.copyOf(rows.keySet()));
        assertEquals(Map.of(PolicyInsights.EXPIRED, 1, PolicyInsights.EXPIRING_14D, 0, PolicyInsights.SCHEDULE_UNKNOWN, 1), report.byScheduleSubKind());
    }

    @Test void theSixtyDayRuleAppearsOnlyFromAHorizonOfSixtyDays() {
        for (int days : new int[] {1, 14, 30, 59}) assertFalse(i9ByRule(report(days)).containsKey("r-d"), "horizon " + days);
        for (int days : new int[] {60, 90}) {
            var report = report(days);
            var rows = i9ByRule(report);
            assertEquals(PolicyInsights.EXPIRING_14D, subKind(rows.get("r-d")), "horizon " + days);
            assertEquals(days, rows.get("r-d").counter().get("expiringHorizonDays"));
            assertEquals(PolicyInsights.EXPIRING_14D, subKind(rows.get("r-b")));
            assertEquals(2, report.byScheduleSubKind().get(PolicyInsights.EXPIRING_14D));
            assertEquals(1, report.byScheduleSubKind().get(PolicyInsights.EXPIRED));
        }
    }

    @Test void theHorizonSurvivesAIViewMaskingAsAPlainNumber() {
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        var report = report(30);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("insights", report.insights().stream().filter(i -> "I9".equals(i.type())).map(i -> MAPPER.convertValue(i, Map.class)).toList());
        body.put("expiringHorizonDays", 30);
        JsonNode masked = MAPPER.valueToTree(PolicyPrivacy.mask(MAPPER.convertValue(body, Map.class), "", names, ips));
        assertEquals(30, masked.path("expiringHorizonDays").asInt());
        boolean seen = false;
        for (JsonNode row : masked.path("insights")) {
            if ("EXPIRING_14D".equals(row.path("counter").path("scheduleSubKind").asText())) {
                seen = true;
                assertTrue(row.path("counter").path("expiringHorizonDays").isInt());
                assertEquals(30, row.path("counter").path("expiringHorizonDays").asInt());
            } else {
                assertTrue(row.path("counter").path("expiringHorizonDays").isNull());
            }
        }
        assertTrue(seen);
    }

    @Test void isExpiringEvidenceAcceptsExactlyTheSentencesOfOneToNinety() {
        for (int d = PolicyHygiene.MIN_EXPIRING_DAYS; d <= PolicyHygiene.MAX_EXPIRING_DAYS; d++) {
            assertTrue(PolicyHygiene.isExpiringEvidence("Stored schedule expires within " + d + (d == 1 ? " day." : " days.")), "days " + d);
        }
        assertEquals("Stored schedule expires within 1 day.", PolicyHygiene.expiringEvidence(1));
        assertFalse(PolicyHygiene.isExpiringEvidence("Stored schedule expires within 1 days."));
        assertFalse(PolicyHygiene.isExpiringEvidence("Stored schedule expires within 2 day."));
        assertFalse(PolicyHygiene.isExpiringEvidence("Stored schedule expires within 0 days."));
        assertFalse(PolicyHygiene.isExpiringEvidence("Stored schedule expires within 91 days."));
        assertFalse(PolicyHygiene.isExpiringEvidence("Stored schedule expires within 014 days."));
        assertFalse(PolicyHygiene.isExpiringEvidence("Stored schedule has expired."));
        assertFalse(PolicyHygiene.isExpiringEvidence("Schedule evidence is incomplete."));
        assertFalse(PolicyHygiene.isExpiringEvidence(""));
        assertFalse(PolicyHygiene.isExpiringEvidence(null));
    }
}
