package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The expiring horizon (default 14 days, setting 1 to 90) at every place the evaluation carries it: the rule metric, the
 * object state, the rule query, the hygiene findings and the answers. Instants are pinned; the horizon is a parameter, never
 * read inside the evaluation. "Expired" and the 26 hour margin of an unknown time zone never depend on it.
 */
class PolicyExpiringHorizonTest {
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static String ends(Duration fromNow) {
        return NOW.plus(fromNow).toString().replace("Z", "").substring(0, 16);   // yyyy-MM-ddTHH:mm, read as UTC
    }
    private static PolicySchedule until(Duration fromNow) {
        return new PolicySchedule("one-time", "2026-01-01T00:00", ends(fromNow), List.of(), "UTC", true);
    }
    private static PolicySchedule unknownZoneUntil(Duration fromNow) {
        return new PolicySchedule("one-time", null, ends(fromNow), List.of(), "UTC", false);
    }
    private static Map<String, PolicyObject> timeObjects() {
        var objects = PolicyHygieneTest.objects();
        Map<String, PolicySchedule> schedules = new java.util.LinkedHashMap<>();
        schedules.put("t3", until(Duration.ofDays(3)));
        schedules.put("t10", until(Duration.ofDays(10)));
        schedules.put("t40", until(Duration.ofDays(40)));
        schedules.put("t100", until(Duration.ofDays(100)));
        schedules.put("ended", until(Duration.ofDays(-2)));
        schedules.put("zone12h", unknownZoneUntil(Duration.ofHours(-12)));
        schedules.put("zone27h", unknownZoneUntil(Duration.ofHours(-27)));
        schedules.forEach((id, schedule) -> objects.put(id, new PolicyObject(id, "OBJ-TIME-" + id, "schedule", List.of(), List.of(), "RESOLVED", schedule)));
        return objects;
    }
    private static Rule ruleOn(String scheduleId) {
        return PolicyHygieneTest.edit(PolicyHygieneTest.rule("r-" + scheduleId, "host", "port", "allow", true), PolicyHygieneTest.cell("host"),
                Map.of("schedule", List.of(scheduleId)));
    }
    private static final List<String> IDS = List.of("t3", "t10", "t40", "t100", "ended", "zone12h", "zone27h");
    private static PolicySnapshot snapshot() {
        return PolicyHygieneTest.snapshot(IDS.stream().map(PolicyExpiringHorizonTest::ruleOn).toList(), timeObjects());
    }
    private static boolean expiring(String id, Duration horizon) {
        return PolicyRuleMetrics.time(ruleOn(id), timeObjects(), NOW, "PAN", horizon).expiring();
    }

    @Test void theRuleMetricFollowsTheHorizonWhileEndedStaysEnded() {
        Map<String, boolean[]> expected = Map.of("t3", new boolean[] {false, true, true}, "t10", new boolean[] {false, true, true},
                "t40", new boolean[] {false, false, true}, "t100", new boolean[] {false, false, false},
                "ended", new boolean[] {false, false, false}, "zone12h", new boolean[] {false, false, false},
                "zone27h", new boolean[] {false, false, false});
        int[] horizons = {1, 14, 90};
        for (String id : IDS) for (int i = 0; i < horizons.length; i++)
            assertEquals(expected.get(id)[i], expiring(id, Duration.ofDays(horizons[i])), id + " at " + horizons[i] + " days");
        for (int days : horizons) {
            var horizon = Duration.ofDays(days);
            assertEquals("expired", PolicyRuleMetrics.time(ruleOn("ended"), timeObjects(), NOW, "PAN", horizon).status());
            assertEquals("expired", PolicyRuleMetrics.time(ruleOn("zone27h"), timeObjects(), NOW, "PAN", horizon).status());
            assertEquals("unknown", PolicyRuleMetrics.time(ruleOn("zone12h"), timeObjects(), NOW, "PAN", horizon).status(),
                    "inside the 26 h margin an unknown zone is never expired");
        }
        // The old signature is the 14-day form.
        assertEquals(expiring("t10", Duration.ofDays(14)), PolicyRuleMetrics.time(ruleOn("t10"), timeObjects(), NOW, "PAN").expiring());
        assertEquals(expiring("t40", Duration.ofDays(14)), PolicyRuleMetrics.time(ruleOn("t40"), timeObjects(), NOW, "PAN").expiring());
    }

    @Test void theObjectStateFlagsAndDaysLeftFollowTheHorizon() {
        var tenDays = until(Duration.ofDays(10));
        var short1 = PolicyScheduleState.of(tenDays, NOW, Duration.ofDays(1));
        assertEquals(false, short1.get("expiring")); assertNull(short1.get("daysLeft")); assertEquals("active", short1.get("status"));
        var def = PolicyScheduleState.of(tenDays, NOW);
        assertEquals(true, def.get("expiring")); assertEquals(10L, def.get("daysLeft"));
        assertEquals(def, PolicyScheduleState.of(tenDays, NOW, Duration.ofDays(14)));
        var wide = PolicyScheduleState.of(until(Duration.ofDays(40)), NOW, Duration.ofDays(90));
        assertEquals(true, wide.get("expiring")); assertEquals(40L, wide.get("daysLeft"));
        for (int days : new int[] {1, 14, 90}) {
            var ended = PolicyScheduleState.of(until(Duration.ofDays(-2)), NOW, Duration.ofDays(days));
            assertEquals("expired", ended.get("status")); assertEquals(false, ended.get("expiring")); assertNull(ended.get("daysLeft"));
            assertEquals("expired", PolicyScheduleState.of(unknownZoneUntil(Duration.ofHours(-27)), NOW, Duration.ofDays(days)).get("status"));
        }
        assertTrue(PolicyScheduleState.matches("expiring", PolicyScheduleState.of(tenDays, NOW, Duration.ofDays(90))));
        assertFalse(PolicyScheduleState.matches("expiring", PolicyScheduleState.of(tenDays, NOW, Duration.ofDays(1))));
    }

    @Test void theRuleQueryExpiringFieldUsesTheHorizonItWasCompiledWith() {
        var rules = IDS.stream().map(PolicyExpiringHorizonTest::ruleOn).toList();
        for (var row : List.of(Map.entry(1, List.<String>of()), Map.entry(14, List.of("r-t3", "r-t10")), Map.entry(90, List.of("r-t3", "r-t10", "r-t40")))) {
            var predicate = PolicyRuleQuery.compile("expiring = true", timeObjects(), NOW, "PAN", Duration.ofDays(row.getKey()));
            assertEquals(row.getValue(), rules.stream().filter(predicate).map(Rule::id).toList(), row.getKey() + " days");
        }
        var legacy = PolicyRuleQuery.compile("expiring = true", timeObjects(), NOW, "PAN");
        assertEquals(List.of("r-t3", "r-t10"), rules.stream().filter(legacy).map(Rule::id).toList());
    }

    @Test void theHygieneFindingNamesTheHorizonItUsed() {
        for (int days : new int[] {1, 14, 90}) {
            var result = PolicyHygiene.analyze(snapshot(), 90, NOW, 250000, snapshot().objects(), ZoneUniverse.UNKNOWN, Duration.ofDays(days));
            assertEquals(days, result.expiringHorizonDays());
            long expiringRules = result.rules().values().stream().filter(PolicyHygiene.Assessment::expiring).count();
            assertEquals(IDS.stream().filter(id -> expiring(id, Duration.ofDays(days))).count(), expiringRules, days + " days");
            String sentence = "Stored schedule expires within " + days + (days == 1 ? " day." : " days.");
            assertEquals(sentence, PolicyHygiene.expiringEvidence(days));
            assertTrue(PolicyHygiene.EVIDENCE.contains(sentence), "the privacy passthrough list carries every allowed sentence");
            for (var assessment : result.rules().values()) {
                boolean hasSentence = assessment.findings().stream().anyMatch(f -> f.evidence().equals(sentence));
                assertEquals(assessment.expiring(), hasSentence);
                assertEquals("expired".equals(assessment.timeStatus()),
                        assessment.findings().stream().anyMatch(f -> f.evidence().equals("Stored schedule has expired.")));
            }
        }
        assertFalse(PolicyHygiene.EVIDENCE.contains("Stored schedule expires within 91 days."));
        assertFalse(PolicyHygiene.EVIDENCE.contains("Stored schedule expires within 0 days."));
    }

    private static PolicyQueryService service(AtomicReference<java.util.function.Supplier<Duration>> supplier) {
        var service = new PolicyQueryService(mock(TransactionBoundary.class), MAPPER, new TopologyNamePseudonymizer(new byte[32]), null,
                new SubnetPreservingIpMasker(new byte[32]), java.time.Clock.fixed(NOW, java.time.ZoneOffset.UTC));
        if (supplier != null) service.setExpiringHorizon(() -> supplier.get().get());
        return service;
    }
    private static int count(Map<String, Object> hygieneBody, String cls) {
        return ((Number) ((Map<?, ?>) hygieneBody.get("counts")).get(cls)).intValue();
    }

    @Test void theAnswersCarryTheHorizonUsedAndAChangedSettingIsNeverServedFromTheCache() {
        var supplier = new AtomicReference<java.util.function.Supplier<Duration>>(() -> Duration.ofDays(14));
        var service = service(supplier);
        var snapshot = snapshot();
        var body14 = service.hygiene(snapshot, 0, "", "", 90).body();
        assertEquals(14, body14.get("expiringHorizonDays"));
        // t3 and t10 expiring + ended + zone27h expired = 4 rules carry an "expired" class finding.
        assertEquals(4, count(body14, "expired"));
        supplier.set(() -> Duration.ofDays(90));
        var body90 = service.hygiene(snapshot, 0, "", "", 90).body();
        assertEquals(90, body90.get("expiringHorizonDays"));
        assertEquals(5, count(body90, "expired"), "t40 now expires within the horizon, inside the 30 s analysis cache window");
        supplier.set(() -> Duration.ofDays(1));
        var body1 = service.hygiene(snapshot, 0, "", "", 90).body();
        assertEquals(1, body1.get("expiringHorizonDays"));
        assertEquals(2, count(body1, "expired"), "only the two ended rules remain");
        var page = service.page(snapshot, 0, "expiring = true", false, "", 90).body();
        assertEquals(1, page.get("expiringHorizonDays")); assertEquals(0, page.get("total"));
        supplier.set(() -> Duration.ofDays(90));
        assertEquals(3, service.page(snapshot, 0, "expiring = true", false, "", 90).body().get("total"));
        var rule = service.rule(snapshot, "r-t40", 90).orElseThrow().body();
        assertEquals(90, rule.get("expiringHorizonDays"));
        assertEquals(true, ((Map<?, ?>) rule.get("rule")).get("expiring"));
    }

    @Test void anUnwiredAFailingOrImplausibleSettingIsFourteenDaysAndNeverFailsARead() {
        var snapshot = snapshot();
        assertEquals(14, service(null).hygiene(snapshot, 0, "", "", 90).body().get("expiringHorizonDays"));
        java.util.function.Supplier<Duration> failing = () -> { throw new IllegalStateException("read failed"); };
        assertEquals(14, service(new AtomicReference<>(failing)).hygiene(snapshot, 0, "", "", 90).body().get("expiringHorizonDays"));
        for (Duration bad : new Duration[] {Duration.ZERO, Duration.ofDays(-3), Duration.ofDays(91), Duration.ofHours(30), Duration.ofDays(400)}) {
            assertEquals(14, service(new AtomicReference<>(() -> bad)).hygiene(snapshot, 0, "", "", 90).body().get("expiringHorizonDays"), bad.toString());
        }
        assertEquals(14, service(new AtomicReference<>(() -> null)).hygiene(snapshot, 0, "", "", 90).body().get("expiringHorizonDays"));
    }

    @Test void theFleetReportCountsExpiringSoonWithTheHorizonAndNamesIt() {
        var supplier = new AtomicReference<java.util.function.Supplier<Duration>>(() -> Duration.ofDays(14));
        var service = service(supplier);
        var snapshot = snapshot();
        var fixed = service.hygieneReport(snapshot, 90);
        assertEquals(14, fixed.expiringHorizonDays());
        assertEquals(NOW, fixed.asOf());
        assertEquals(2, fixed.expiredEnded()); assertEquals(2, fixed.expiringSoon());
        supplier.set(() -> Duration.ofDays(60));
        var wider = service.hygieneReport(snapshot, 90);
        assertEquals(60, wider.expiringHorizonDays());
        assertEquals(2, wider.expiredEnded(), "the ended count does not depend on the horizon");
        assertEquals(3, wider.expiringSoon());
        assertEquals(60, service.expiringHorizonDays());
    }
}
