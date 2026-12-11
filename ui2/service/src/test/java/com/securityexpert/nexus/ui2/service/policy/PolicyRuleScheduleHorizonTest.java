package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.FIXED;
import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.NOW;
import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.cell;
import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.endsIn;
import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.hits;
import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.lines;
import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.objects;
import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.rule;
import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.scheduleTail;
import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.text;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * One rule, one expiring horizon (backlog policy_schedule_objects__state_uses_expiring_horizon): the rule's own expiring chip, the
 * per-schedule line (expiring, days left, expiringHorizonDays) and the rules CSV days-left cell all read the operator's setting,
 * on the single rule view, on the rule table rows (default order and sorted) and in the file. The instant is the fixed clock's;
 * every date is relative to it. Synthetic names only.
 */
class PolicyRuleScheduleHorizonTest {
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    private PolicyQueryService query(int horizonDays) {
        var service = new PolicyQueryService(mock(TransactionBoundary.class), new ObjectMapper(), names, null, ips, Clock.fixed(FIXED, ZoneOffset.UTC));
        service.setExpiringHorizon(() -> Duration.ofDays(horizonDays));
        return service;
    }

    /** One rule whose only schedule ends in {@code days} days. */
    private static PolicySnapshot endingIn(int days) {
        var objects = objects();
        objects.put("t-end", new PolicyObject("t-end", "SCHEDULE-PLANT-END", "time", List.of(), List.of(), "RESOLVED",
            new PolicySchedule("one-time", null, endsIn(days), List.of(), "UTC", true)));
        var only = rule("h1", 1, "Rule PLANT horizon", true, cell("host-a"), "Accept", "", hits(1L, null), Map.of("time", List.of("t-end")));
        var other = rule("h2", 2, "Rule PLANT other", true, cell("host-a"), "Accept", "", hits(1L, null), Map.of("time", List.of("any")));
        var metadata = new Metadata("p1", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-ALPHA", NOW, "a1", List.of());
        return new PolicySnapshot(metadata, List.of(new Section("sec1", "SECTION-PLANT-ONE", "CP access layer", null, List.of(only, other))), objects);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> firstRuleOfPage(com.securityexpert.nexus.ui2.service.policy.PolicyResponse page) {
        var sections = (List<Map<String, Object>>) page.body().get("sections");
        return ((List<Map<String, Object>>) sections.get(0).get("rules")).get(0);
    }
    @SuppressWarnings("unchecked")
    private static Map<String, Object> stateOf(Map<String, Object> rule) {
        var states = (List<Map<String, Object>>) rule.get("scheduleStates");
        assertEquals(1, states.size());
        return states.get(0);
    }
    private static String daysLeftCell(String csvText) { return scheduleTail(lines(csvText).get(1)).get(0); }

    private static void assertAgrees(Map<String, Object> rule, boolean expiring, Long daysLeft, int horizonDays) {
        var state = stateOf(rule);
        assertEquals(expiring, rule.get("expiring"), "the rule's chip");
        assertEquals(expiring, state.get("expiring"), "the schedule line says what the chip says");
        assertEquals(daysLeft, state.get("daysLeft") instanceof Number n ? Long.valueOf(n.longValue()) : null);
        assertEquals((long) horizonDays, ((Number) state.get("expiringHorizonDays")).longValue(), "the line carries the setting, not 14");
        assertEquals((long) horizonDays, ((Number) rule.get("expiringHorizonDays")).longValue());
    }

    @Test void atHorizon30aScheduleEndingIn20DaysIsExpiringOnEverySurface() {
        var service = query(30);
        var snapshot = endingIn(20);
        assertAgrees(firstRuleOfPage(service.page(snapshot, 0, "", false, "", 90)), true, 20L, 30);
        assertAgrees(firstRuleOfPage(service.page(snapshot, 0, "", false, "", 90, "number", "asc")), true, 20L, 30);
        @SuppressWarnings("unchecked")
        var single = (Map<String, Object>) service.rule(snapshot, "h1", 90).orElseThrow().body().get("rule");
        assertAgrees(single, true, 20L, 30);
        assertEquals("20", daysLeftCell(text(service.rulesCsv(snapshot, "", false, "", 90, "", ""))), "the file's days-left cell is filled");
    }

    @Test void atHorizon7aScheduleEndingIn10DaysIsNotExpiringOnAnySurface() {
        var service = query(7);
        var snapshot = endingIn(10);
        assertAgrees(firstRuleOfPage(service.page(snapshot, 0, "", false, "", 90)), false, null, 7);
        @SuppressWarnings("unchecked")
        var single = (Map<String, Object>) service.rule(snapshot, "h1", 90).orElseThrow().body().get("rule");
        assertAgrees(single, false, null, 7);
        assertEquals("", daysLeftCell(text(service.rulesCsv(snapshot, "", false, "", 90, "", ""))));
    }

    @Test void atTheDefaultHorizon14aScheduleEndingIn10DaysStaysExpiring() {
        var service = query(14);
        var snapshot = endingIn(10);
        assertAgrees(firstRuleOfPage(service.page(snapshot, 0, "", false, "", 90)), true, 10L, 14);
        assertEquals("10", daysLeftCell(text(service.rulesCsv(snapshot, "", false, "", 90, "", ""))));
        // 20 days is outside 14: the pin that the default is still 14.
        var wide = endingIn(20);
        assertAgrees(firstRuleOfPage(service.page(wide, 0, "", false, "", 90)), false, null, 14);
    }

    @Test void thePageRowsTheSingleViewAndTheFileAgreeForTheSameRule() {
        for (int horizon : new int[] {7, 14, 30}) {
            var service = query(horizon);
            var snapshot = endingIn(20);
            var row = firstRuleOfPage(service.page(snapshot, 0, "", false, "", 90));
            @SuppressWarnings("unchecked")
            var single = (Map<String, Object>) service.rule(snapshot, "h1", 90).orElseThrow().body().get("rule");
            assertEquals(single.get("expiring"), row.get("expiring"), "horizon " + horizon);
            assertEquals(single.get("scheduleStates"), row.get("scheduleStates"), "horizon " + horizon);
            boolean expiring = Boolean.TRUE.equals(row.get("expiring"));
            assertEquals(horizon >= 20, expiring);
            assertEquals(expiring ? "20" : "", daysLeftCell(text(service.rulesCsv(snapshot, "", false, "", 90, "", ""))), "horizon " + horizon);
            assertFalse(expiring && !Boolean.TRUE.equals(stateOf(row).get("expiring")), "the chip never outruns the line");
            assertTrue(!expiring || stateOf(row).get("daysLeft") instanceof Number);
        }
    }
}
