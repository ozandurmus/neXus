package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMemberWiringTest.KEY_R1;
import static com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMemberWiringTest.SNAPSHOT;
import static com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMemberWiringTest.at;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMemberWiringTest.Fake;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * I13 window and calendar facts (amendment section 12, row I13; section 6.8; Policy Insights design 3.3): the counter carries the
 * calendar facts of the counted window, left out where the window is unknown, and the coverage gaps as closed-word counts. The
 * clock is injected; every date is built from a fixed day, never from the real today.
 */
class PolicyInsightsUnusedMemberWindowFactsTest {
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    /** A rule covered for {@code covered} days up to the day before {@code today}, its member last seen the day before the window. */
    static Fake ledgerAt(LocalDate today, int covered) {
        var ledger = new Fake();
        LocalDate since = today.minusDays(200);
        ledger.usage.add(new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow(KEY_R1, Dimension.RULE, "", at(since), at(today.minusDays(1)), 40, 150, since, null, false));
        ledger.usage.add(PolicyInsightsUnusedMemberWiringTest.member(KEY_R1, Dimension.SOURCE, "obj-echo-07", today.minusDays(covered + 1), since));
        for (int i = 0; i < covered; i++) ledger.coverage.add(new CoverageRow(KEY_R1, today.minusDays(1 + i), CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
        return ledger;
    }

    PolicyQueryService serviceAt(LocalDate today, Fake fake) {
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);
        query.useLedger(PolicyInsightsUnusedMemberWiringTest.repositoryOf(fake), PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, Clock.fixed(at(today), ZoneOffset.UTC));
        return query;
    }

    JsonNode counterAt(LocalDate today, Fake fake) {
        var body = mapper.valueToTree(serviceAt(today, fake).insights(SNAPSHOT, 0, "I13", "", 90).body());
        assertEquals(1, body.path("total").asInt());
        return body.path("insights").get(0).path("counter");
    }

    @Test void aWindowWithMonthEndsAndNoYearEndCarriesItsFacts() {
        LocalDate today = LocalDate.parse("2026-11-30");
        var counter = counterAt(today, ledgerAt(today, 90));
        var expected = RouCalendarFacts.of(today.minusDays(91), today.minusDays(1)).orElseThrow();
        assertEquals(mapper.valueToTree(expected.toMap()), counter.path("calendarFacts"));
        assertTrue(counter.path("calendarFacts").path("monthEnd").asBoolean());
        assertTrue(counter.path("calendarFacts").path("quarterEnd").asBoolean());
        assertFalse(counter.path("calendarFacts").path("yearEnd").asBoolean());
        assertEquals(91, counter.path("calendarFacts").path("spanDays").asInt());
        assertEquals("2026-08-31T00:00:00Z", counter.path("rangeStart").asText(), "the existing keys are unchanged");
        assertEquals("2026-11-29T00:00:00Z", counter.path("rangeEnd").asText());
    }

    @Test void aWindowWithAMonthQuarterAndYearEndCarriesAllThree() {
        LocalDate today = LocalDate.parse("2027-02-15");
        var counter = counterAt(today, ledgerAt(today, 90));
        var expected = RouCalendarFacts.of(today.minusDays(91), today.minusDays(1)).orElseThrow();
        assertEquals(mapper.valueToTree(expected.toMap()), counter.path("calendarFacts"));
        assertTrue(counter.path("calendarFacts").path("monthEnd").asBoolean());
        assertTrue(counter.path("calendarFacts").path("quarterEnd").asBoolean());
        assertTrue(counter.path("calendarFacts").path("yearEnd").asBoolean());
    }

    /** An I13 finding the ledger sent without a window, run through the real insight builder. */
    private PolicyInsights.Insight insightOf(PolicyInsightsUnusedMember.Finding finding) {
        var hygiene = PolicyHygiene.analyze(SNAPSHOT, 90, NOW, 250000);
        var union = PolicyUnionCover.analyze(SNAPSHOT, hygiene);
        var partial = PolicyPartialShadow.analyze(SNAPSHOT, hygiene, union);
        var members = new PolicyInsightsUnusedMemberFacts.Result(List.of(new PolicyInsightsUnusedMemberFacts.Item("r1", Dimension.SOURCE, finding)), false);
        var report = PolicyInsights.analyze(SNAPSHOT, hygiene, null, Map.of(), 90, union, partial, PolicyMerge.analyze(SNAPSHOT), PolicyReorder.analyze(SNAPSHOT, partial), members, null);
        return report.insights().stream().filter(i -> "I13".equals(i.type())).findFirst().orElseThrow();
    }

    private static PolicyInsightsUnusedMember.Finding finding(LocalDate from, LocalDate to) {
        return new PolicyInsightsUnusedMember.Finding("I13", "SUPPORTED", KEY_R1, "obj-echo-07", 90, 90, from, to,
            Map.of("PARTIAL_GATEWAYS", 4, "RULE_CHANGED", 1), PolicyInsightsUnusedMember.EVIDENCE, PolicyInsightsUnusedMember.PROPOSAL);
    }

    @Test void aFindingWithNoWindowCarriesNoCalendarFacts() {
        for (var finding : List.of(finding(null, null), finding(LocalDate.parse("2026-09-01"), null), finding(null, LocalDate.parse("2026-11-30")),
                finding(LocalDate.parse("2026-11-30"), LocalDate.parse("2026-09-01")))) {
            var counter = insightOf(finding).counter();
            assertFalse(counter.containsKey("calendarFacts"), "an unknown window is never worded as 'no month end'");
            assertEquals(90, counter.get("notSeenCoveredDays"));
        }
    }

    @Test void theCoverageGapsReachTheCounterAsClosedWordCounts() {
        var counter = insightOf(finding(LocalDate.parse("2026-09-01"), LocalDate.parse("2026-11-30"))).counter();
        assertEquals(Map.of("PARTIAL_GATEWAYS", 4, "RULE_CHANGED", 1), counter.get("coverageGaps"));
        assertTrue(counter.containsKey("calendarFacts"));
    }

    @Test void theAiViewProjectionKeepsTheNewKeysAndExposesNoFreeText() {
        var insight = insightOf(finding(LocalDate.parse("2026-09-01"), LocalDate.parse("2026-11-30")));
        Map<String, Object> counter = new java.util.LinkedHashMap<>(insight.counter());
        // Hostile content under the two keys: only the closed words, the three booleans and the span survive.
        counter.put("coverageGaps", Map.of("PARTIAL_GATEWAYS", 4, "fw-real-host-name", 2, "NOT_LOGGED", "free text"));
        Map<String, Object> facts = new java.util.LinkedHashMap<>(RouCalendarFacts.of(LocalDate.parse("2026-09-01"), LocalDate.parse("2026-11-30")).orElseThrow().toMap());
        facts.put("note", "free text");
        counter.put("calendarFacts", facts);
        var masked = mapper.valueToTree(PolicyPrivacy.mask(Map.of("insights", List.of(Map.of("insightType", "I13", "counter", counter))), "", names, ips))
            .path("insights").get(0).path("counter");
        assertEquals(4, masked.path("coverageGaps").path("PARTIAL_GATEWAYS").asInt());
        assertFalse(masked.path("coverageGaps").has("fw-real-host-name"));
        assertEquals(0, masked.path("coverageGaps").path("NOT_LOGGED").asInt());
        assertEquals(mapper.valueToTree(RouCalendarFacts.of(LocalDate.parse("2026-09-01"), LocalDate.parse("2026-11-30")).orElseThrow().toMap()), masked.path("calendarFacts"));
        assertFalse(masked.toString().contains("free text"));
        assertEquals(90, masked.path("notSeenCoveredDays").asInt());
    }
}
