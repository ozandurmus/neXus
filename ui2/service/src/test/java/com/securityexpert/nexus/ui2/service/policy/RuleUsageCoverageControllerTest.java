package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.RouCoverageService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The read route of the rule-day coverage (step L6): per day the closed word, the missing-gateway count and the basis, then the
 * covered-day count and the calendar span. The answer has the same closed fields for every caller and aiview sees no gateway
 * value, device id or digest because the route never carries one.
 */
class RuleUsageCoverageControllerTest {
    private static final String POLICY = "policy-1";
    private static final String RULE = "rule-key-1";
    private static final String RAW_GATEWAY = "synthetic-gw-payments-01";

    private final RouCoverageService coverage = mock(RouCoverageService.class);
    private final PolicyQueryService policies = mock(PolicyQueryService.class);
    private final RuleUsageCoverageController controller = new RuleUsageCoverageController(coverage, policies);

    private void fixture() {
        when(policies.exists(POLICY)).thenReturn(true);
        List<CoverageRow> rows = List.of(
            new CoverageRow(RULE, LocalDate.parse("2026-11-28"), CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE),
            new CoverageRow(RULE, LocalDate.parse("2026-11-29"), CoverageWord.PARTIAL_GATEWAYS, 2, SnapshotBasis.SNAPSHOT_IN_FORCE),
            new CoverageRow(RULE, LocalDate.parse("2026-11-30"), CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_NEAREST));
        when(coverage.days(POLICY, RULE, null)).thenReturn(rows);
        when(coverage.coveredDays(POLICY, RULE, null)).thenReturn(new RouCoverageService.CoveredDays(2, 3,
            LocalDate.parse("2026-11-28"), LocalDate.parse("2026-11-30")));
    }

    private static PrivacyMaskingResponseBodyAdvice advice() {
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "rou", "mask", "key").getBytes(StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        return new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
    }

    @Test
    @SuppressWarnings("unchecked")
    void answersTheDaysTheCoveredDayCountAndTheCalendarSpan() {
        fixture();
        var response = controller.ruleUsageCoverage(POLICY, RULE, null);
        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        Map<String, Object> body = response.getBody();
        assertEquals(2, body.get("coveredDays"));
        assertEquals(3, body.get("calendarSpanDays"));
        assertEquals("2026-11-28", body.get("firstDay"));
        assertEquals("2026-11-30", body.get("lastDay"));
        assertEquals(List.of("COVERED"), body.get("countedWords"), "the count says what it counts");
        assertEquals(0, body.get("daysNotShown"));
        List<Map<String, Object>> days = (List<Map<String, Object>>) body.get("days");
        assertEquals(3, days.size());
        assertEquals(Map.of("day", "2026-11-29", "word", "PARTIAL_GATEWAYS", "missingGateways", 2, "basis", "SNAPSHOT_IN_FORCE"), days.get(1));
        assertEquals(Set.of("ruleKey", "days", "daysNotShown", "countedWords", "coveredDays", "calendarSpanDays", "firstDay", "lastDay"), body.keySet());
    }

    @Test
    @SuppressWarnings("unchecked")
    void aiviewGetsTheSameClosedFieldsAndWordsAndNoGatewayValueOrDigest() {
        fixture();
        Map<String, Object> raw = controller.ruleUsageCoverage(POLICY, RULE, null).getBody();
        Map<String, Object> masked = (Map<String, Object>) advice().maskObject(raw, null);
        assertEquals(raw.keySet(), masked.keySet(), "aiview gets the same closed fields");
        assertEquals(raw.get("days"), masked.get("days"), "words, dates and counts pass unchanged");
        assertEquals(raw.get("coveredDays"), masked.get("coveredDays"));
        assertEquals(raw.get("ruleKey"), masked.get("ruleKey"));
        String text = masked.toString();
        assertFalse(text.contains(RAW_GATEWAY));
        assertFalse(text.matches("(?s).*[0-9a-f]{64}.*"), "no digest");
        for (Object day : (List<Object>) masked.get("days")) {
            assertEquals(Set.of("day", "word", "missingGateways", "basis"), ((Map<String, Object>) day).keySet());
        }
    }

    @Test
    void anUnknownPolicyIsNotFoundAndBadInputIsRefusedWithoutEchoingIt() {
        when(policies.exists("missing")).thenReturn(false);
        assertEquals(HttpStatus.NOT_FOUND, controller.ruleUsageCoverage("missing", RULE, null).getStatusCode());
        var bad = controller.ruleUsageCoverage(POLICY, "x\u0007y", null);
        assertEquals(HttpStatus.BAD_REQUEST, bad.getStatusCode());
        assertEquals(Map.of("error", "BAD_REQUEST"), bad.getBody());
        assertEquals(HttpStatus.BAD_REQUEST, controller.ruleUsageCoverage(POLICY, " ", null).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.ruleUsageCoverage(POLICY, "r".repeat(201), null).getStatusCode());
        var badSince = controller.ruleUsageCoverage(POLICY, RULE, "<script>");
        assertEquals(HttpStatus.BAD_REQUEST, badSince.getStatusCode());
        assertFalse(badSince.getBody().toString().contains("script"), "the input is not echoed");
    }

    @Test
    void sinceNarrowsTheWindowAndALongHistoryIsCappedWithTheRemainderCounted() {
        when(policies.exists(POLICY)).thenReturn(true);
        LocalDate first = LocalDate.parse("2020-01-01");
        List<CoverageRow> many = new java.util.ArrayList<>();
        for (int i = 0; i < RuleUsageCoverageController.MAX_DAYS + 5; i++) {
            many.add(new CoverageRow(RULE, first.plusDays(i), CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
        }
        when(coverage.days(POLICY, RULE, LocalDate.parse("2019-01-01"))).thenReturn(many);
        when(coverage.coveredDays(POLICY, RULE, LocalDate.parse("2019-01-01"))).thenReturn(new RouCoverageService.CoveredDays(many.size(), many.size(), first, first.plusDays(many.size() - 1)));
        var body = controller.ruleUsageCoverage(POLICY, RULE, "2019-01-01").getBody();
        assertEquals(RuleUsageCoverageController.MAX_DAYS, ((List<?>) body.get("days")).size());
        assertEquals(5, body.get("daysNotShown"), "+5 more days are counted but not listed");
        assertEquals(many.size(), body.get("coveredDays"), "the count covers every day, not only the listed ones");
        assertNotNull(body.get("firstDay"));
        assertTrue(((Map<?, ?>) ((List<?>) body.get("days")).get(0)).get("day").equals(first.plusDays(5).toString()), "the most recent days are listed");
    }
}
