package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.RouRuleLedgerView;
import com.securityexpert.nexus.ui2.service.policy.RouRuleLedgerView.RuleLedger;
import com.securityexpert.nexus.ui2.service.policy.RouRuleLedgerView.State;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The read route behind the rule table's "Seen in logs" column (amendment section 13): at most 200 snapshot rule ids per call,
 * a closed field set of dates, counts and words, and the same fields for aiview. Synthetic data only.
 */
class RuleUsageLedgerRulesControllerTest {
    private static final String POLICY = "policy-1";
    private static final String RAW_GATEWAY = "synthetic-gw-payments-01";

    private final RouRuleLedgerView view = mock(RouRuleLedgerView.class);
    private final PolicyQueryService policies = mock(PolicyQueryService.class);
    private final RuleUsageLedgerRulesController controller = new RuleUsageLedgerRulesController(view, policies);

    private static RuleLedger seen(String id) {
        return new RuleLedger(id, State.SEEN, null, Instant.parse("2026-11-29T17:30:00Z"), Instant.parse("2026-11-28T09:00:00Z"), 42, 2, 2, 3,
            CoverageWord.PARTIAL_GATEWAYS, LocalDate.parse("2026-11-30"), 2, false, false);
    }

    private void fixture() {
        when(policies.exists(POLICY)).thenReturn(true);
        when(view.rules(POLICY, List.of("rule-1", "rule-2"))).thenReturn(List.of(seen("rule-1"),
            new RuleLedger("rule-2", State.NO_LEDGER_DAYS, null, null, null, 0, 0, 0, 0, null, null, 0, false, false)));
    }

    private static PrivacyMaskingResponseBodyAdvice advice() {
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "rou", "mask", "key").getBytes(StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        return new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
    }

    @Test
    @SuppressWarnings("unchecked")
    void answersOneClosedEntryPerRuleInRequestOrder() {
        fixture();
        var response = controller.rules(POLICY, List.of("rule-1", "rule-2"));
        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        Map<String, Object> body = response.getBody();
        assertEquals(Set.of("rules", "countedWords"), body.keySet());
        assertEquals(List.of("COVERED"), body.get("countedWords"), "the covered-day count says what it counts");
        List<Map<String, Object>> rules = (List<Map<String, Object>>) body.get("rules");
        assertEquals(2, rules.size());
        assertEquals("rule-1", rules.get(0).get("ruleId"));
        assertEquals("SEEN", rules.get(0).get("state"));
        assertEquals("2026-11-29T17:30:00Z", rules.get(0).get("lastSeen"));
        assertEquals(2, rules.get(0).get("coveredDays"));
        assertEquals("PARTIAL_GATEWAYS", rules.get(0).get("latestCoverageWord"));
        assertEquals("NO_LEDGER_DAYS", rules.get(1).get("state"));
        assertEquals(Set.of("ruleId", "state", "reason", "lastSeen", "firstSeen", "flowCount", "daysSeen", "coveredDays", "calendarSpanDays",
            "latestCoverageWord", "latestCoverageDay", "missingGateways", "identityFallback", "neverInExport"), rules.get(0).keySet());
        assertEquals(Boolean.FALSE, rules.get(0).get("neverInExport"), "a boolean, always present");
    }

    @Test
    @SuppressWarnings("unchecked")
    void aiviewGetsTheSameClosedFieldsAndNoGatewayValueOrDigestEverAppears() {
        fixture();
        Map<String, Object> raw = controller.rules(POLICY, List.of("rule-1", "rule-2")).getBody();
        Map<String, Object> masked = (Map<String, Object>) advice().maskObject(raw, null);
        assertEquals(raw.keySet(), masked.keySet());
        assertEquals(raw.get("rules"), masked.get("rules"), "dates, counts and closed words pass unchanged");
        String text = masked.toString();
        assertFalse(text.contains(RAW_GATEWAY), "a planted gateway value never appears");
        assertFalse(text.matches("(?s).*[0-9a-f]{64}.*"), "no digest");
        for (Object rule : (List<Object>) masked.get("rules")) {
            assertEquals(14, ((Map<String, Object>) rule).size());
            assertEquals(Boolean.FALSE, ((Map<String, Object>) rule).get("neverInExport"), "a boolean passes the masking unchanged");
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void neverInExportIsABooleanTheMaskingLeavesAlone() {
        when(policies.exists(POLICY)).thenReturn(true);
        when(view.rules(POLICY, List.of("rule-1"))).thenReturn(List.of(new RuleLedger("rule-1", State.NOT_SEEN_IN_COVERED_PERIOD, null, null, null, 0, 0, 90, 90,
            CoverageWord.COVERED, LocalDate.parse("2026-11-30"), 0, false, true)));
        Map<String, Object> raw = controller.rules(POLICY, List.of("rule-1")).getBody();
        Map<String, Object> masked = (Map<String, Object>) advice().maskObject(raw, null);
        Map<String, Object> rule = ((List<Map<String, Object>>) masked.get("rules")).get(0);
        assertEquals("NOT_SEEN_IN_COVERED_PERIOD", rule.get("state"), "the state word is the one the filter counts");
        assertEquals(Boolean.TRUE, rule.get("neverInExport"));
        assertEquals(raw.get("rules"), masked.get("rules"));
    }

    @Test
    void moreThanTwoHundredIdsAreRefusedAndTwoHundredAreAccepted() {
        when(policies.exists(POLICY)).thenReturn(true);
        List<String> many = new ArrayList<>();
        for (int i = 0; i < RuleUsageLedgerRulesController.MAX_RULES + 1; i++) many.add("rule-" + i);
        var refused = controller.rules(POLICY, many);
        assertEquals(HttpStatus.BAD_REQUEST, refused.getStatusCode());
        assertEquals(Map.of("error", "BAD_REQUEST"), refused.getBody());
        verify(view, never()).rules(any(), any());
        when(view.rules(POLICY, many.subList(0, 200))).thenReturn(List.of());
        assertEquals(HttpStatus.OK, controller.rules(POLICY, many.subList(0, 200)).getStatusCode());
    }

    @Test
    void controlCharactersBlankOrOverlongOrMissingInputsAreRefusedWithoutEchoingThem() {
        when(policies.exists(POLICY)).thenReturn(true);
        var bad = controller.rules(POLICY, List.of("x\u0007y"));
        assertEquals(HttpStatus.BAD_REQUEST, bad.getStatusCode());
        assertFalse(bad.getBody().toString().contains("x"), "the input is not echoed");
        assertEquals(HttpStatus.BAD_REQUEST, controller.rules(POLICY, List.of(" ")).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.rules(POLICY, List.of("r".repeat(201))).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.rules(POLICY, List.of()).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.rules(POLICY, null).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.rules("p\u0000", List.of("rule-1")).getStatusCode());
        verify(view, never()).rules(any(), any());
    }

    @Test
    void anUnknownPolicyIsNotFound() {
        when(policies.exists("missing")).thenReturn(false);
        var response = controller.rules("missing", List.of("rule-1"));
        assertEquals(HttpStatus.NOT_FOUND, response.getStatusCode());
        assertTrue(response.getBody().containsKey("error"));
        verify(view, never()).rules(any(), any());
    }
}
