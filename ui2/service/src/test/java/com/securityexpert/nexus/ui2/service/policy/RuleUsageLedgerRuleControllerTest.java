package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.PolicyResponse;
import com.securityexpert.nexus.ui2.service.policy.RouCoverageService;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerRuleDetail;
import com.securityexpert.nexus.ui2.service.policy.RouLogSettingTable;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * The rule detail read route of the usage ledger (step L8): 404 for an unknown policy or rule, the numbers of the ledger rows for
 * an operator, and for aiview (ROU-6, ROU-L11) dates, counts and closed words unchanged with object and rule names only as
 * pseudonyms: a planted real-looking object name, rule name and gateway value never leave the service.
 */
class RuleUsageLedgerRuleControllerTest {
    private static final String POLICY = "policy-1";
    private static final String RAW_OBJECT = "payments-core-db-prod";
    private static final String RAW_RULE = "allow-payments-to-core-db";
    private static final String RAW_GATEWAY = "synthetic-gw-payments-01";
    private static final String KEY = PolicySnapshot.ref("cp", POLICY, "uid-a");
    private static final LocalDate FIRST = LocalDate.parse("2026-08-01");

    private final PolicyQueryService policies = mock(PolicyQueryService.class);

    private RuleUsageLedgerRuleController controller() {
        List<UsageRow> usage = List.of(
            new UsageRow(KEY, Dimension.SOURCE, "host-1", FIRST.plusDays(1).atStartOfDay().toInstant(ZoneOffset.UTC),
                FIRST.plusDays(40).atTime(9, 30).toInstant(ZoneOffset.UTC), 4321, 17, FIRST, null, false),
            new UsageRow(KEY, Dimension.DESTINATION, "host-d", null, null, 0, 0, FIRST, null, false));
        List<CoverageRow> days = new ArrayList<>();
        for (int i = 0; i < 100; i++) days.add(new CoverageRow(KEY, FIRST.plusDays(i), CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
        RouLedgerRepository port = (RouLedgerRepository) Proxy.newProxyInstance(RouLedgerRepository.class.getClassLoader(),
            new Class<?>[] {RouLedgerRepository.class}, (proxy, method, args) -> switch (method.getName()) {
                case "usage" -> usage;
                case "coverage" -> days;
                default -> throw new AssertionError(method.getName());
            });
        var coverage = new RouCoverageService(port, id -> Optional.empty(), (id, from, to) -> List.of(), new RouLogSettingTable(), 0.0);
        return new RuleUsageLedgerRuleController(new RouLedgerRuleDetail(port, coverage), policies);
    }

    private void fixture() {
        Rule rule = new Rule("r-a", "uid-a", 1, RAW_RULE, true, new Cell(List.of("host-1"), false), new Cell(List.of("host-d"), false),
            new Cell(List.of(), false), new Cell(List.of(), false), "Accept", "Log", "", Map.of());
        var meta = new Metadata(POLICY, "src-1", "SRC", "CP", "c-1", "C", "POLICY-ALPHA", "2026-11-01T00:00:00Z", "a",
            List.of(new Target("dev-1", "FW-TANGO-04", "", "IN_SYNC")));
        var objects = Map.of(
            "host-1", new PolicyObject("host-1", RAW_OBJECT, "host", List.of(), List.of("ipv4-address: 192.0.2.10"), "RESOLVED"),
            "host-d", new PolicyObject("host-d", "OBJ-D", "host", List.of(), List.of("ipv4-address: 198.51.100.7"), "RESOLVED"));
        when(policies.find(POLICY)).thenReturn(Optional.of(new PolicySnapshot(meta,
            List.of(new Section("s-1", "S", "CP access layer", null, List.of(rule))), objects, List.of())));
        when(policies.find("missing")).thenReturn(Optional.empty());
    }

    private static PrivacyMaskingResponseBodyAdvice advice() {
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "rou", "mask", "key").getBytes(StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        return new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(Object entity) {
        return ((PolicyResponse) ((org.springframework.http.ResponseEntity<?>) entity).getBody()).body();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> members(Map<String, Object> body) {
        return (List<Map<String, Object>>) body.get("members");
    }

    @Test
    void anOperatorGetsTheLedgerNumbersOfTheRule() {
        fixture();
        var response = controller().ruleDetail(POLICY, "r-a");
        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        Map<String, Object> body = body(response);
        assertEquals(RAW_RULE, body.get("ruleName"));
        assertEquals(100, body.get("coveredDays"));
        assertEquals("host-1", members(body).get(0).get("objectId"));
        assertEquals(RAW_OBJECT, members(body).get(0).get("name"));
        assertEquals("NOT_SEEN", members(body).get(0).get("ledgerState"), "59 covered days passed since the last seen day");
        assertEquals(59, members(body).get(0).get("notSeenCoveredDays"));
        assertEquals("UNDER_OBSERVATION", members(body).get(0).get("ledgerObservation"));
        assertEquals(FIRST.plusDays(40).toString(), members(body).get(0).get("ledgerLastSeen"));
        assertEquals(4321L, members(body).get(0).get("flowCount"));
    }

    @Test
    void anUnknownPolicyAnUnknownRuleAndBadInputAreRefusedWithoutEchoingTheInput() {
        fixture();
        assertEquals(HttpStatus.NOT_FOUND, controller().ruleDetail("missing", "r-a").getStatusCode());
        assertEquals(HttpStatus.NOT_FOUND, controller().ruleDetail(POLICY, "no-such-rule").getStatusCode());
        var bad = controller().ruleDetail(POLICY, "x\u0007y");
        assertEquals(HttpStatus.BAD_REQUEST, bad.getStatusCode());
        assertEquals(Map.of("error", "BAD_REQUEST"), bad.getBody());
        assertEquals(HttpStatus.BAD_REQUEST, controller().ruleDetail(" ", "r-a").getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller().ruleDetail(POLICY, "r".repeat(201)).getStatusCode());
    }

    @Test
    @SuppressWarnings("unchecked")
    void aiviewGetsDatesCountsAndClosedWordsUnchangedAndOnlyPseudonymsForNames() {
        fixture();
        var response = controller().ruleDetail(POLICY, "r-a");
        Map<String, Object> raw = body(response);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        Map<String, Object> masked = (Map<String, Object>) advice().beforeBodyWrite(response.getBody(), null, null, null,
            new ServletServerHttpRequest(request), null);

        assertEquals(raw.get("coveredDays"), masked.get("coveredDays"));
        assertEquals(raw.get("lastCoveredDay"), masked.get("lastCoveredDay"));
        assertEquals(raw.get("countedWords"), masked.get("countedWords"));
        assertEquals(raw.get("ledgerState"), masked.get("ledgerState"));
        assertEquals(raw.get("memberCounts"), masked.get("memberCounts"));
        for (int i = 0; i < members(raw).size(); i++) {
            Map<String, Object> was = members(raw).get(i), now = members(masked).get(i);
            for (String field : List.of("dimension", "depth", "ledgerState", "ledgerReason", "ledgerObservation", "notSeenCoveredDays",
                "ledgerFirstSeen", "ledgerLastSeen", "daysSeen", "flowCount", "ledgerMemberSince",
                "notSeenWindowFrom", "notSeenWindowTo", "calendarFacts")) {
                assertEquals(was.get(field), now.get(field), field + " passes unchanged");
            }
            assertNotEquals(was.get("name"), now.get("name"), "the object name is a pseudonym");
        }
        assertNotEquals(RAW_RULE, masked.get("ruleName"));
        String text = masked.toString();
        assertFalse(text.contains(RAW_OBJECT), "a real-looking object name never reaches aiview");
        assertFalse(text.contains(RAW_RULE), "a real-looking rule name never reaches aiview");
        assertFalse(text.contains(RAW_GATEWAY));
        assertFalse(text.contains("192.0.2.10"));
        assertFalse(text.matches("(?s).*[0-9a-f]{64}.*"), "no digest");
        assertEquals(response.getHeaders().getCacheControl(), "no-store");
    }

    @Test
    @SuppressWarnings("unchecked")
    void aWordOutsideTheClosedSetsIsReducedToUnknownForAiview() {
        Map<String, Object> hostile = new java.util.LinkedHashMap<>();
        hostile.put("ledgerState", RAW_OBJECT);
        hostile.put("ledgerReason", "payments-core-db-prod is not logged");
        hostile.put("ledgerObservation", RAW_OBJECT);
        hostile.put("latestCoverageWord", RAW_GATEWAY);
        hostile.put("ledgerLastSeen", RAW_OBJECT);
        hostile.put("notSeenWindowFrom", RAW_OBJECT);
        hostile.put("notSeenWindowTo", "2026-11-30");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        Map<String, Object> masked = (Map<String, Object>) advice().beforeBodyWrite(new PolicyResponse(hostile), null, null, null,
            new ServletServerHttpRequest(request), null);
        assertEquals("UNKNOWN", masked.get("ledgerState"));
        assertEquals("UNKNOWN", masked.get("ledgerReason"));
        assertEquals(null, masked.get("ledgerObservation"));
        assertEquals("UNKNOWN", masked.get("latestCoverageWord"));
        assertEquals(null, masked.get("ledgerLastSeen"));
        assertEquals(null, masked.get("notSeenWindowFrom"), "a window start that is not a ledger day is dropped");
        assertEquals("2026-11-30", masked.get("notSeenWindowTo"), "a ledger day passes");
        assertTrue(masked.toString().indexOf(RAW_OBJECT) < 0 && masked.toString().indexOf(RAW_GATEWAY) < 0);
    }

    @Test
    @SuppressWarnings("unchecked")
    void coverageDaysReachAiviewAsDatesClosedWordsAndCountsOnly() {
        Map<String, Object> bad = new java.util.LinkedHashMap<>();
        bad.put("day", RAW_GATEWAY);
        bad.put("word", RAW_GATEWAY);
        bad.put("missingGateways", -4);
        bad.put("basis", RAW_OBJECT);
        bad.put("gateway", RAW_GATEWAY);
        Map<String, Object> good = new java.util.LinkedHashMap<>();
        good.put("day", "2026-11-30");
        good.put("word", "PARTIAL_GATEWAYS");
        good.put("missingGateways", 2);
        good.put("basis", "SNAPSHOT_NEAREST");
        Map<String, Object> counts = new java.util.LinkedHashMap<>();
        counts.put("COVERED", 3);
        counts.put(RAW_GATEWAY, 9);
        Map<String, Object> hostile = new java.util.LinkedHashMap<>();
        hostile.put("coverageDayList", List.of(good, bad));
        hostile.put("coverageDayListNotShown", 7);
        hostile.put("coverageWordCounts", counts);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        Map<String, Object> masked = (Map<String, Object>) advice().beforeBodyWrite(new PolicyResponse(hostile), null, null, null,
            new ServletServerHttpRequest(request), null);
        List<Map<String, Object>> list = (List<Map<String, Object>>) masked.get("coverageDayList");
        assertEquals(good, list.get(0));
        assertEquals(null, list.get(1).get("day"));
        assertEquals("UNKNOWN", list.get(1).get("word"));
        assertEquals(0, list.get(1).get("missingGateways"));
        assertEquals("UNKNOWN", list.get(1).get("basis"));
        assertEquals(java.util.Set.of("day", "word", "missingGateways", "basis"), list.get(1).keySet());
        assertEquals(7, masked.get("coverageDayListNotShown"));
        assertEquals(Map.of("COVERED", 3), masked.get("coverageWordCounts"));
        assertTrue(masked.toString().indexOf(RAW_GATEWAY) < 0 && masked.toString().indexOf(RAW_OBJECT) < 0);
    }

    @Test
    @SuppressWarnings("unchecked")
    void sameNameHintReachesAiviewAsALedgerDayAndACountOnly() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        Map<String, Object> hint = new java.util.LinkedHashMap<>();
        hint.put("removedOn", "2026-11-03");
        hint.put("count", 2);
        hint.put("name", RAW_OBJECT);
        Map<String, Object> body = new java.util.LinkedHashMap<>();
        body.put("earlierRemovedRuleSameName", hint);
        Map<String, Object> masked = (Map<String, Object>) advice().beforeBodyWrite(new PolicyResponse(body), null, null, null,
            new ServletServerHttpRequest(request), null);
        assertEquals(Map.of("removedOn", "2026-11-03", "count", 2), masked.get("earlierRemovedRuleSameName"));
        body.put("earlierRemovedRuleSameName", Map.of("removedOn", RAW_OBJECT, "count", 2));
        masked = (Map<String, Object>) advice().beforeBodyWrite(new PolicyResponse(body), null, null, null, new ServletServerHttpRequest(request), null);
        assertEquals(null, masked.get("earlierRemovedRuleSameName"), "a value that is not a ledger day reads as no hint");
        body.put("earlierRemovedRuleSameName", null);
        masked = (Map<String, Object>) advice().beforeBodyWrite(new PolicyResponse(body), null, null, null, new ServletServerHttpRequest(request), null);
        assertEquals(null, masked.get("earlierRemovedRuleSameName"));
        assertTrue(masked.toString().indexOf(RAW_OBJECT) < 0);
    }
}
