package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import jakarta.servlet.http.HttpServletRequest;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

/**
 * The aiview projection of the reasons of a Rule object usage object (RULE_OBJECT_USAGE_CONTRACT ROU-3, ROU-6, ROU-10): a reason is a closed
 * vocabulary, so the "the log gives N rows to another rule ..." sentence (a fixed sentence and a count, no identity) reaches aiview with its
 * count, while a near-miss, or any text that could carry a name or an address, still reads UNKNOWN. Synthetic data only.
 */
class PolicyPrivacyObjectUsageReasonTest {
    private static final byte[] KEY = "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(KEY);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(KEY);
    private final ObjectMapper json = new ObjectMapper();

    private static String rows(String count) { return "the log gives " + count + " rows to another rule while the lookup engine decides this rule"; }
    private static final String ENCLOSING = "enclosing group not resolved";

    private static Map<String, Object> usageEntry(String reason) {
        var entry = new LinkedHashMap<String, Object>();
        entry.put("dimension", "source"); entry.put("objectId", "obj-1"); entry.put("name", "OBJ-ONE"); entry.put("parentId", null); entry.put("depth", 0);
        entry.put("state", "UNKNOWN"); entry.put("flowCount", 0L); entry.put("reason", reason);
        return entry;
    }
    private String maskedEntryReason(String reason) {
        JsonNode masked = json.valueToTree(PolicyPrivacy.mask(Map.of("objectUsage", List.of(usageEntry(reason))), "", names, ips));
        return masked.path("objectUsage").get(0).path("reason").asText();
    }
    private String maskedCountReason(String reason) {
        JsonNode masked = json.valueToTree(PolicyPrivacy.mask(Map.of("objectUnknownReasons", List.of(Map.of("objectReason", reason, "count", 2L))), "", names, ips));
        return masked.path("objectUnknownReasons").get(0).path("objectReason").asText();
    }

    @Test void theEngineOwnRowsReasonKeepsItsCountForEveryCountOfOneToEighteenDigits() {
        for (String count : List.of("1", "4", "10", "999999999999999999")) {
            assertEquals(rows(count), maskedEntryReason(rows(count)), "entry, N=" + count);
            assertEquals(rows(count), maskedCountReason(rows(count)), "count line, N=" + count);
        }
    }

    @Test void twoCausesStayTwoLinesAfterMasking() {
        var lines = List.<Object>of(Map.of("objectReason", rows("4"), "count", 2L), Map.of("objectReason", ENCLOSING, "count", 1L));
        JsonNode masked = json.valueToTree(PolicyPrivacy.mask(Map.of("objectUnknownReasons", lines), "", names, ips)).path("objectUnknownReasons");
        assertEquals(2, masked.size());
        assertEquals(rows("4"), masked.get(0).path("objectReason").asText()); assertEquals(2, masked.get(0).path("count").asInt());
        assertEquals(ENCLOSING, masked.get(1).path("objectReason").asText()); assertEquals(1, masked.get(1).path("count").asInt());
    }

    @Test void aNearMissOfTheSentenceStaysUnknown() {
        for (String text : List.of(
            rows("4x"), rows("0x10"), rows("192.0.2.8"), rows("-4"), rows("+4"), rows("1,000"), rows("4 "), rows(""), rows("1000000000000000000"),
            rows("４"), // a non-ASCII digit
            "the log gives 4 rows to rule HOST-BRAVO while the lookup engine decides this rule",
            "the log gives 4 rows to another rule HOST-BRAVO while the lookup engine decides this rule",
            "the log gives 4 rows to HOST-BRAVO", rows("4") + " ", rows("4") + ".", rows("4") + "\n", rows("4") + " FW-TANGO-04",
            " " + rows("4"), "\n" + rows("4"), "FW-TANGO-04 " + rows("4"),
            "the log gives 4 row to another rule while the lookup engine decides this rule",
            "The log gives 4 rows to another rule while the lookup engine decides this rule",
            "the log gives rows to another rule while the lookup engine decides this rule")) {
            assertEquals("UNKNOWN", maskedEntryReason(text), "entry: " + text);
            assertEquals("UNKNOWN", maskedCountReason(text), "count line: " + text);
        }
    }

    @Test void aPlantedNameOrAddressInsideAReasonIsNeverShown() {
        for (String text : List.of("object FW-TANGO-04 not in snapshot", "rule cannot be evaluated: FW-TANGO-04", "any 192.0.2.8", "HOST-BRAVO", "192.0.2.8")) {
            String shown = maskedEntryReason(text);
            assertFalse(shown.contains("FW-TANGO-04") || shown.contains("HOST-BRAVO") || shown.contains("192.0.2.8"), text);
            assertTrue(Set.of("UNKNOWN", "rule cannot be evaluated").contains(shown), text);
        }
    }

    @Test void nothingElseOfTheMaskedEntryChanges() {
        JsonNode masked = json.valueToTree(PolicyPrivacy.mask(Map.of("objectUsage", List.of(usageEntry(rows("4")))), "", names, ips)).path("objectUsage").get(0);
        assertEquals("source", masked.path("dimension").asText()); assertEquals("UNKNOWN", masked.path("state").asText());
        assertEquals(0, masked.path("flowCount").asInt()); assertEquals(0, masked.path("depth").asInt());
        assertEquals(names.maskPolicyName("member", "obj-1"), masked.path("objectId").asText());
        assertFalse(masked.toString().contains("OBJ-ONE"));
    }

    // ---- The audit: every reason text the ROU engine can put on an object entry or on objectUnknownReasons, each kept or intentionally collapsed. ----

    /** Fixed vocabulary of the engine's object entries (OfflineAnalysis.Usage and the PolicyNormalization Resolver texts that reach an entry): all are kept. */
    private static final List<String> KEPT = List.of(
        "any", "negated cell", "not matchable", "unresolved object", "group cycle or depth limit", "snapshot collection incomplete", "work budget exceeded",
        "object limit", "a member is not matchable", ENCLOSING, "object not in snapshot", "member object not in snapshot", "a member is not resolved",
        "group with exclusion operands not in snapshot", "exclusion operand not resolved", "excluded by an except operand", "dynamic or unsupported object type",
        "empty or dynamic group", "missing address values", "missing service values", PolicyHygiene.ACCESS_ROLE_CONSTRAINT, "ambiguous object values",
        "unsupported object members",
        // Added with this lane: fixed sentences without identity that the closed set did not carry.
        "unsupported port expression", "invalid port range", rows("4"));
    /** Texts of the engine that are intentionally NOT shown, each with its reason. */
    private static final Map<String, String> COLLAPSED = Map.of(
        "analysis budget", "internal sentinel of the Unknown exception; the entry always carries 'work budget exceeded' instead",
        "unsupported service constraint", "internal sentinel; the entry carries 'not matchable' or 'a member is not matchable' instead",
        "unsupported address representation", "internal sentinel; the entry carries 'not matchable' or 'a member is not matchable' instead",
        "rule cannot be evaluated: some text outside the lookup and hygiene vocabulary", "free text after the prefix is never shown; the prefix alone is");

    @Test void everyReasonTheEngineCanWriteIsEitherKeptOrIntentionallyCollapsed() throws Exception {
        for (String text : KEPT) { assertEquals(text, maskedEntryReason(text), "kept: " + text); assertEquals(text, maskedCountReason(text), "kept count: " + text); }
        // The unattributable-flows sentence is read from the engine itself, so a reworded engine text cannot slip past the projection.
        String logGap = (String) usageConstant("LOG_GAP");
        assertEquals(logGap, maskedEntryReason(logGap)); assertEquals(logGap, maskedCountReason(logGap));
        assertTrue(COLLAPSED.keySet().stream().noneMatch(text -> maskedEntryReason(text).equals(text)), "a collapsed text turned out to be shown");
        assertEquals("rule cannot be evaluated", maskedEntryReason("rule cannot be evaluated: some text outside the lookup and hygiene vocabulary"));
        COLLAPSED.forEach((text, why) -> { assertFalse(why.isBlank()); assertNotEquals(text, maskedEntryReason(text)); });
    }

    @Test void aRuleThatCannotBeEvaluatedKeepsAKnownWhyAndNothingElse() {
        var all = new ArrayList<String>(PolicyLookup.REASONS); all.addAll(PolicyHygiene.REASONS);
        for (String why : all) assertEquals("rule cannot be evaluated: " + why, maskedEntryReason("rule cannot be evaluated: " + why), why);
        assertEquals("rule cannot be evaluated", maskedEntryReason("rule cannot be evaluated: FW-TANGO-04"));
        assertEquals("rule cannot be evaluated", maskedEntryReason("rule cannot be evaluated: 192.0.2.8"));
    }

    @Test void theSentenceInThePrivacyClassIsTheEnginesOwnSentence() throws Exception {
        String engine = usageConstant("ENGINE_OWN_PREFIX") + "4" + usageConstant("ENGINE_OWN_SUFFIX");
        assertEquals(rows("4"), engine, "the engine's ROU-10 sentence changed: update ENGINE_FIXED_REASON in PolicyPrivacy");
        assertEquals(engine, maskedEntryReason(engine));
    }

    @Test void theEngineAndTheMaskAgreeEndToEnd() throws Exception {
        var result = OfflineAnalysisOtherRuleRowsTest.ruled(OfflineAnalysisOtherRuleRowsTest.snapshot(), "r1",
            OfflineAnalysisOtherRuleRowsTest.OWN + OfflineAnalysisOtherRuleRowsTest.ENGINE_OWN_LOG_OTHER);
        JsonNode masked = json.valueToTree(PolicyPrivacy.mask(result, "", names, ips)).path("rules").get(0);
        int sentences = 0;
        for (JsonNode entry : masked.path("objectUsage")) if ("UNKNOWN".equals(entry.path("state").asText())) {
            assertEquals(rows("4"), entry.path("reason").asText()); sentences++;
        }
        assertEquals(2, sentences);
        assertEquals(1, masked.path("objectUnknownReasons").size());
        assertEquals(rows("4"), masked.path("objectUnknownReasons").get(0).path("objectReason").asText());
        assertEquals(2, masked.path("objectUnknownReasons").get(0).path("count").asInt());
    }

    // ---- The raw-view role gets the engine text as it is. ----

    @Test void theRawViewRoleGetsTheEngineTextUnchanged() {
        var advice = new PrivacyMaskingResponseBodyAdvice(ips, names);
        var httpRequest = mock(HttpServletRequest.class); var serverRequest = mock(ServletServerHttpRequest.class);
        when(serverRequest.getServletRequest()).thenReturn(httpRequest);
        var body = Map.<String, Object>of("objectUsage", List.of(usageEntry(rows("999999999999999999"))),
            "objectUnknownReasons", List.of(Map.of("objectReason", rows("4x"), "count", 1L)));
        var response = new PolicyResponse(body);
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(false);
        assertSame(body, advice.beforeBodyWrite(response, null, null, null, serverRequest, null));
        // The same body for the aiview role goes through the projection: the sentence with its count survives, the near-miss does not.
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        JsonNode masked = json.valueToTree(advice.beforeBodyWrite(response, null, null, null, serverRequest, null));
        assertEquals(rows("999999999999999999"), masked.path("objectUsage").get(0).path("reason").asText());
        assertEquals("UNKNOWN", masked.path("objectUnknownReasons").get(0).path("objectReason").asText());
    }

    private static Object usageConstant(String name) throws Exception {
        Field field = Class.forName("com.securityexpert.nexus.ui2.service.policy.OfflineAnalysis$Usage").getDeclaredField(name);
        field.setAccessible(true);
        return field.get(null);
    }
}
