package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicyDistinctRules;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.RulebaseKind;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;

/** The catalog's distinctRules for the replay viewer (aiview): the same counts and closed words, an opaque source id, no name. */
class PolicyDistinctRulesPrivacyTest {
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private final ObjectMapper mapper = new ObjectMapper();

    private Map<String, Object> catalogView() {
        var summary = new PolicyDistinctRules.Summary(Instant.parse("2026-12-10T08:00:00Z"), List.of(
            new PolicyDistinctRules.Entry("src-1", "CP", RulebaseKind.ACCESS, 68, 100, 3),
            new PolicyDistinctRules.Entry("src-1", "CP", RulebaseKind.NAT, 12, 12, 0),
            new PolicyDistinctRules.Entry("src-2", "PAN", RulebaseKind.ACCESS, 11, 10, 0)));
        return PolicyDistinctRules.view(new PolicyDistinctRules.Answer(PolicyDistinctRules.State.COUNTED, null, summary, true, false));
    }

    @SuppressWarnings("unchecked")
    @Test void theCatalogBodyCarriesTheCountsAndNoNameForTheReplayViewer() throws Exception {
        var view = new LinkedHashMap<>(catalogView());
        view.put("sourceName", "REAL-HOSTNAME-LEAK");
        ((Map<String, Object>) ((List<?>) view.get("sources")).get(0)).put("sourceName", "REAL-HOSTNAME-LEAK");
        ((Map<String, Object>) ((List<?>) view.get("sources")).get(0)).put("ruleName", "RULE-NAME-LEAK");
        var body = new LinkedHashMap<String, Object>();
        body.put("policies", List.of());
        body.put("distinctRules", view);
        var masked = (Map<String, Object>) PolicyPrivacy.mask(body, "body", names, ips);
        var out = (Map<String, Object>) masked.get("distinctRules");
        assertEquals("COUNTED", out.get("state"));
        assertEquals("2026-12-10T08:00:00Z", out.get("countedAt"));
        assertEquals(true, out.get("stale"));
        var sources = (List<Map<String, Object>>) out.get("sources");
        assertEquals(3, sources.size());
        assertEquals(68, sources.get(0).get("distinct"));
        assertEquals(100, sources.get(0).get("stored"));
        assertEquals(3, sources.get(0).get("withoutRuleId"));
        assertEquals("src-1", sources.get(0).get("sourceId"));
        assertEquals("ACCESS", sources.get(0).get("rulebase"));
        assertEquals("UNKNOWN", sources.get(2).get("state"), "the inconsistent entry stays UNKNOWN with no count");
        assertEquals("INCONSISTENT", sources.get(2).get("reason"));
        assertNull(sources.get(2).get("distinct"));
        var json = mapper.writeValueAsString(masked);
        assertFalse(json.contains("LEAK"), json);
    }

    @SuppressWarnings("unchecked")
    @Test void anUnknownWordOrAnArbitraryStringBecomesUnknownNeverPassesThrough() {
        var view = new LinkedHashMap<String, Object>();
        view.put("state", "FRESH-HOSTNAME");
        view.put("reason", "Free text with FW-REAL-01");
        view.put("countedAt", "not a time");
        view.put("sources", List.of(Map.of("sourceId", "src-1", "vendor", "FW-REAL-01", "rulebase", "x", "state", "y", "distinct", -4, "stored", "12")));
        var out = (Map<String, Object>) PolicyPrivacy.mask(view, "distinctRules", names, ips);
        assertEquals("UNKNOWN", out.get("state"));
        assertEquals("UNKNOWN", out.get("reason"));
        assertNull(out.get("countedAt"));
        var row = ((List<Map<String, Object>>) out.get("sources")).get(0);
        assertEquals("UNKNOWN", row.get("vendor"));
        assertEquals("UNKNOWN", row.get("rulebase"));
        assertEquals(0, row.get("distinct"), "a count is clamped to a non-negative int");
        assertNull(row.get("stored"), "a count that is not a number is withheld");
    }
}
