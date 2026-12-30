package com.securityexpert.nexus.ui2.persistence.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Made-up documents in the stored form; only the rule uids and their own last-modified times are read. */
class CpPolicyRuleTimesTest {
    private static String rule(String uid, String modified) {
        return "{\"id\":\"r\",\"uuid\":\"" + uid + "\",\"extras\":{"
                + (modified == null ? "" : "\"last-modified\":[\"" + modified + "\"]") + "}}";
    }

    private static String document(String failures, String... sections) {
        return "{\"metadata\":{},\"sections\":[" + String.join(",", sections) + "],\"objects\":{},\"failures\":[" + failures + "]}";
    }

    private static String section(String... rules) {
        return "{\"name\":\"s\",\"rules\":[" + String.join(",", rules) + "]}";
    }

    @Test void eachUidKeepsItsNewestTimeAndOneWithoutATimeHasNone() {
        var read = CpPolicyRuleTimes.of(document("",
                section(rule("u1", "2026-12-28T07:00:00Z"), rule("u2", null), rule("u3", "2026-12-28")),
                section(rule("u1", "2026-12-28T08:00:00Z")), section())).orElseThrow();
        assertEquals(Set.of("u1", "u2", "u3"), read.uids());
        assertEquals(Map.of("u1", Instant.parse("2026-12-28T08:00:00Z")), read.modified());
        assertTrue(read.complete());
    }

    @Test void aFailureThatLeavesRulesOutMakesItIncomplete() {
        String gap = "{\"layerRef\":\"l\",\"reason\":\"POLICY_TIMEOUT\",\"layerName\":\"Layer\",\"offset\":0}";
        assertFalse(CpPolicyRuleTimes.of(document(gap, section(rule("u1", null)))).orElseThrow().complete());
        String advisory = "{\"layerRef\":\"l\",\"reason\":\"POLICY_HITS_UNAVAILABLE\",\"layerName\":\"Layer\",\"offset\":0}";
        assertTrue(CpPolicyRuleTimes.of(document(advisory, section())).orElseThrow().complete());
    }

    @Test void anUnreadableDocumentIsNothing() {
        assertTrue(CpPolicyRuleTimes.of("{}").isEmpty());
        assertTrue(CpPolicyRuleTimes.of("[").isEmpty());
        assertTrue(CpPolicyRuleTimes.of("not a document").isEmpty());
    }
}
