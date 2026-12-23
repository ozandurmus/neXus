package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** The aiview projection of a cleanup run body: names and principals are replaced, an unknown string never passes. */
class PolicyCleanupRunPrivacyTest {
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);

    @Test
    void namesPrincipalsAndUnknownTextAreMaskedAndClosedValuesPass() {
        Map<String, Object> run = new LinkedHashMap<>(Map.of("runId", "aaaaaaaa-2222-4333-8444-555555555555", "runState",
                "STAGE_APPROVED", "createdBy", "actor-fingerprint-1", "closeReason", "owner of the zone said so", "createdAt",
                "2026-12-01T10:00:00.123456789Z", "statement", PolicyCleanupRunService.W0_STATEMENT, "surprise", "PRIVATE-TEXT",
                "candidates", List.of(Map.of("ruleName", "PRIVATE-RULE-NAME", "number", 3, "lastModifier", "PRIVATE-PERSON",
                        "warnings", List.of("SEEN_IN_LOGS"), "logWord", "not a word")),
                "previousObservations", Map.of("item-1", "DISABLE_OBSERVED")));
        // What a page read adds.
        run.put("preselectedCandidates", List.of(Map.of("ruleName", "PRIVATE-PRESELECTED", "number", 4)));
        run.put("candidatesFilterScope", "NUMBER");
        run.put("candidatesBySubKind", Map.of("EXPIRED", 2));
        @SuppressWarnings("unchecked")
        Map<String, Object> masked = (Map<String, Object>) PolicyCleanupRunPrivacy.mask(run, "cleanupRun", names);
        String all = masked.toString();
        assertFalse(all.contains("PRIVATE"), all);
        assertFalse(all.contains("actor-fingerprint-1"), all);
        assertFalse(all.contains("owner of the zone"), all);
        assertEquals("STAGE_APPROVED", masked.get("runState"));
        assertEquals(run.get("runId"), masked.get("runId"));
        assertEquals(run.get("createdAt"), masked.get("createdAt"));
        assertEquals(PolicyCleanupRunService.W0_STATEMENT, masked.get("statement"));
        assertEquals("reason present", masked.get("closeReason"));
        assertEquals(PolicyCleanupRunPrivacy.WITHHELD, masked.get("surprise"));
        assertTrue(all.contains("SEEN_IN_LOGS") && all.contains("DISABLE_OBSERVED"), all);
        assertEquals("NUMBER", masked.get("candidatesFilterScope"));
        assertEquals(Map.of("EXPIRED", 2), masked.get("candidatesBySubKind"));
    }
}
