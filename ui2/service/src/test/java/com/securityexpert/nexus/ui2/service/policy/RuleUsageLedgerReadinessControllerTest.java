package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.ArgumentMatchers.any;

import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerReadiness.Answer;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerReadiness.NotKeyed;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerReadiness.Reason;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerReadiness.State;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The read route behind the ledger screen's "Evidence readiness" card: 400 for a malformed id, 404 for an unknown policy, a closed set of
 * keys (counts, one date, closed words) and the same keys for aiview. Synthetic data only.
 */
class RuleUsageLedgerReadinessControllerTest {
    private static final String POLICY = "policy-1";
    private static final Set<String> TOP = Set.of("state", "rulesInPolicy", "ready", "underObservation", "noCoveredDay", "noCoveredDayByLatestWord",
        "noLedgerDays", "notKeyed", "notKeyedReasons", "rulesSeenInLogs", "coveredDayThreshold", "newestLedgerDay", "countedWords");
    private static final Set<String> WORDS = Set.of("PARTIAL_GATEWAYS", "NOT_LOGGED", "LOG_UNKNOWN", "RULE_CHANGED", "LOG_COUNTER_MISMATCH", "DEGRADED", "COUNTER_COVERED");
    private static final Set<String> NOT_KEYED = Set.of("NO_STABLE_KEY", "SHARED_KEY", "ASA_NOT_KEYED");

    private final RouLedgerReadiness service = mock(RouLedgerReadiness.class);
    private final PolicyQueryService policies = mock(PolicyQueryService.class);
    private final RuleUsageLedgerReadinessController controller = new RuleUsageLedgerReadinessController(service, policies);

    private static Answer known() {
        Map<CoverageWord, Integer> words = new EnumMap<>(CoverageWord.class);
        for (CoverageWord word : CoverageWord.values()) if (word != CoverageWord.COVERED) words.put(word, 1);
        Map<NotKeyed, Integer> notKeyed = new EnumMap<>(NotKeyed.class);
        for (NotKeyed why : NotKeyed.values()) notKeyed.put(why, 2);
        return new Answer(State.KNOWN, null, 40, 10, 5, 7, words, 8, 6, notKeyed, 12, LocalDate.parse("2026-11-30"));
    }

    private static PrivacyMaskingResponseBodyAdvice advice() {
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "rou", "mask", "key").getBytes(StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        return new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
    }

    /** Every key of the tree, at every depth. */
    @SuppressWarnings("unchecked")
    private static Set<String> allKeys(Object value, String prefix, Set<String> into) {
        if (value instanceof Map<?, ?> map) {
            for (Map.Entry<String, Object> entry : ((Map<String, Object>) map).entrySet()) {
                into.add(prefix + entry.getKey());
                allKeys(entry.getValue(), prefix + entry.getKey() + ".", into);
            }
        }
        return into;
    }

    @Test
    @SuppressWarnings("unchecked")
    void answersTheClosedFieldSetWithNoStoreAndNothingOutsideTheList() {
        when(policies.exists(POLICY)).thenReturn(true);
        when(service.readiness(POLICY)).thenReturn(known());
        var response = controller.readiness(POLICY);
        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        Map<String, Object> body = response.getBody();
        Set<String> allowed = new HashSet<>(TOP);
        for (String word : WORDS) allowed.add("noCoveredDayByLatestWord." + word);
        for (String word : NOT_KEYED) allowed.add("notKeyedReasons." + word);
        Set<String> found = allKeys(body, "", new HashSet<>());
        assertEquals(allowed, found, "a key outside the closed list, or a listed key missing");
        assertEquals(WORDS, ((Map<String, Object>) body.get("noCoveredDayByLatestWord")).keySet());
        assertEquals("2026-11-30", body.get("newestLedgerDay"));
        assertEquals(90, body.get("coveredDayThreshold"));
        assertEquals(List.of("COVERED"), body.get("countedWords"));
    }

    @Test
    void anUnknownAnswerIsStateAndReasonOnly() {
        when(policies.exists(POLICY)).thenReturn(true);
        when(service.readiness(POLICY)).thenReturn(new Answer(State.UNKNOWN, Reason.LEDGER_UNREADABLE, null, null, null, null, null, null, null, null, null, null));
        Map<String, Object> body = controller.readiness(POLICY).getBody();
        assertEquals(Set.of("state", "reason"), body.keySet());
        assertEquals("LEDGER_UNREADABLE", body.get("reason"));
    }

    @Test
    void aMalformedIdIs400AndNothingIsRead() {
        for (String id : new String[] {" ", "", "a".repeat(201), "bad\nid"}) {
            var response = controller.readiness(id);
            assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode(), id);
            assertEquals("no-store", response.getHeaders().getCacheControl());
        }
        verify(policies, never()).exists(any());
        verify(service, never()).readiness(any());
    }

    @Test
    void anUnknownPolicyIs404() {
        when(policies.exists("missing")).thenReturn(false);
        var response = controller.readiness("missing");
        assertEquals(HttpStatus.NOT_FOUND, response.getStatusCode());
        assertEquals(Map.of("error", "POLICY_NOT_FOUND"), response.getBody());
        verify(service, never()).readiness(any());
    }

    @Test
    @SuppressWarnings("unchecked")
    void aiviewGetsTheSameFieldsAndTheValuesPassUnchanged() {
        when(policies.exists(POLICY)).thenReturn(true);
        when(service.readiness(POLICY)).thenReturn(known());
        Map<String, Object> raw = controller.readiness(POLICY).getBody();
        Map<String, Object> masked = (Map<String, Object>) advice().maskObject(raw, null);
        assertEquals(allKeys(raw, "", new HashSet<>()), allKeys(masked, "", new HashSet<>()));
        assertEquals(raw.get("ready"), masked.get("ready"));
        assertEquals(raw.get("newestLedgerDay"), masked.get("newestLedgerDay"));
        assertFalse(masked.toString().isBlank());
        assertTrue(masked.containsKey("countedWords"));
    }
}
