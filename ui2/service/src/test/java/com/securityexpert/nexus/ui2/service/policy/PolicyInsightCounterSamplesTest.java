package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Sample;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The counter-sample read model of the Insights detail (counter samples contract sections 3, 5, 7 CS-13, CS-18, CS-20, FROZEN).
 * Synthetic data only; the evaluation time is a fixed instant passed in, never the clock, and every stored time is built from it.
 */
class PolicyInsightCounterSamplesTest {
    static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
    static final String POLICY = "policy-synthetic-1";
    static final ObjectMapper MAPPER = new ObjectMapper();
    static final TopologyNamePseudonymizer NAMES = new TopologyNamePseudonymizer(new byte[32]);
    static final SubnetPreservingIpMasker IPS = new SubnetPreservingIpMasker(new byte[32]);

    final PolicyCounterSampleRepository repository = mock(PolicyCounterSampleRepository.class);

    static PolicySnapshot snapshot(String vendor, String... uuids) {
        var rules = new java.util.ArrayList<PolicySnapshot.Rule>();
        for (int i = 0; i < uuids.length; i++) {
            rules.add(new PolicySnapshot.Rule("rule-" + (i + 1), uuids[i], i + 1, "FW-TANGO-04-RULE-" + (i + 1), true,
                new PolicySnapshot.Cell(List.of("any"), false), new PolicySnapshot.Cell(List.of("any"), false),
                new PolicySnapshot.Cell(List.of("any"), false), new PolicySnapshot.Cell(List.of("any"), false), "Accept", "Log", "", Map.of()));
        }
        var metadata = new Metadata(POLICY, "mgr-1", "MGR-BRAVO-01", vendor, "dom-1", "DOM-TANGO-01", "POL-ALPHA-01", "2026-12-16T10:00:00Z", null, List.of());
        return new PolicySnapshot(metadata, List.of(new PolicySnapshot.Section("sec-1", "Network", "CP access layer", null, rules)), Map.of());
    }
    static List<PolicyInsights.RuleRef> refs(String... ids) {
        var out = new java.util.ArrayList<PolicyInsights.RuleRef>();
        for (int i = 0; i < ids.length; i++) out.add(new PolicyInsights.RuleRef(ids[i], i + 1, "FW-TANGO-04-RULE-" + (i + 1), "subject"));
        return out;
    }
    static Instant ago(long hours) { return NOW.minus(Duration.ofHours(hours)); }
    static Header header(long id, long hoursAgo, String outcome, String reason) {
        return new Header(id, ago(hoursAgo), "SAMPLED".equals(outcome) ? ago(hoursAgo) : null, ago(hoursAgo), outcome, reason,
            "SAMPLED".equals(outcome) ? 1 : null, "SAMPLED".equals(outcome) ? 1 : 0);
    }
    static Sample sample(long id, long hoursAgo, long hits, String marker) {
        return new Sample("t".repeat(64), ago(hoursAgo), hits, null, null, marker, id);
    }
    PolicyInsightCounterSamples model(boolean enabled) { return new PolicyInsightCounterSamples(repository, enabled, 120); }
    static JsonNode json(Object body) { return MAPPER.valueToTree(body); }
    static String digest(String uuid) { return PolicyInsightCounterSamples.digest("uuid:" + uuid); }

    @Test void theDigestIsTheSha256OfTheUtf8Key() {
        // Known vector: SHA-256 of "abc".
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", PolicyInsightCounterSamples.digest("abc"));
    }

    @Test void withSamplingOffTheAnswerIsNotSamplingAndNothingIsRead() {
        var answer = json(model(false).build(snapshot("CP", "u-1"), refs("rule-1"), NOW));
        assertEquals("NOT_SAMPLING", answer.path("sampleState").asText());
        assertEquals(0, answer.path("rules").size());
        verifyNoInteractions(repository);
    }

    @Test void aVendorWithoutSamplesSaysSoAndReadsNothing() {
        var answer = json(model(true).build(snapshot("PAN", "u-1"), refs("rule-1"), NOW));
        assertEquals("VENDOR_NOT_SAMPLED", answer.path("sampleState").asText());
        verifyNoInteractions(repository);
    }

    @Test void theReadIsRetentionExactAndTakesTheEvaluationTimeAsAParameter() {
        when(repository.headers(eq(POLICY), any())).thenReturn(List.of());
        when(repository.samples(eq(POLICY), anyCollection(), any())).thenReturn(Map.of());
        model(true).build(snapshot("CP", "u-1"), refs("rule-1"), NOW);
        Instant notBefore = NOW.minus(Duration.ofDays(120));
        verify(repository).headers(POLICY, notBefore);
        verify(repository).samples(POLICY, List.of(digest("u-1")), notBefore);
    }

    @Test void aSampledRuleReportsItsWindowMarkersAndEvidenceAgeInCheckPointWords() {
        // Four SAMPLED collections six hours apart, the newest 2 hours ago; one NOT_SAMPLED between them says "no sample at that time".
        var headers = List.of(header(1, 20, "SAMPLED", null), header(2, 14, "SAMPLED", null), header(3, 8, "NOT_SAMPLED", "HITS_NOT_COLLECTED"),
            header(4, 2, "SAMPLED", null));
        var samples = List.of(sample(1, 20, 7, "FIRST_SAMPLE"), sample(2, 14, 7, "CONTINUES"), sample(4, 2, 3, "HITS_DECREASED"));
        when(repository.headers(eq(POLICY), any())).thenReturn(headers);
        when(repository.samples(eq(POLICY), anyCollection(), any())).thenReturn(Map.of(digest("u-1"), samples));
        var answer = json(model(true).build(snapshot("CP", "u-1"), refs("rule-1"), NOW));

        assertEquals("READ", answer.path("sampleState").asText());
        assertEquals("RETENTION_PERIOD_TOTAL", answer.path("counterQuantity").asText());
        assertEquals(3, answer.path("collections").path("sampled").asInt());
        assertEquals(1, answer.path("collections").path("notSampled").asInt());
        assertEquals("HITS_NOT_COLLECTED", answer.path("collections").path("notSampledReasons").get(0).path("sampleReason").asText());
        assertEquals(2 * 3600, answer.path("collections").path("evidenceAgeSeconds").asInt());
        var rule = answer.path("rules").get(0);
        assertEquals("rule-1", rule.path("ruleId").asText());
        assertEquals("SAMPLES", rule.path("ruleSampleState").asText());
        assertEquals(3, rule.path("sampleCount").asInt());
        assertEquals(1, rule.path("targetsCovered").asInt());
        assertEquals(1, rule.path("windowBreakCount").asInt());
        assertEquals(2 * 3600, rule.path("evidenceAgeSeconds").asInt());
        assertEquals(ago(2).toString(), rule.path("newestEvidenceAt").asText());
        assertEquals(ago(2).toString(), rule.path("windowStartAt").asText(), "the HITS_DECREASED sample starts a new window of length zero");
        assertEquals(0, rule.path("windowSeconds").asInt());
        assertEquals("INDICATED", rule.path("sampleGrade").asText(), "Check Point never reaches SUPPORTED");
        assertEquals(List.of("FIRST_SAMPLE", "CONTINUES", "HITS_DECREASED"),
            List.of(rule.path("sampleMarkers").get(0).path("sampleMarker").asText(), rule.path("sampleMarkers").get(1).path("sampleMarker").asText(),
                rule.path("sampleMarkers").get(2).path("sampleMarker").asText()));
        String text = answer.toString().toLowerCase(Locale.ROOT);
        assertFalse(text.contains("reset"), "a Check Point window is a retention-period total, never a reset claim: " + text);
        assertTrue(answer.path("counterWording").asText().contains("retention-period total"));
    }

    @Test void aLongContinuingWindowStillGradesIndicatedForCheckPoint() {
        var headers = new java.util.ArrayList<Header>();
        var samples = new java.util.ArrayList<Sample>();
        for (int i = 1; i <= 40; i++) {
            long hoursAgo = (40 - i) * 12L + 1;
            headers.add(header(i, hoursAgo, "SAMPLED", null));
            samples.add(sample(i, hoursAgo, 0, i == 1 ? "FIRST_SAMPLE" : "CONTINUES"));
        }
        when(repository.headers(eq(POLICY), any())).thenReturn(headers);
        when(repository.samples(eq(POLICY), anyCollection(), any())).thenReturn(Map.of(digest("u-1"), samples));
        var rule = json(model(true).build(snapshot("CP", "u-1"), refs("rule-1"), NOW)).path("rules").get(0);
        assertEquals("SAMPLES", rule.path("ruleSampleState").asText());
        assertEquals(19.5, rule.path("windowDays").asDouble(), 0.01);
        assertEquals("INDICATED", rule.path("sampleGrade").asText());
        assertEquals(0, rule.path("windowBreakCount").asInt());
    }

    @Test void aMissingSampleIsUnknownNeverUnused() {
        when(repository.headers(eq(POLICY), any())).thenReturn(List.of(header(1, 5, "SAMPLED", null)));
        when(repository.samples(eq(POLICY), anyCollection(), any())).thenReturn(Map.of());
        var rule = json(model(true).build(snapshot("CP", "u-1"), refs("rule-1"), NOW)).path("rules").get(0);
        assertEquals("NO_SAMPLES", rule.path("ruleSampleState").asText());
        assertEquals("UNKNOWN", rule.path("sampleGrade").asText());
        assertEquals(0, rule.path("sampleCount").asInt());
        assertFalse(rule.has("windowSeconds"));
        assertFalse(rule.toString().toLowerCase(Locale.ROOT).contains("unused"));
    }

    @Test void aRuleWhoseKeyIsNotUniqueIsNotComparableAndIsNeverQueried() {
        // Two rules with the same uuid: the history key is shared, so neither is an identity (no guess).
        when(repository.headers(eq(POLICY), any())).thenReturn(List.of());
        when(repository.samples(eq(POLICY), anyCollection(), any())).thenReturn(Map.of());
        var answer = json(model(true).build(snapshot("CP", "u-same", "u-same", "u-2"), refs("rule-1", "rule-3"), NOW));
        assertEquals("ID_NOT_COMPARABLE", answer.path("rules").get(0).path("ruleSampleState").asText());
        assertEquals("UNKNOWN", answer.path("rules").get(0).path("sampleGrade").asText());
        assertEquals("NO_SAMPLES", answer.path("rules").get(1).path("ruleSampleState").asText());
        verify(repository).samples(eq(POLICY), eq(List.of(digest("u-2"))), any());
    }

    @Test void anUnreadableTableIsUnavailableNeverEmpty() {
        when(repository.headers(eq(POLICY), any())).thenThrow(new IllegalStateException("relation policy-synthetic-1 192.0.2.9"));
        var answer = json(model(true).build(snapshot("CP", "u-1"), refs("rule-1"), NOW));
        assertEquals("UNAVAILABLE", answer.path("sampleState").asText());
        assertEquals(0, answer.path("rules").size());
        assertFalse(answer.toString().contains("192.0.2.9"));
    }

    @Test void moreRulesThanTheCapAreCountedNotListed() {
        String[] uuids = new String[25];
        String[] ids = new String[25];
        for (int i = 0; i < 25; i++) { uuids[i] = "u-" + i; ids[i] = "rule-" + (i + 1); }
        when(repository.headers(eq(POLICY), any())).thenReturn(List.of());
        when(repository.samples(eq(POLICY), anyCollection(), any())).thenReturn(Map.of());
        var answer = json(model(true).build(snapshot("CP", uuids), refs(ids), NOW));
        assertEquals(PolicyInsightCounterSamples.RULE_CAP, answer.path("rules").size());
        assertEquals(5, answer.path("moreRules").asInt());
    }

    @Test void theAiviewProjectionKeepsClosedWordsAndNumbersAndWithholdsAnythingElse() {
        var headers = List.of(header(1, 20, "SAMPLED", null), header(2, 8, "NOT_SAMPLED", "DAILY_CAP"), header(3, 2, "SAMPLED", null));
        var samples = List.of(sample(1, 20, 7, "FIRST_SAMPLE"), sample(3, 2, 7, "CONTINUES"));
        when(repository.headers(eq(POLICY), any())).thenReturn(headers);
        when(repository.samples(eq(POLICY), anyCollection(), any())).thenReturn(Map.of(digest("u-1"), samples));
        Map<String, Object> answer = model(true).build(snapshot("CP", "u-1"), refs("rule-1"), NOW);
        var masked = json(PolicyPrivacy.mask(answer, "counterSamples", NAMES, IPS));
        assertEquals(json(answer), masked, "every key of the answer is a closed word, a count, an opaque rule id or an evidence time");

        // A planted value under a closed key reads as the weakest word; a planted free key is withheld or pseudonymised, never shown.
        String planted = "FW-TANGO-04-PLANTED-" + "x1f3a";
        Map<String, Object> hostile = new java.util.LinkedHashMap<>(answer);
        hostile.put("sampleState", planted);
        hostile.put("counterQuantity", planted);
        hostile.put("counterWording", planted);
        var rule = new java.util.LinkedHashMap<>((Map<String, Object>) ((List<?>) answer.get("rules")).get(0));
        rule.put("ruleSampleState", planted);
        rule.put("sampleGrade", planted);
        rule.put("ruleKeyDigest", planted);
        hostile.put("rules", List.of(rule));
        String shown = PolicyPrivacy.mask(hostile, "counterSamples", NAMES, IPS).toString();
        assertFalse(shown.contains(planted), shown);
        var hostileMasked = json(PolicyPrivacy.mask(hostile, "counterSamples", NAMES, IPS));
        assertEquals("UNAVAILABLE", hostileMasked.path("sampleState").asText());
        assertEquals("RETENTION_PERIOD_TOTAL", hostileMasked.path("counterQuantity").asText());
        assertEquals("ID_NOT_COMPARABLE", hostileMasked.path("rules").get(0).path("ruleSampleState").asText());
        assertEquals("UNKNOWN", hostileMasked.path("rules").get(0).path("sampleGrade").asText());
    }

    @Test void noRuleKeyTargetPolicyIdOrDigestEverLeavesTheReadModel() {
        when(repository.headers(eq(POLICY), any())).thenReturn(List.of(header(1, 2, "SAMPLED", null)));
        when(repository.samples(eq(POLICY), anyCollection(), any())).thenReturn(Map.of(digest("u-1"), List.of(sample(1, 2, 4, "FIRST_SAMPLE"))));
        String text = json(model(true).build(snapshot("CP", "u-1"), refs("rule-1"), NOW)).toString();
        for (String forbidden : List.of(POLICY, digest("u-1"), "t".repeat(64), "uuid:u-1", "FW-TANGO-04-RULE-1", "ruleKey", "targetRef", "rule_key", "target_ref"))
            assertFalse(text.contains(forbidden), forbidden);
    }
}
