package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.Row;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.RuleTrace;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static com.securityexpert.nexus.ui2.service.policy.PolicyInsightsPanTest.PROF_A;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.ZA;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.ZC;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panRule;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panSnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.junit.jupiter.api.Test;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.*;

/**
 * Policy Insights S9 (POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md section 4): the insight detail names the newest recorded
 * change of each rule the insight names, from stored history only, in one read, never as a cause, masked for AIView.
 * Synthetic data only; every time is a fixed stored string, never the clock.
 */
class PolicyInsightChangeTraceTest {
    static final String POLICY = PolicyUnionCoverTest.PAN_ID;
    static final String META = "{\"vendor\":\"PAN\",\"name\":\"Synthetic policy\",\"targets\":[]}";
    static final String STAMP = "2026-11-20T08:30:00.000000Z";
    static final String COLLECTED = "2026-11-20T09:00:00.000000Z";
    static final String BASELINE = "2026-10-01T06:00:00.000000Z";
    static final String PLANTED_ACTOR = "adm.planted.tango";

    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final PolicyChangeRepository repository = mock(PolicyChangeRepository.class);
    final PolicyChangeActorRepository actors = mock(PolicyChangeActorRepository.class);
    final PolicyChangesService changes = new PolicyChangesService(repository, mapper, names, ips, actors);

    static String key(String ruleId) { return "uuid:uuid-" + ruleId; }
    static Row row(long revision, String ruleId, String type, String time, boolean observed, String actor, String fields) {
        return new Row(revision, POLICY, ruleId, key(ruleId), type, time, observed, actor, fields, META, null, null, false, COLLECTED, false);
    }
    static final String ACTION_CHANGED = "[{\"field\":\"action\",\"before\":\"allow\",\"after\":\"deny\"},{\"field\":\"source\",\"before\":null,\"after\":{\"refs\":[]}}]";
    static List<PolicyInsights.RuleRef> refs(String... ids) {
        var out = new ArrayList<PolicyInsights.RuleRef>();
        for (int i = 0; i < ids.length; i++) out.add(new PolicyInsights.RuleRef(ids[i], i + 1, "OBJ-RULE-" + ids[i], "subject"));
        return out;
    }
    static PolicySnapshot rulesSnapshot(int count) {
        var rules = new ArrayList<PolicySnapshot.Rule>();
        for (int i = 1; i <= count; i++) rules.add(panRule("r" + i, i, "allow", List.of(ZA), List.of(ZC), "h" + i, "any", "svc-p1", PROF_A));
        return panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase", rules.toArray(new PolicySnapshot.Rule[0])));
    }
    JsonNode json(Object body) { return mapper.valueToTree(body); }
    JsonNode masked(Object body) { return json(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips)); }

    @Test void eachRuleReadsItsNewestChangeOrTheClosedReasonThereIsNone() {
        when(repository.latestPerRule(eq(POLICY), anyCollection())).thenReturn(Map.of(
            key("r1"), new RuleTrace(3, BASELINE, row(40, "r1", "modified", STAMP, false, "adm.synthetic.one", ACTION_CHANGED)),
            key("r2"), new RuleTrace(1, BASELINE, null)));
        var trace = json(PolicyInsightChangeTrace.build(changes, rulesSnapshot(3), refs("r1", "r2", "r3")));
        assertEquals("READ", trace.path("traceState").asText());
        assertEquals(0, trace.path("moreRules").asInt());
        var rules = trace.path("rules");
        assertEquals(3, rules.size());
        assertEquals("r1", rules.get(0).path("ruleId").asText());
        assertEquals("CHANGE_RECORDED", rules.get(0).path("ruleTraceState").asText());
        assertEquals("modified", rules.get(0).path("changeType").asText());
        assertEquals(STAMP, rules.get(0).path("changedAt").asText());
        assertEquals("VENDOR_STAMP", rules.get(0).path("changedAtBasis").asText());
        assertEquals(List.of("action", "source"), List.of(rules.get(0).path("changedFields").get(0).asText(), rules.get(0).path("changedFields").get(1).asText()));
        assertEquals("adm.synthetic.one", rules.get(0).path("actorName").asText());
        assertEquals("VENDOR_STAMPED", rules.get(0).path("attributionState").asText());
        assertEquals("NO_CHANGE_SINCE_FIRST_COLLECTION", rules.get(1).path("ruleTraceState").asText());
        assertEquals(BASELINE, rules.get(1).path("firstCollectionAt").asText());
        assertFalse(rules.get(1).has("changeType"), "a baseline capture is never shown as a change");
        assertEquals("NO_HISTORY", rules.get(2).path("ruleTraceState").asText());
        // Values before and after a change never travel: only field names.
        assertFalse(trace.toString().contains("deny"));
    }

    @Test void aTimeObservedAtCollectionIsSaidSoAndAnUnattributedActorKeepsItsClosedReason() {
        when(repository.latestPerRule(eq(POLICY), anyCollection())).thenReturn(Map.of(
            key("r1"), new RuleTrace(2, BASELINE, row(41, "r1", "added", COLLECTED, true, null, "[{\"field\":\"name\",\"before\":null,\"after\":\"x\"}]"))));
        var entry = json(PolicyInsightChangeTrace.build(changes, rulesSnapshot(1), refs("r1"))).path("rules").get(0);
        assertEquals("OBSERVED_AT_COLLECTION", entry.path("changedAtBasis").asText());
        assertEquals(COLLECTED, entry.path("changedAt").asText());
        assertTrue(entry.path("actorName").isNull());
        assertEquals("UNKNOWN", entry.path("attributionState").asText());
        assertEquals("NO_LINK_RECORDED", entry.path("actorReason").asText());
    }

    @Test void oneHistoryReadServesEveryInvolvedRuleAndNoRuleIsReadOnItsOwn() {
        when(repository.latestPerRule(eq(POLICY), anyCollection())).thenReturn(Map.of());
        PolicyInsightChangeTrace.build(changes, rulesSnapshot(6), refs("r1", "r2", "r3", "r4", "r5", "r6"));
        verify(repository, times(1)).latestPerRule(eq(POLICY), anyCollection());
        verify(repository, never()).rows(any(), org.mockito.ArgumentMatchers.anyLong(), any());
    }

    @Test void atMostTwentyRulesAreTracedAndTheRestAreCounted() {
        when(repository.latestPerRule(eq(POLICY), anyCollection())).thenReturn(Map.of());
        var ids = new String[27];
        for (int i = 0; i < ids.length; i++) ids[i] = "r" + (i + 1);
        var trace = json(PolicyInsightChangeTrace.build(changes, rulesSnapshot(27), refs(ids)));
        assertEquals(20, trace.path("rules").size());
        assertEquals(7, trace.path("moreRules").asInt());
        assertEquals("r20", trace.path("rules").get(19).path("ruleId").asText());
        var asked = org.mockito.ArgumentCaptor.forClass(Collection.class);
        verify(repository).latestPerRule(eq(POLICY), asked.capture());
        assertEquals(20, asked.getValue().size(), "only the traced rules are asked for");
    }

    @Test void aRuleWhoseIdentityCannotBeProvenIsNotComparableAndIsNeverAsked() {
        // Two rules carry the same history key, so the writer skipped both: no row could belong to either.
        var twin = panRule("r1", 2, "allow", List.of(ZA), List.of(ZC), "h2", "any", "svc-p1", PROF_A);
        var one = panRule("r1", 1, "allow", List.of(ZA), List.of(ZC), "h1", "any", "svc-p1", PROF_A);
        var snapshot = panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase", one, twin));
        var trace = json(PolicyInsightChangeTrace.build(changes, snapshot, refs("r1", "not-in-snapshot")));
        assertEquals("READ", trace.path("traceState").asText());
        assertEquals("ID_NOT_COMPARABLE", trace.path("rules").get(0).path("ruleTraceState").asText());
        assertEquals("ID_NOT_COMPARABLE", trace.path("rules").get(1).path("ruleTraceState").asText());
        verify(repository, never()).latestPerRule(any(), anyCollection());
    }

    @Test void anUnreadableHistoryAnswersUnknownForTheWholeTraceNeverAnEmptyList() {
        when(repository.latestPerRule(eq(POLICY), anyCollection())).thenThrow(new IllegalStateException("history unavailable"));
        var trace = json(PolicyInsightChangeTrace.build(changes, rulesSnapshot(2), refs("r1", "r2")));
        assertEquals("UNKNOWN", trace.path("traceState").asText());
        assertEquals(0, trace.path("rules").size());
        // A trace that was never read says so the same way.
        assertEquals("UNKNOWN", json(PolicyInsightChangeTrace.build(null, rulesSnapshot(1), refs("r1"))).path("traceState").asText());
    }

    @Test void theDetailCarriesTheTraceAndAiviewSeesItMaskedWithNoPlantedName() {
        var snapshot = PolicyInsightsPanTest.shadowPackage();
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips, Clock.fixed(NOW, ZoneOffset.UTC)).useChangeTrace(changes);
        var list = json(query.insights(snapshot, 0, "", "", 90).body()).path("insights");
        String insightId = null;
        for (JsonNode insight : list) {
            var ids = new HashSet<String>();
            insight.path("rules").forEach(r -> ids.add(r.path("ruleId").asText()));
            if (ids.containsAll(Set.of("r1", "r2"))) { insightId = insight.path("insightId").asText(); break; }
        }
        assertNotNull(insightId, "the shadow insight names both rules");
        when(repository.latestPerRule(eq(POLICY), anyCollection())).thenReturn(Map.of(
            key("r1"), new RuleTrace(2, BASELINE, row(40, "r1", "modified", STAMP, false, PLANTED_ACTOR, ACTION_CHANGED)),
            key("r2"), new RuleTrace(1, BASELINE, null)));
        var rawBody = query.insightDetail(snapshot, insightId, 90).orElseThrow().body();
        var raw = json(rawBody);
        assertTrue(raw.toString().contains(PLANTED_ACTOR), "the raw answer carries the planted actor, so the check below is not vacuous");
        assertEquals("READ", raw.path("changeTrace").path("traceState").asText());
        var body = masked(rawBody);
        assertFalse(body.toString().contains(PLANTED_ACTOR));
        assertFalse(body.toString().contains("Synthetic policy"));
        var trace = body.path("changeTrace");
        assertEquals("READ", trace.path("traceState").asText());
        JsonNode changed = null, baseline = null;
        for (JsonNode entry : trace.path("rules")) {
            if (entry.path("ruleId").asText().equals("r1")) changed = entry;
            if (entry.path("ruleId").asText().equals("r2")) baseline = entry;
        }
        assertNotNull(changed); assertNotNull(baseline);
        assertEquals("CHANGE_RECORDED", changed.path("ruleTraceState").asText());
        assertEquals(names.maskPolicyName("last-modifier", PLANTED_ACTOR), changed.path("actorName").asText());
        assertEquals("VENDOR_STAMP", changed.path("changedAtBasis").asText());
        assertEquals(java.time.Instant.parse(STAMP).toString(), changed.path("changedAt").asText());
        assertEquals("NO_CHANGE_SINCE_FIRST_COLLECTION", baseline.path("ruleTraceState").asText());
        assertEquals(java.time.Instant.parse(BASELINE).toString(), baseline.path("firstCollectionAt").asText());
        verify(repository, times(1)).latestPerRule(eq(POLICY), anyCollection());
    }

    @Test void aDetailWithoutAHistoryReaderAnswersUnknownNotAnEmptyList() {
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips, Clock.fixed(NOW, ZoneOffset.UTC));
        var snapshot = PolicyInsightsPanTest.shadowPackage();
        var id = json(query.insights(snapshot, 0, "", "", 90).body()).path("insights").get(0).path("insightId").asText();
        var trace = json(query.insightDetail(snapshot, id, 90).orElseThrow().body()).path("changeTrace");
        assertEquals("UNKNOWN", trace.path("traceState").asText());
        assertEquals(0, trace.path("rules").size());
    }
}
