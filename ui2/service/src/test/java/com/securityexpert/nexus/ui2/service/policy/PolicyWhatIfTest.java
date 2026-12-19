package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * Policy Insights cleanup step 5 (Flow 10, Q32): the pre-change what-if check, over synthetic Check Point packages. Documentation
 * addresses (192.0.2.0/24, 198.51.100.0/24) and masked rule names only. The snapshot's rules 192.0.2.0/25 ("lo") and 192.0.2.128/25
 * ("hi") together make 192.0.2.0/24 ("net").
 */
class PolicyWhatIfTest {
    static PolicyWhatIf.Analysis analyze(PolicySnapshot snapshot, boolean hypothetical) {
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, 250000);
        return new PolicyWhatIf.Analysis(PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90), hygiene);
    }

    static final PolicyWhatIf.ZoneCheck COMPLIANT = (s, id, masked) -> new LinkedHashMap<>(Map.of("state", "COMPLIANT"));

    static Map<String, Object> assess(PolicySnapshot snapshot, Map<String, Object> request) {
        return PolicyWhatIf.assess(snapshot, PolicyWhatIf.parse(request), PolicyWhatIfTest::analyze, COMPLIANT, false);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> check(Map<String, Object> body, String name) { return (Map<String, Object>) ((Map<String, Object>) body.get("checks")).get(name); }

    static PolicySnapshot twoRules() {
        return PolicyMergeTest.snapshot(cpSection("s1", null,
            PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "lo", "other", "svc-http", "any"),
            PolicyMergeTest.ruleWithCells("r2", 2, "Accept", "hi", "other", "svc-http", "any")));
    }

    static Map<String, Object> request(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) out.put((String) pairs[i], pairs[i + 1]);
        return out;
    }

    @Test void theCandidateIsInsertedAtThePositionAndLaterNumbersShiftWhileTheStoredSnapshotStaysAsItWas() {
        var base = twoRules();
        var built = PolicyWhatIf.build(base, PolicyWhatIf.parse(request("placement", "ABOVE", "anchorRule", "2", "source", List.of("net"))));
        var rules = built.snapshot().sections().get(0).rules();
        assertEquals(List.of("r1", built.ruleId(), "r2"), rules.stream().map(Rule::id).toList());
        assertEquals(List.of(1, 2, 3), rules.stream().map(Rule::number).toList(), "strictly increasing, as the layer check needs");
        assertEquals(2, base.sections().get(0).rules().size(), "the stored snapshot is never touched");
        assertEquals(List.of(1, 2), base.sections().get(0).rules().stream().map(Rule::number).toList());

        var top = PolicyWhatIf.build(base, PolicyWhatIf.parse(request()));
        assertEquals(List.of(top.ruleId(), "r1", "r2"), top.snapshot().sections().get(0).rules().stream().map(Rule::id).toList());
        assertEquals(List.of(1, 2, 3), top.snapshot().sections().get(0).rules().stream().map(Rule::number).toList());

        var bottom = PolicyWhatIf.build(base, PolicyWhatIf.parse(request("placement", "BOTTOM")));
        assertEquals(List.of("r1", "r2", bottom.ruleId()), bottom.snapshot().sections().get(0).rules().stream().map(Rule::id).toList());
        assertEquals(3, bottom.number());
    }

    @Test void aCandidateCoveredByTwoEarlierRulesTogetherIsAlreadyCovered() {
        var body = assess(twoRules(), request("placement", "BOTTOM", "source", List.of("net"), "destination", List.of("other"), "service", List.of("svc-http")));
        var reach = check(body, "reachability");
        assertEquals("COVERED_BY_SEVERAL_RULES", reach.get("state"));
        assertEquals("ALREADY_COVERED", body.get("headline"));
        @SuppressWarnings("unchecked") var rows = (List<Map<String, Object>>) reach.get("rules");
        assertEquals(Set.of("r1", "r2"), new HashSet<>(rows.stream().map(r -> (String) r.get("ruleId")).toList()));
        assertEquals(List.of(1, 2), rows.stream().map(r -> (Integer) r.get("number")).sorted().toList(), "stored rule numbers, not the shifted ones");
    }

    @Test void aDropCandidateBehindAnAcceptRuleThatCoversItIsAConflictNotAlreadyCovered() {
        var snapshot = PolicyMergeTest.snapshot(cpSection("s1", null,
            PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "net", "other", "svc-http", "any")));
        var body = assess(snapshot, request("placement", "BOTTOM", "action", "drop", "source", List.of("lo"), "destination", List.of("other"), "service", List.of("svc-http")));
        assertEquals("CONFLICT", check(body, "reachability").get("state"));
        assertEquals("CONFLICTS_WITH_EARLIER_RULE", body.get("headline"));
    }

    @Test void aCandidateThatDiffersFromAnAdjacentRuleInOneCellOffersTheMergeAlternative() {
        var body = assess(twoRules(), request("placement", "BELOW", "anchorRule", "r1", "source", List.of("hi-a"), "destination", List.of("other"), "service", List.of("svc-http")));
        var merge = check(body, "mergeAlternative");
        // r1 (lo) and the candidate (hi-a, inside hi) differ in the source cell only and sit next to each other.
        assertEquals("AVAILABLE", merge.get("state"));
        assertEquals("source", merge.get("differingCell"));
        @SuppressWarnings("unchecked") var rows = (List<Map<String, Object>>) merge.get("rules");
        assertEquals("r1", rows.get(0).get("ruleId"));
    }

    @Test void aBroadCandidateAtTheTopNewlyShadowsTheRulesBehindIt() {
        var body = assess(twoRules(), request("placement", "TOP", "source", List.of("any"), "destination", List.of("any"), "service", List.of("any")));
        var down = check(body, "downstream");
        assertEquals(2, down.get("newlyAffected"));
        @SuppressWarnings("unchecked") var rows = (List<Map<String, Object>>) down.get("rules");
        assertEquals(List.of("r1", "r2"), rows.stream().map(r -> (String) r.get("ruleId")).sorted().toList());
        assertEquals("SHADOWS_LATER_RULES", body.get("headline"));
        var breadth = check(body, "breadth");
        assertEquals(true, breadth.get("anyService"));
        assertEquals(List.of(), breadth.get("highRiskServices"), "Any service is a separate breadth reason, not a port entry");
        @SuppressWarnings("unchecked") var candidate = (Map<String, Object>) body.get("candidate");
        assertTrue(((List<?>) candidate.get("notes")).contains("ANY_ANY_ANY_ACCEPT"), "warned, not refused");
    }

    @Test void theHighRiskServiceTableIsExactlyTheFiveRatifiedPortsAndNothingElse() {
        assertEquals(new TreeSet<>(Set.of("tcp/21", "tcp/23", "tcp/80", "tcp/8080", "tcp/389")), new TreeSet<>(PolicyWhatIf.RISKY_SERVICES.keySet()));
        var body = assess(twoRules(), request("placement", "BOTTOM", "source", List.of("net"), "destination", List.of("other"),
            "service", List.of("tcp/20-25", "tcp/8100-8200", "udp/21", "tcp/22", "tcp/3389", "tcp/389")));
        @SuppressWarnings("unchecked") var services = (List<Map<String, Object>>) check(body, "breadth").get("highRiskServices");
        assertEquals(List.of("tcp/21", "tcp/23", "tcp/389"), services.stream().map(r -> (String) r.get("service")).toList(), "udp, ssh, rdp and 8100-8200 are not in the table");
        assertEquals(List.of("FTP", "Telnet", "LDAP"), services.stream().map(r -> (String) r.get("label")).toList());
        var http = assess(twoRules(), request("placement", "BOTTOM", "source", List.of("net"), "destination", List.of("other"), "service", List.of("svc-http", "tcp/8080")));
        @SuppressWarnings("unchecked") var httpServices = (List<Map<String, Object>>) check(http, "breadth").get("highRiskServices");
        assertEquals(List.of("tcp/80", "tcp/8080"), httpServices.stream().map(r -> (String) r.get("service")).toList(), "a stored service object is read too");
    }

    @Test void anEntryThatIsNeitherAStoredObjectNorAReadableLiteralIsUnresolvedAndNeverGuessed() {
        var body = assess(twoRules(), request("placement", "BOTTOM", "source", List.of("999.1.1.1"), "destination", List.of("no-such-object"), "service", List.of("tcp/99999")));
        @SuppressWarnings("unchecked") var candidate = (Map<String, Object>) body.get("candidate");
        @SuppressWarnings("unchecked") var resolution = (Map<String, Object>) candidate.get("resolution");
        assertEquals(3, resolution.get("unresolved"));
        var notes = (List<?>) candidate.get("notes");
        assertTrue(notes.contains("LITERAL_NOT_UNDERSTOOD") && notes.contains("OBJECT_NOT_FOUND"), notes.toString());
        assertEquals("NOT_EVALUABLE", check(body, "reachability").get("state"), "never read as not covered");
        assertFalse(body.toString().contains("999.1.1.1") || body.toString().contains("no-such-object"), "the candidate's values are never echoed");
    }

    @Test void aMalformedRequestIsRefusedWithAClosedCodeAndAPolicyGroundInputIsNot() {
        for (Map<String, Object> bad : List.of(request("surprise", 1), request("placement", "MIDDLE"), request("placement", "ABOVE"),
                request("action", "permit"), request("source", "not-a-list"), request("source", List.of(1)), request("source", Collections.nCopies(51, "any")))) {
            var invalid = assertThrows(PolicyWhatIf.Invalid.class, () -> PolicyWhatIf.parse(bad), bad.toString());
            assertEquals("WHAT_IF_REQUEST_INVALID", invalid.code());
        }
        assertEquals("WHAT_IF_ANCHOR_NOT_FOUND", assertThrows(PolicyWhatIf.Invalid.class,
            () -> PolicyWhatIf.build(twoRules(), PolicyWhatIf.parse(request("placement", "ABOVE", "anchorRule", "no-such-rule")))).code());
        assertDoesNotThrow(() -> assess(twoRules(), request("source", List.of("any"), "destination", List.of("any"), "service", List.of("any"))));
    }

    @Test void theZoneMatrixAnswerIsCarriedAsIsAndAMissingCheckIsNeverCompliant() {
        ZoneCheckStub violation = new ZoneCheckStub(Map.of("state", "VIOLATION", "severity", "HIGH"));
        var body = PolicyWhatIf.assess(twoRules(), PolicyWhatIf.parse(request("placement", "BOTTOM", "source", List.of("net"))), PolicyWhatIfTest::analyze, violation, false);
        assertEquals("SEGMENTATION_VIOLATION", body.get("headline"));
        assertEquals(1, violation.calls);
        var none = PolicyWhatIf.assess(twoRules(), PolicyWhatIf.parse(request("placement", "TOP", "source", List.of("net"))), PolicyWhatIfTest::analyze, null, false);
        assertEquals("NOT_EVALUABLE", check(none, "zoneMatrix").get("state"));
        assertTrue(((List<?>) none.get("notEvaluated")).contains("zoneMatrix"));
    }

    static final class ZoneCheckStub implements PolicyWhatIf.ZoneCheck {
        final Map<String, Object> answer; int calls;
        ZoneCheckStub(Map<String, Object> answer) { this.answer = answer; }
        @Override public Map<String, Object> check(PolicySnapshot hypothetical, String candidateRuleId, boolean masked) {
            calls++;
            assertTrue(hypothetical.sections().stream().flatMap(s -> s.rules().stream()).anyMatch(r -> r.id().equals(candidateRuleId)), "the candidate is in the snapshot the matrix reads");
            return new LinkedHashMap<>(answer);
        }
    }

    @Test void theDigestIsStableForTheSameInputAndChangesWithTheCandidate() {
        var request = request("placement", "BOTTOM", "source", List.of("net"), "destination", List.of("other"), "service", List.of("svc-http"));
        var a = assess(twoRules(), request);
        var b = assess(twoRules(), request);
        assertEquals(a.get("digest"), b.get("digest"));
        assertEquals(64, ((String) a.get("digest")).length());
        var c = assess(twoRules(), request("placement", "TOP", "source", List.of("net"), "destination", List.of("other"), "service", List.of("svc-http")));
        assertNotEquals(a.get("digest"), c.get("digest"));
    }

    @Test void theServiceEndToEndRunsTheHypotheticalAnalysisOutsideTheCachesAndMasksForAiview() {
        var mapper = new ObjectMapper();
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);
        var snapshot = twoRules();
        var body = query.whatIf(snapshot, request("placement", "TOP", "source", List.of("any"), "destination", List.of("any"), "service", List.of("any")), null, false).body();
        JsonNode raw = mapper.valueToTree(body).path("whatIf");
        assertEquals("SHADOWS_LATER_RULES", raw.path("headline").asText());
        assertEquals(2, raw.path("checks").path("downstream").path("newlyAffected").asInt());
        assertTrue(raw.toString().contains("OBJ-RULE-r1"), "an unmasked caller reads the rule label");
        // The stored snapshot's own analysis is untouched: it still has no shadowed rule.
        assertEquals(0, mapper.valueToTree(query.insights(snapshot, 0, "I1", "", 90).body()).path("total").asInt());

        @SuppressWarnings("unchecked") Map<String, Object> maskedBody = (Map<String, Object>) PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips);
        JsonNode masked = mapper.valueToTree(maskedBody).path("whatIf");
        assertEquals("SHADOWS_LATER_RULES", masked.path("headline").asText());
        assertEquals(2, masked.path("checks").path("downstream").path("newlyAffected").asInt());
        assertFalse(masked.toString().contains("OBJ-RULE-"), "rule names are pseudonymised for aiview");
        assertFalse(masked.toString().contains("192.0.2") || masked.toString().contains("198.51.100"));
        assertEquals(raw.path("digest").asText(), masked.path("digest").asText());
        assertTrue(masked.path("checks").path("downstream").path("rules").get(0).path("name").asText().startsWith("RULE-"), masked.toString());

        String csv = new String(query.whatIfCsv(snapshot, request("placement", "TOP", "source", List.of("any")), null, true), java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(csv.startsWith(PolicyWhatIf.CSV_HEADER));
        assertFalse(csv.contains("OBJ-RULE-"));
        assertTrue(csv.contains("Digest (SHA-256 of this assessment)"));
    }

    @Test void anUnsupportedVendorAnswersSupportedFalseNeverAnEmptyList() {
        var base = twoRules();
        var meta = base.metadata();
        var asa = new PolicySnapshot(new Metadata(meta.id(), meta.sourceId(), meta.sourceName(), "ASA", meta.containerId(), meta.containerName(), meta.name(),
            meta.collectedAt(), meta.artefactRef(), meta.targets()), base.sections(), base.objects(), base.failures());
        var body = assess(asa, request());
        assertEquals(false, body.get("supported"));
    }
}
