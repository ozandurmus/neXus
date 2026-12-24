package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * The label filter of Policy &gt; Insights and risky rules (PO 2026-12-23): the {@code labels=} values, the refused ones, the
 * filtered hygiene summary and risky rules, and that an answer without a chosen label is the one it was. The matching SQL is
 * PolicyLabelMatchPostgresTest. Synthetic data only.
 */
class PolicyLabelFilteredReadsTest {
    static final String PURPOSE = "10000000-0000-0000-0000-000000000001", ENVIRONMENT = "10000000-0000-0000-0000-000000000002";
    static final String DMZ = "20000000-0000-0000-0000-000000000001", DB = "20000000-0000-0000-0000-000000000002";
    static final String PRODUCTION = "20000000-0000-0000-0000-000000000003", GONE = "20000000-0000-0000-0000-000000000009";

    private final ObjectMapper mapper = new ObjectMapper();
    private final PolicyQueryService query = spy(new PolicyQueryService(mock(TransactionBoundary.class), mapper, new TopologyNamePseudonymizer(new byte[32])));

    static Map<String, Object> catalog() {
        return Map.of("groups", List.of(
            Map.of("id", PURPOSE, "name", "Purpose", "labels", List.of(Map.of("id", DMZ, "name", "DMZ"), Map.of("id", DB, "name", "DB"))),
            Map.of("id", ENVIRONMENT, "name", "Environment", "labels", List.of(Map.of("id", PRODUCTION, "name", "Production")))));
    }

    /** A filter whose matching read keeps exactly {@code kept}. */
    static PolicyLabelFilter keeping(Set<String> kept) {
        return new PolicyLabelFilter(masked -> catalog(), (population, labels, groups) -> {
            Set<String> out = new LinkedHashSet<>(population);
            out.retainAll(kept);
            return out;
        });
    }

    static PolicyLabelFilter.Chosen chosen(String... kept) {
        return keeping(Set.of(kept)).choose(DMZ, false).orElseThrow();
    }

    @Test void theChosenValuesAreGroupedAndNamedAndNothingChosenIsNoFilter() {
        var asked = new ArrayList<Object>();
        var filter = new PolicyLabelFilter(masked -> { asked.add(masked); return catalog(); }, (population, labels, groups) -> {
            asked.add(labels);
            asked.add(groups);
            return Set.of();
        });
        assertTrue(filter.choose(null, false).isEmpty());
        assertTrue(filter.choose("", false).isEmpty());
        assertTrue(filter.choose(",,", false).isEmpty());
        assertEquals(List.of(), asked, "no label chosen: nothing is read");

        var chosen = filter.choose(PRODUCTION + "," + DB + "," + DMZ + "," + DB + ",none." + ENVIRONMENT, true).orElseThrow();
        assertEquals(List.of(PRODUCTION, DB, DMZ, "none." + ENVIRONMENT), chosen.values());
        assertEquals("Purpose: DMZ or DB; Environment: Production or not labelled", chosen.words());
        chosen.matching(List.of("p1"));
        assertEquals(List.of(true, List.of(DMZ, DB, PRODUCTION), List.of(ENVIRONMENT)), asked);
    }

    @Test void aValueThatNamesNoLabelOrGroupInUseIsRefusedAndNeverDropped() {
        var filter = keeping(Set.of());
        for (String bad : List.of(GONE, DMZ + "," + GONE, "none." + GONE, "DMZ", "none.", DMZ + "';--"))
            assertThrows(PolicyLabelFilter.UnknownLabel.class, () -> filter.choose(bad, false), bad);
        String tooMany = String.join(",", java.util.stream.IntStream.range(0, 101)
            .mapToObj(i -> String.format("30000000-0000-0000-0000-%012d", i)).toList());
        assertThrows(PolicyLabelFilter.UnknownLabel.class, () -> filter.choose(tooMany, false));
    }

    // ---- hygiene summary ---------------------------------------------------------------------------------------------

    private static Metadata meta(String id, String container, String collectedAt) {
        return new Metadata(id, "s1", "MGR-BRAVO-01", "PAN", container, "DOM-" + container, "POL-" + id, collectedAt, "artefact-" + collectedAt, List.of());
    }
    private static PolicySnapshot snapshot(Metadata meta, List<Rule> rules) {
        return new PolicySnapshot(meta, List.of(new Section("s1", "Pre rules", "Shared", null, rules)), PolicyHygieneTest.objects());
    }
    private static Rule disabled(String id) { return PolicyHygieneTest.rule(id, "net", "port", "allow", false); }

    private PolicyHygieneFleetSummary twoContainers() {
        var a = meta("p1", "c1", "2026-11-01T10:00:00Z");
        var b = meta("p2", "c1", "2026-11-05T10:00:00Z");
        var c = meta("p3", "c2", "2026-11-02T10:00:00Z");
        doReturn(List.of(a, b, c)).when(query).catalog();
        doReturn(Optional.of(snapshot(a, List.of(disabled("r1"))))).when(query).find("p1");
        doReturn(Optional.of(snapshot(b, List.of(disabled("r2"), disabled("r3"))))).when(query).find("p2");
        doReturn(Optional.of(snapshot(c, List.of(disabled("r4"))))).when(query).find("p3");
        var summary = new PolicyHygieneFleetSummary(query);
        while (summary.refreshNext()) { /* every container */ }
        return summary;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Map<String, Object> view) { return (List<Map<String, Object>>) view.get("containers"); }
    private static int number(Map<?, ?> counts, String key) { return ((Number) counts.get(key)).intValue(); }

    @Test void theFilteredSummaryHoldsOnlyMatchingPoliciesInRowsAndTotals() {
        var summary = twoContainers();
        var plain = summary.view();
        assertEquals(plain, summary.view(null), "no label chosen: the same answer");
        assertFalse(plain.containsKey("labelFilter"));
        assertEquals(4, plain.get("rules"));

        var view = summary.view(chosen("p1"));
        assertEquals(1, rows(view).size(), "a container with no matching policy is not listed");
        var row = rows(view).get(0);
        assertEquals("c1", row.get("containerId"));
        assertEquals(1, row.get("rules"));
        assertEquals("2026-11-01T10:00:00Z", row.get("snapshotAt"), "the age of the evidence that is counted, not of the policy left out");
        assertEquals(1, number((Map<?, ?>) row.get("counts"), "disabled"));
        assertEquals(1, number((Map<?, ?>) view.get("totals"), "disabled"));
        assertEquals(1, view.get("rules"));
        assertEquals(Map.of("values", List.of(DMZ), "policyIds", List.of("p1")), view.get("labelFilter"));

        var none = summary.view(chosen());
        assertEquals(List.of(), rows(none));
        assertEquals(0, none.get("rules"));
        assertEquals(0, none.get("pending"));
    }

    @Test void anUnanalysedMatchingContainerStaysPendingUnderAFilter() {
        var a = meta("p1", "c1", "2026-11-01T10:00:00Z");
        doReturn(List.of(a)).when(query).catalog();
        doReturn(Optional.of(snapshot(a, List.of(disabled("r1"))))).when(query).find(anyString());
        var view = new PolicyHygieneFleetSummary(query).view(chosen("p1"));
        assertEquals(1, view.get("pending"));
        assertEquals("PENDING", rows(view).get(0).get("state"));
        assertFalse(rows(view).get(0).containsKey("counts"));
    }

    // ---- risky rules and routes --------------------------------------------------------------------------------------

    private PolicySnapshot open(Metadata meta) {
        var snapshot = snapshot(meta, List.of(PolicyHygieneTest.rule("r1", "net", "port", "allow", true)));
        doReturn(Optional.of(snapshot)).when(query).find(meta.id());
        return snapshot;
    }

    @Test void riskyRulesOfAPolicyOutsideTheFilterHaveNoCountsAndOfOneInsideItAreUnchanged() {
        open(meta("p1", "c1", "2026-11-01T10:00:00Z"));
        var request = mock(HttpServletRequest.class);
        var controller = new PolicyController(query);
        var plain = (PolicyResponse) controller.riskyRules("p1", "ANY_SOURCE", "MEMBERS", 0, "", 90, "", request).getBody();
        byte[] plainCsv = (byte[]) controller.riskyRulesCsv("p1", "ANY_SOURCE", "MEMBERS", "", 90, "", request).getBody();

        controller.setPolicyLabelFilter(keeping(Set.of("p1")));
        var in = (PolicyResponse) controller.riskyRules("p1", "ANY_SOURCE", "MEMBERS", 0, "", 90, DMZ, request).getBody();
        Map<String, Object> withoutEcho = new LinkedHashMap<>(in.body());
        assertEquals(Map.of("values", List.of(DMZ), "policyMatches", true), withoutEcho.remove("labelFilter"));
        assertEquals((JsonNode) mapper.valueToTree(plain.body()), mapper.valueToTree(withoutEcho));
        String inCsv = new String((byte[]) controller.riskyRulesCsv("p1", "ANY_SOURCE", "MEMBERS", "", 90, DMZ, request).getBody(), StandardCharsets.UTF_8);
        assertEquals("\"Label filter (approved labels): Purpose: DMZ\"\r\n" + new String(plainCsv, StandardCharsets.UTF_8), inCsv);

        controller.setPolicyLabelFilter(keeping(Set.of()));
        var out = (PolicyResponse) controller.riskyRules("p1", "ANY_SOURCE", "MEMBERS", 0, "", 90, DMZ, request).getBody();
        assertEquals(Map.of("values", List.of(DMZ), "policyMatches", false), out.body().get("labelFilter"));
        for (String key : List.of("lists", "rows", "total", "assessed")) assertFalse(out.body().containsKey(key), key);
        String outCsv = new String((byte[]) controller.riskyRulesCsv("p1", "ANY_SOURCE", "MEMBERS", "", 90, DMZ, request).getBody(), StandardCharsets.UTF_8);
        assertEquals("\"Label filter (approved labels): Purpose: DMZ\"\r\n\"" + PolicyRiskyRules.NOT_CARRIED + "\"\r\n" + PolicyRiskyRules.CSV_HEADER, outCsv);
    }

    @Test void theRoutesRefuseAnUnknownLabelWithAMessageAndReadNoLabelWhenNoneIsChosen() {
        open(meta("p1", "c1", "2026-11-01T10:00:00Z"));
        var summary = mock(PolicyHygieneFleetSummary.class);
        var fleet = mock(PolicyInsightFleetReader.class);
        var controller = new PolicyController(query, new PolicyBulkhead(), summary);
        controller.setInsightFleetReader(fleet);
        var request = mock(HttpServletRequest.class);

        // Nothing wired to check a label with: refused, never answered unfiltered.
        assertEquals(503, controller.hygieneSummary(DMZ, request).getStatusCode().value());

        var reads = new ArrayList<Object>();
        controller.setPolicyLabelFilter(new PolicyLabelFilter(masked -> { reads.add(masked); return catalog(); }, (p, l, g) -> Set.of()));
        for (var response : List.of(controller.hygieneSummary(GONE, request),
                controller.insightFleet("", null, null, GONE, request),
                controller.riskyRules("p1", "ANY_SOURCE", "MEMBERS", 0, "", 90, GONE, request),
                controller.riskyRulesCsv("p1", "ANY_SOURCE", "MEMBERS", "", 90, GONE, request))) {
            assertEquals(400, response.getStatusCode().value());
            assertEquals(Map.of("error", "UNKNOWN_LABEL", "message", PolicyLabelFilter.UNKNOWN_LABEL_MESSAGE), response.getBody());
        }
        verifyNoInteractions(summary, fleet);

        reads.clear();
        when(summary.view(null)).thenReturn(Map.of("containers", List.of()));
        when(fleet.read("", 0, PolicyInsightFleetReader.DEFAULT_PAGE_SIZE, null)).thenReturn(new PolicyResponse(Map.of("total", 0)));
        assertEquals(200, controller.hygieneSummary("", request).getStatusCode().value());
        assertEquals(200, controller.insightFleet("", null, null, "", request).getStatusCode().value());
        assertEquals(List.of(), reads);
    }

    // ---- object search across containers -----------------------------------------------------------------------------

    @Test void theObjectSearchAnswersOnlyForAContainerHoldingAMatchingPolicyAndSaysWhich() {
        var a = meta("p1", "c1", "2026-11-01T10:00:00Z");
        doReturn(List.of(a, meta("p3", "c2", "2026-11-02T10:00:00Z"))).when(query).catalog();
        var found = new PolicyResponse(new LinkedHashMap<>(Map.of("objects", List.of(), "total", 3, "page", 0, "pageSize", 200)));
        doReturn(Optional.of(found)).when(query).domainObjects("s1", "c1", 0, "", "", "", false);
        var controller = new PolicyController(query);
        var request = mock(HttpServletRequest.class);

        var plain = (PolicyResponse) controller.objects("c1", "s1", 0, "", "", "", "", "", "", "", request).getBody();
        assertEquals(found.body(), plain.body(), "no label chosen: the same answer");

        controller.setPolicyLabelFilter(keeping(Set.of("p1")));
        var in = (PolicyResponse) controller.objects("c1", "s1", 0, "", "", "", "", "", "", DMZ, request).getBody();
        assertEquals(3, in.body().get("total"));
        assertEquals(Map.of("values", List.of(DMZ), "containerMatches", true), in.body().get("labelFilter"));

        var out = (PolicyResponse) controller.objects("c2", "s1", 0, "", "", "", "", "", "", DMZ, request).getBody();
        assertEquals(0, out.body().get("total"));
        assertEquals(List.of(), out.body().get("objects"));
        assertEquals(Map.of("values", List.of(DMZ), "containerMatches", false), out.body().get("labelFilter"));

        var gone = controller.objects("c1", "s1", 0, "", "", "", "", "", "", GONE, request);
        assertEquals(400, gone.getStatusCode().value());
        assertEquals(Map.of("error", "UNKNOWN_LABEL", "message", PolicyLabelFilter.UNKNOWN_LABEL_MESSAGE), gone.getBody());
    }

    @Test void theMaskedAnswerKeepsOnlyTheIdsAndTheFlagOfTheFilterEcho() {
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        var masked = PolicyPrivacy.mask(Map.of("labelFilter", Map.of("values", List.of(DMZ, "none." + PURPOSE, "PLANTED-NAME"),
            "policyIds", List.of("policy-1"), "policyMatches", false, "containerMatches", true, "words", "PLANTED-WORDS")), "", names, ips);
        assertEquals(Map.of("labelFilter", Map.of("values", List.of(DMZ, "none." + PURPOSE), "policyIds", List.of("policy-1"),
            "policyMatches", false, "containerMatches", true)), masked);
    }
}
