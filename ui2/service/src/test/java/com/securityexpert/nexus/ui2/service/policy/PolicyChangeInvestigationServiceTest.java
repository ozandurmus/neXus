package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Link;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeInvestigationAccessRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.ChainRevision;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.InvestigationRead;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.InvestigationRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.Recorded;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The slice 1 read model end to end over synthetic stored rows (contract sections 5, 6, 7, 8, 11 and 13): grades, the actor
 * picker and the coverage line beside an actor filter, unchanged context, the removed rule, the coverage panel, the masked
 * projection (administrator names shown per PCI-Q2, addresses and identities masked), the CSV formula guard and the access row.
 */
class PolicyChangeInvestigationServiceTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final PolicyChangeRepository history = mock(PolicyChangeRepository.class);
    private final PolicyChangeActorRepository actors = mock(PolicyChangeActorRepository.class);
    private final PolicyChangeInvestigationAccessRepository access = mock(PolicyChangeInvestigationAccessRepository.class);
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private PolicyChangeInvestigationService service;

    private static String cell(String... idNamePairs) {
        StringBuilder refs = new StringBuilder();
        for (int i = 0; i < idNamePairs.length; i += 2) {
            refs.append(refs.length() == 0 ? "" : ",").append("{\"id\":\"").append(idNamePairs[i]).append("\",\"name\":\"").append(idNamePairs[i + 1]).append("\"}");
        }
        return "{\"negated\":false,\"refs\":[" + refs + "]}";
    }

    private static final String SVC = cell("11111111-0000-4000-8000-000000000001", "svc_syn_a");
    private static final String SRC_A = cell("11111111-0000-4000-8000-0000000000aa", "NET-SYN-10");
    private static final String SRC_AB = cell("11111111-0000-4000-8000-0000000000aa", "NET-SYN-10", "11111111-0000-4000-8000-0000000000bb", "NET-SYN-11");
    private static final String LITERAL = cell("198.51.100.7", "198.51.100.7");

    private static String full(String source, String side) {
        String other = side.equals("after") ? "before" : "after";
        return "[{\"field\":\"action\",\"" + side + "\":\"Accept\",\"" + other + "\":null},"
            + "{\"field\":\"comment\",\"" + side + "\":\"comment text of rule\",\"" + other + "\":null},"
            + "{\"field\":\"name\",\"" + side + "\":\"=RULE-SYN-1\",\"" + other + "\":null},"
            + "{\"field\":\"number\",\"" + side + "\":4,\"" + other + "\":null},"
            + "{\"field\":\"section\",\"" + side + "\":\"SECTION-SYN-A\",\"" + other + "\":null},"
            + "{\"field\":\"service\",\"" + side + "\":" + SVC + ",\"" + other + "\":null},"
            + "{\"field\":\"source\",\"" + side + "\":" + source + ",\"" + other + "\":null}]";
    }

    private static InvestigationRow row(long revision, String policy, String type, String collected, String vendorTime, String changedBy,
            String changes, String previousBatch) {
        return new InvestigationRow(revision, policy, "rule-" + revision, "uuid:11111111-0000-4000-8000-00000000" + (1000 + revision), false, type, false,
            collected, vendorTime, vendorTime, changedBy, changes, previousBatch, null);
    }

    @BeforeEach
    void setUp() {
        service = new PolicyChangeInvestigationService(history, actors, access, JSON, names, ips, new byte[32]);
        Map<String, PolicyChangeRepository.Coverage> coverage = new LinkedHashMap<>();
        coverage.put("p-cp", new PolicyChangeRepository.Coverage("p-cp", "{\"vendor\":\"CP\",\"name\":\"POLICY-A\",\"sourceId\":\"src-1\","
            + "\"sourceName\":\"MGMT-SYN-01\",\"containerId\":\"dom-1\",\"containerName\":\"DOMAIN-SYN-A\",\"targets\":[{\"deviceId\":\"dev-1\",\"name\":\"edge-syn-host-01\"}]}",
            "2026-06-01T20:00:00Z", false, List.of("VENDOR_NAME_NOT_UNIQUE"), "2026-05-01T00:00:00Z", "2026-06-01T12:00:00Z", 1));
        coverage.put("p-pan", new PolicyChangeRepository.Coverage("p-pan", "{\"vendor\":\"PAN\",\"name\":\"POLICY-B\",\"sourceId\":\"src-2\","
            + "\"sourceName\":\"PANORAMA-SYN-01\",\"containerId\":\"dg-1\",\"containerName\":\"DG-SYN-B\",\"targets\":[]}",
            "2026-06-01T20:00:00Z", false, List.of(), "2026-05-01T00:00:00Z", "2026-06-01T15:00:00Z", 0));
        when(history.coverage(any(), any(), any())).thenReturn(coverage);
        var cp = List.of(
            row(10, "p-cp", "modified", "2026-06-01T11:00:00Z", "2026-06-01T10:00:00Z", "ADMIN-X",
                "[{\"field\":\"source\",\"before\":" + SRC_A + ",\"after\":" + SRC_AB + "}]", "2026-06-01T06:00:00Z"),
            row(11, "p-cp", "removed", "2026-06-01T12:00:00Z", null, null, full(SRC_A, "before"), "2026-06-01T11:00:00Z"),
            row(12, "p-cp", "modified", "2026-06-03T00:00:00Z", "2026-06-02T23:00:00Z", "ADMIN-Z",
                "[{\"field\":\"action\",\"before\":\"Accept\",\"after\":\"Drop\"}]", "2026-06-02T12:00:00Z"));
        when(history.investigationRows(eq("p-cp"), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(cp, 3, 7));
        var pan = List.of(
            row(20, "p-pan", "modified", "2026-06-01T15:00:00Z", null, null, "[{\"field\":\"action\",\"before\":\"allow\",\"after\":\"deny\"}]", "2026-06-01T09:00:00Z"),
            row(21, "p-pan", "modified", "2026-06-01T15:00:00Z", null, null, "[{\"field\":\"action\",\"before\":\"deny\",\"after\":\"allow\"}]", "2026-06-01T09:00:00Z"),
            row(22, "p-pan", "modified", "2026-06-01T15:00:00Z", null, null, "[{\"field\":\"source\",\"before\":" + SRC_A + ",\"after\":" + LITERAL + "}]",
                "2026-06-01T09:00:00Z"),
            row(23, "p-pan", "added", "2026-06-01T15:00:00Z", null, null, full(SRC_A, "after"), "2026-06-01T09:00:00Z"));
        when(history.investigationRows(eq("p-pan"), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(pan, 4, 0));
        when(actors.links(any())).thenReturn(Map.of(
            20L, new Link(20, PolicyChangeActorRepository.AMBIGUOUS, null, List.of("ADMIN-X", "ADMIN-Y")),
            21L, new Link(21, PolicyChangeActorRepository.AMBIGUOUS, null, List.of("ADMIN-X", "ADMIN-Y")),
            22L, new Link(22, PolicyChangeActorRepository.MATCHED, null, List.of("ADMIN-X"))));
        String key10 = cp.get(0).ruleKey();
        when(history.ruleChains(eq("p-cp"), any())).thenReturn(Map.of(key10, List.of(
            new ChainRevision(5, "added", false, full(SRC_A, "after")),
            new ChainRevision(10, "modified", false, "[{\"field\":\"source\",\"before\":" + SRC_A + ",\"after\":" + SRC_AB + "}]"))));
        Map<String, String> baseline = new HashMap<>();
        baseline.put(key10, "{\"action\":\"Accept\",\"comment\":\"comment text of rule\",\"name\":\"=RULE-SYN-1\",\"number\":4,\"section\":\"SECTION-SYN-A\","
            + "\"service\":" + SVC + ",\"source\":" + SRC_AB + "}");
        when(history.baselineFields(eq("p-cp"), any())).thenReturn(baseline);
        when(history.ruleChains(eq("p-pan"), any())).thenReturn(Map.of());
        when(history.baselineFields(eq("p-pan"), any())).thenReturn(Map.of());
    }

    private PolicyChangeInvestigation.Request request(List<String> selected) {
        return PolicyChangeInvestigation.parse("2026-06-01T00:00", "2026-06-02T00:00", "UTC", List.of("p-cp", "p-pan", "p-asa"), selected,
            null, null, null, null, null, false);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> rowOf(Map<String, Object> body, String revision) {
        return ((List<Map<String, Object>>) body.get("rows")).stream().filter(r -> revision.equals(r.get("revisionId"))).findFirst().orElse(null);
    }

    @Test void gradesTimesAndTheRemovedRule() {
        var result = service.run(request(List.of()));
        Map<String, Object> body = result.body();
        assertEquals(6, result.rows().size(), "row 12 lies outside the range by stamp and by window");
        assertNull(rowOf(body, "12"));
        var r10 = rowOf(body, "10");
        assertEquals("LAST_MODIFIER_ONLY", r10.get("grade"));
        assertEquals("ADMIN-X", r10.get("actor"));
        assertEquals("VENDOR_STAMP", r10.get("timeBasis"));
        assertEquals("REPLAYED", r10.get("contextStatus"));
        @SuppressWarnings("unchecked") var cells = (List<Map<String, Object>>) r10.get("cells");
        var service10 = cells.stream().filter(c -> "service".equals(c.get("cell"))).findFirst().orElseThrow();
        assertEquals("UNCHANGED", service10.get("fieldStatus"));
        assertEquals("REPLAYED", service10.get("contextStatus"));
        var source10 = cells.stream().filter(c -> "source".equals(c.get("cell"))).findFirst().orElseThrow();
        assertEquals("CHANGED", source10.get("fieldStatus"));
        assertEquals("=RULE-SYN-1", r10.get("ruleName"));
        assertEquals("FROM_REPLAY", r10.get("positionBasis"));

        var r11 = rowOf(body, "11");
        assertEquals("NOT_ATTRIBUTABLE", r11.get("grade"));
        assertEquals("REMOVED_RULE_NO_VENDOR_STAMP", r11.get("actorReason"));
        assertEquals("TIME_UNCERTAIN", r11.get("timeStatus"));
        assertEquals("RULE_ABSENT", r11.get("afterState"));
        @SuppressWarnings("unchecked") var cells11 = (List<Map<String, Object>>) r11.get("cells");
        assertFalse(cells11.isEmpty());
        assertTrue(cells11.stream().allMatch(c -> c.get("after") == null && c.get("before") != null), "a removed rule is never a complete before/after");
        @SuppressWarnings("unchecked") var window = (Map<String, Object>) r11.get("eventWindow");
        assertEquals("2026-06-01T11:00:00Z", window.get("after"));
        assertEquals("LOWER_BOUND_CONSERVATIVE", r11.get("lowerBoundBasis"));

        assertEquals("AUDIT_AMBIGUOUS", rowOf(body, "20").get("grade"));
        assertEquals(2, rowOf(body, "20").get("ambiguousCount"));
        assertNull(rowOf(body, "20").get("actor"));
        assertEquals("AUDIT_MATCHED", rowOf(body, "22").get("grade"));
        assertEquals("UNKNOWN", rowOf(body, "23").get("grade"));
        assertEquals("NO_LINK_RECORDED", rowOf(body, "23").get("actorReason"));
        assertEquals("UNAVAILABLE", rowOf(body, "21").get("contextStatus"), "no chain for the Panorama rule: nothing replayed");
        assertEquals("RULE_ABSENT", rowOf(body, "23").get("beforeState"));
        assertFalse(body.toString().contains("ADMIN-Y"), "ambiguous candidate names never reach a run response");
    }

    // ---------------------------------------------------------------- slice 2 part 2 (contract sections 10.2 and 10.4)

    private static InvestigationRow recordedRow(long revision, String policy, String type, String collected, String vendorTime, String changedBy,
            String changes, String previousBatch, String previousVendorTime, Recorded recorded) {
        return new InvestigationRow(revision, policy, "rule-" + revision, "uuid:11111111-0000-4000-8000-00000000" + (1000 + revision), false, type, false,
            collected, vendorTime, vendorTime, changedBy, changes, previousBatch, previousVendorTime, null, recorded);
    }

    private static final Recorded CONTEXT = new Recorded(null, null, null, "layer-ref-syn-1", "CP access layer", "SECTION-REC-1", "parent-rule-syn-1", "LAYER-REC-1");

    @Test void aRemovedCheckPointRuleWithARecordedLastModifierNamesItWithoutTakingItsTimeAsTheRemovalTime() {
        Recorded recorded = new Recorded("2026-06-01T09:00:00+00:00", "2026-06-01T09:00:00.000000Z", "ADMIN-X", "layer-ref-syn-1", "CP access layer",
            "SECTION-REC-1", "parent-rule-syn-1", "LAYER-REC-1");
        when(history.investigationRows(eq("p-cp"), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(List.of(
            recordedRow(11, "p-cp", "removed", "2026-06-01T12:00:00Z", null, null, full(SRC_A, "before"), "2026-06-01T11:00:00Z", null, recorded),
            recordedRow(13, "p-cp", "removed", "2026-06-01T12:00:00Z", null, null, full(SRC_A, "before"), "2026-06-01T11:00:00Z", null, Recorded.NONE)), 2, 0));
        var result = service.run(request(List.of()));
        var named = rowOf(result.body(), "11");
        assertEquals("LAST_MODIFIER_BEFORE_REMOVAL", named.get("grade"));
        assertEquals("ADMIN-X", named.get("actor"));
        assertNull(named.get("actorReason"));
        assertEquals("OBSERVED_AT_COLLECTION", named.get("timeBasis"), "the removal time stays the observed window");
        assertEquals("TIME_UNCERTAIN", named.get("timeStatus"));
        assertNull(named.get("changedAt"), "the before-stamp is never the removal time");
        @SuppressWarnings("unchecked") var window = (Map<String, Object>) named.get("eventWindow");
        assertEquals("2026-06-01T11:00:00Z", window.get("after"));
        assertEquals("2026-06-01T12:00:00Z", window.get("notAfter"));
        var unnamed = rowOf(result.body(), "13");
        assertEquals("NOT_ATTRIBUTABLE", unnamed.get("grade"), "without a recorded modifier the slice 1 grade stays");
        assertEquals("REMOVED_RULE_NO_VENDOR_STAMP", unnamed.get("actorReason"));
        assertNull(unnamed.get("actor"));
        @SuppressWarnings("unchecked") var picker = (Map<String, Object>) result.body().get("actorPicker");
        assertTrue(((List<?>) picker.get("values")).contains("ADMIN-X"), "the named modifier is a picker value");
        assertEquals(List.of("11", "22"), service.run(request(List.of("ADMIN-X"))).rows().stream().map(r -> (String) r.get("revisionId")).sorted().toList(),
            "an actor filter finds the removed rule by its last modifier, next to the Palo Alto row matched to the same name");
    }

    @Test void aPaloAltoRemovedRowNeverTakesTheLastModifierGradeEvenWhenAStampWasRecorded() {
        Recorded recorded = new Recorded("2026-06-01T09:00:00+00:00", null, "ADMIN-X", null, "PAN rulebase", "SECTION-REC-1", null, null);
        when(history.investigationRows(eq("p-pan"), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(List.of(
            recordedRow(24, "p-pan", "removed", "2026-06-01T15:00:00Z", null, null, full(SRC_A, "before"), "2026-06-01T09:00:00Z", null, recorded)), 1, 0));
        var row = rowOf(service.run(request(List.of())).body(), "24");
        assertEquals("UNKNOWN", row.get("grade"));
        assertNull(row.get("actor"));
    }

    @Test void theCaptureContextFillsTheLayerIdAndBeatsTheReplayAndAnOlderRowSaysItWasNotRecorded() {
        when(history.investigationRows(eq("p-cp"), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(List.of(
            recordedRow(10, "p-cp", "modified", "2026-06-01T11:00:00Z", "2026-06-01T10:00:00Z", "ADMIN-X",
                "[{\"field\":\"source\",\"before\":" + SRC_A + ",\"after\":" + SRC_AB + "}]", "2026-06-01T06:00:00Z", null, CONTEXT),
            recordedRow(11, "p-cp", "removed", "2026-06-01T12:00:00Z", null, null, full(SRC_A, "before"), "2026-06-01T11:00:00Z", null, CONTEXT),
            row(14, "p-cp", "removed", "2026-06-01T12:00:00Z", null, null, full(SRC_A, "before"), "2026-06-01T11:00:00Z")), 3, 0));
        var body = service.run(request(List.of())).body();
        for (String revision : List.of("10", "11")) {
            var r = rowOf(body, revision);
            assertEquals("layer-ref-syn-1", r.get("layerId"), revision);
            assertEquals("RECORDED", r.get("layerIdStatus"));
            assertEquals("RECORDED", r.get("contextSource"));
            assertEquals("LAYER-REC-1", r.get("layerName"));
            assertEquals("CP access layer", r.get("container"));
            assertEquals("SECTION-REC-1", r.get("sectionName"), "the recorded section beats the replayed one");
            assertEquals("parent-rule-syn-1", r.get("parentRuleId"));
        }
        assertEquals("REPLAYED", rowOf(body, "10").get("contextStatus"), "a modified row keeps its replay status for the unchanged cells");
        assertEquals("RECORDED", rowOf(body, "11").get("contextStatus"), "nothing was replayed for a removed row; its context was recorded");
        var old = rowOf(body, "14");
        assertNull(old.get("layerId"));
        assertEquals("LAYER_ID_NOT_RECORDED", old.get("layerIdStatus"));
        assertEquals("REPLAY", old.get("contextSource"), "an older row reads its context from the replayed side");
        assertEquals("SECTION-SYN-A", old.get("sectionName"));
        assertNull(old.get("contextStatus"));
    }

    @Test void aModifiedRowComparesItsStampWithItsOwnRecordedBeforeStampBeforeAnyLookup() {
        String change = "[{\"field\":\"action\",\"before\":\"Accept\",\"after\":\"Drop\"}]";
        // Stamp 10:00. The lookup of an earlier revision says 10:00 (stale), but the rule's own before-stamp says 08:00: exact wins.
        Recorded older = new Recorded("2026-06-01T08:00:00+00:00", "2026-06-01T08:00:00.000000Z", "ADMIN-W", null, null, null, null, null);
        // No lookup stamp, but the rule's own before-stamp equals the stamp: stale.
        Recorded same = new Recorded("2026-06-01T10:00:00+00:00", "2026-06-01T10:00:00.000000Z", "ADMIN-X", null, null, null, null, null);
        // A before-stamp that is not an instant falls back to the lookup.
        Recorded dateOnly = new Recorded("2026-05-30", null, "ADMIN-V", null, null, null, null, null);
        when(history.investigationRows(eq("p-cp"), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(List.of(
            recordedRow(30, "p-cp", "modified", "2026-06-01T11:00:00Z", "2026-06-01T10:00:00Z", "ADMIN-X", change, "2026-06-01T06:00:00Z", "2026-06-01T10:00:00Z", older),
            recordedRow(31, "p-cp", "modified", "2026-06-01T11:00:00Z", "2026-06-01T10:00:00Z", "ADMIN-X", change, "2026-06-01T06:00:00Z", null, same),
            recordedRow(32, "p-cp", "modified", "2026-06-01T11:00:00Z", "2026-06-01T10:00:00Z", "ADMIN-X", change, "2026-06-01T06:00:00Z", "2026-06-01T10:00:00Z", dateOnly),
            recordedRow(33, "p-cp", "modified", "2026-06-01T11:00:00Z", "2026-06-01T10:00:00Z", "ADMIN-X", change, "2026-06-01T06:00:00Z", null, Recorded.NONE)), 4, 0));
        var body = service.run(request(List.of())).body();
        assertEquals("OK", rowOf(body, "30").get("timeStatus"));
        assertEquals("LAST_MODIFIER_ONLY", rowOf(body, "30").get("grade"));
        assertEquals("STALE_VENDOR_STAMP", rowOf(body, "31").get("timeStatus"));
        assertEquals("NOT_ATTRIBUTABLE", rowOf(body, "31").get("grade"));
        assertEquals("VENDOR_STAMP_PREDATES_WINDOW", rowOf(body, "31").get("actorReason"));
        assertEquals("STALE_VENDOR_STAMP", rowOf(body, "32").get("timeStatus"), "no parseable before-stamp: the slice 1 lookup applies");
        assertEquals("OK", rowOf(body, "33").get("timeStatus"));
    }

    @Test void theMaskedProjectionKeepsTheLayerIdOpaqueAndTheLastModifierAsStored() throws Exception {
        Recorded recorded = new Recorded("2026-06-01T09:00:00+00:00", "2026-06-01T09:00:00.000000Z", "ADMIN-X", "layer-ref-syn-1", "CP access layer",
            "SECTION-REC-1", "parent-rule-syn-1", "LAYER-REC-1");
        when(history.investigationRows(eq("p-cp"), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(List.of(
            recordedRow(11, "p-cp", "removed", "2026-06-01T12:00:00Z", null, null, full(SRC_A, "before"), "2026-06-01T11:00:00Z", null, recorded)), 1, 0));
        var masked = service.respond(service.run(request(List.of())), true);
        @SuppressWarnings("unchecked") var rows = (List<Map<String, Object>>) masked.body().get("rows");
        var r = rows.stream().filter(x -> "11".equals(x.get("revisionId"))).findFirst().orElseThrow();
        assertEquals("LAST_MODIFIER_BEFORE_REMOVAL", r.get("grade"));
        assertEquals("ADMIN-X", r.get("actor"), "PCI-Q2: administrator names pass unmasked, aiview too");
        assertEquals("layer-ref-syn-1", r.get("layerId"));
        assertEquals("RECORDED", r.get("layerIdStatus"));
        assertEquals("RECORDED", r.get("contextSource"));
        assertEquals("parent-rule-syn-1", r.get("parentRuleId"));
        assertNotEquals("LAYER-REC-1", r.get("layerName"), "the layer name is a pseudonym");
    }

    @Test void anActorFilterListsExactMatchesAndPrintsTheCoverageLine() {
        var result = service.run(request(List.of("ADMIN-X")));
        Map<String, Object> body = result.body();
        assertEquals(List.of("10", "22"), result.rows().stream().map(r -> (String) r.get("revisionId")).sorted().toList());
        @SuppressWarnings("unchecked") var line = (Map<String, Object>) body.get("coverageLine");
        assertEquals(4L, line.get("notAttributedInScope"));
        assertEquals(Map.of("AUDIT_AMBIGUOUS", 2L, "NOT_ATTRIBUTABLE", 1L, "UNKNOWN", 1L), line.get("byGrade"));
        assertEquals(Map.of("NO_LINK_RECORDED", 1L), line.get("unknownByReason"));
        @SuppressWarnings("unchecked") var picker = (Map<String, Object>) body.get("actorPicker");
        assertEquals(List.of("ADMIN-X"), picker.get("values"), "ambiguous candidates are never picker values");
        assertTrue(service.run(request(List.of("admin-x"))).rows().isEmpty(), "exact, case-sensitive equality");
        assertNull(service.run(request(List.of())).body().get("coverageLine"));
    }

    @Test void theCoveragePanelNeverSaysNoChanges() {
        var body = service.run(request(List.of())).body();
        @SuppressWarnings("unchecked") var coverage = (Map<String, Object>) body.get("coverage");
        assertEquals("NOT_PROVEN", coverage.get("completeness"));
        @SuppressWarnings("unchecked") var policies = (List<Map<String, Object>>) coverage.get("policies");
        assertEquals("HISTORY_NOT_CAPTURED", policies.get(0).get("historyCapture"), "a NAT UNKNOWN part blocks history capture today");
        assertEquals("COLLECTION_INCOMPLETE", policies.get(0).get("collection"));
        assertEquals("NOT_PROVEN", policies.get(0).get("skipsAndAmbiguousKeys"));
        assertEquals("UNSUPPORTED", policies.get(2).get("status"), "a policy outside history is UNSUPPORTED, never 'no changes'");
        @SuppressWarnings("unchecked") var counts = (Map<String, Object>) coverage.get("counts");
        assertEquals(7L, counts.get("initialCapturesHidden"));

        when(history.investigationRows(any(), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(List.of(), 0, 0));
        @SuppressWarnings("unchecked") var empty = (Map<String, Object>) service.run(request(List.of())).body().get("coverage");
        assertEquals("NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN", empty.get("statement"));
    }

    private static String splitFull(String service, String side) {
        String other = side.equals("after") ? "before" : "after";
        return "[{\"field\":\"action\",\"" + side + "\":\"Accept\",\"" + other + "\":null},"
            + "{\"field\":\"name\",\"" + side + "\":\"=RULE-SYN-1\",\"" + other + "\":null},"
            + "{\"field\":\"section\",\"" + side + "\":\"SECTION-SYN-A\",\"" + other + "\":null},"
            + "{\"field\":\"service\",\"" + side + "\":" + service + ",\"" + other + "\":null},"
            + "{\"field\":\"source\",\"" + side + "\":" + SRC_A + ",\"" + other + "\":null}]";
    }

    @SuppressWarnings("unchecked")
    @Test void theRunCarriesTheHypothesesOfASplitAndLeavesRowsSummaryAndGradesAlone() throws Exception {
        String s1 = cell("11111111-0000-4000-8000-000000000001", "svc_syn_a");
        String s2 = cell("11111111-0000-4000-8000-000000000002", "svc_syn_b");
        String s3 = cell("11111111-0000-4000-8000-000000000003", "svc_syn_c");
        String s123 = cell("11111111-0000-4000-8000-000000000001", "svc_syn_a", "11111111-0000-4000-8000-000000000002", "svc_syn_b",
            "11111111-0000-4000-8000-000000000003", "svc_syn_c");
        String collected = "2026-06-01T11:00:00Z", stamp = "2026-06-01T10:00:00Z";
        var rows = List.of(
            row(30, "p-cp", "modified", collected, stamp, "ADMIN-X", "[{\"field\":\"service\",\"before\":" + s123 + ",\"after\":" + s1 + "}]", "2026-06-01T06:00:00Z"),
            row(31, "p-cp", "added", collected, stamp, "ADMIN-X", splitFull(s2, "after"), "2026-06-01T06:00:00Z"),
            row(32, "p-cp", "added", collected, stamp, "ADMIN-X", splitFull(s3, "after"), "2026-06-01T06:00:00Z"));
        when(history.investigationRows(eq("p-cp"), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(rows, 3, 0));
        String key = rows.get(0).ruleKey();
        when(history.ruleChains(eq("p-cp"), any())).thenReturn(Map.of(key, List.of(
            new ChainRevision(5, "added", false, splitFull(s123, "after")),
            new ChainRevision(30, "modified", false, "[{\"field\":\"service\",\"before\":" + s123 + ",\"after\":" + s1 + "}]"))));
        Map<String, String> baseline = new HashMap<>();
        baseline.put(key, "{\"action\":\"Accept\",\"name\":\"=RULE-SYN-1\",\"section\":\"SECTION-SYN-A\",\"service\":" + s1 + ",\"source\":" + SRC_A + "}");
        when(history.baselineFields(eq("p-cp"), any())).thenReturn(baseline);

        var result = service.run(request(List.of()));
        Map<String, Object> body = result.body();
        var hypotheses = (Map<String, Object>) body.get("hypotheses");
        assertNotNull(hypotheses, "the run response carries the hypotheses key beside coverage");
        assertEquals("EVALUATED", hypotheses.get("status"));
        var items = ((List<Map<String, Object>>) hypotheses.get("items")).stream().filter(i -> "p-cp".equals(i.get("policyId"))).toList();
        assertEquals(1, items.size());
        assertEquals("SPLIT", items.get(0).get("kind"));
        assertEquals("HIGH", items.get(0).get("confidence"));
        assertEquals(List.of("30"), items.get(0).get("fromRevisionIds"));
        assertEquals(List.of("31", "32"), items.get(0).get("toRevisionIds"));
        assertEquals(false, items.get(0).get("nameDerivedIdentity"));

        // The panel never merges rows or changes counts or grades: rows are the plain rows, with no private key left behind.
        assertEquals(result.rows().size(), ((Number) ((Map<String, Object>) body.get("summary")).get("rows")).intValue());
        assertEquals(((Number) ((Map<String, Object>) hypotheses.get("counts")).get("candidateRows")).intValue(), result.rows().size());
        for (var r : result.rows()) {
            assertTrue(r.keySet().stream().noneMatch(k -> k.startsWith("_")), "no private key stays on a row");
            assertFalse(r.containsKey("hypotheses"));
        }
        for (String revision : List.of("30", "31", "32")) assertEquals("LAST_MODIFIER_ONLY", rowOf(body, revision).get("grade"), "each row is graded on its own");
        var csvOut = new ByteArrayOutputStream();
        service.csv(result, csvOut);
        assertFalse(csvOut.toString(StandardCharsets.UTF_8).contains("hypotheses"), "the CSV is unchanged");

        // aiview: the same key through the closed projection; no rule or object name inside it.
        var masked = service.respond(result, true).body();
        String text = JSON.writeValueAsString(masked.get("hypotheses"));
        assertTrue(text.contains("SPLIT") && text.contains(PolicyChangeInvestigationHypotheses.LABEL));
        for (String planted : List.of("RULE-SYN-1", "svc_syn_a", "svc_syn_b", "svc_syn_c", "NET-SYN-10", "SECTION-SYN-A", "POLICY-A")) assertFalse(text.contains(planted));
        assertNotNull(service.respond(result, false).body().get("hypotheses"));
    }

    @Test void theMaskedProjectionShowsAdministratorNamesAndMasksEverythingElse() throws Exception {
        var result = service.run(request(List.of()));
        String raw = JSON.writeValueAsString(service.respond(result, false).body());
        assertTrue(raw.contains("POLICY-A") && raw.contains("edge-syn-host-01") && raw.contains("198.51.100.7") && raw.contains("comment text of rule"));
        var masked = service.respond(result, true);
        assertTrue(masked.masked());
        String text = JSON.writeValueAsString(masked.body());
        for (String planted : List.of("POLICY-A", "POLICY-B", "edge-syn-host-01", "MGMT-SYN-01", "PANORAMA-SYN-01", "DOMAIN-SYN-A", "DG-SYN-B",
                "NET-SYN-10", "NET-SYN-11", "svc_syn_a", "198.51.100.7", "comment text of rule", "RULE-SYN-1", "SECTION-SYN-A")) {
            assertFalse(text.contains(planted), "planted raw value survives in the masked projection");
        }
        assertTrue(text.contains("\"actor\":\"ADMIN-X\""), "PCI-Q2: administrator names are shown to aiview");
        assertTrue(text.contains("\"projection\":\"MASKED\""));
        assertTrue(text.contains("UNRESOLVED_AT_CAPTURE"), "a synthesized Panorama address literal is unresolved at capture");
        // one pseudonym per object: the unchanged service object reads the same before and after
        @SuppressWarnings("unchecked") var rows = (List<Map<String, Object>>) masked.body().get("rows");
        var r10 = rows.stream().filter(r -> "10".equals(r.get("revisionId"))).findFirst().orElseThrow();
        @SuppressWarnings("unchecked") var svc = ((List<Map<String, Object>>) r10.get("cells")).stream().filter(c -> "service".equals(c.get("cell"))).findFirst().orElseThrow();
        assertEquals(svc.get("before"), svc.get("after"));
        assertEquals("Withheld in AIView", rows.stream().filter(r -> "11".equals(r.get("revisionId"))).findFirst().orElseThrow().get("comment"));
    }

    @Test void unregisteredKeysAreWithheldAndClosedWordsNeverBecomePseudonyms() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("unregistered", "edge-syn-host-01");
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("grade", "SOMETHING_ELSE");
        row.put("timeStatus", "LATER");
        row.put("debugNote", "192.0.2.44");
        Map<String, Object> ref = Map.of("id", "2001:db8::1", "name", "host.example.invalid");
        Map<String, Object> before = Map.of("negated", false, "refs", List.of(ref));
        row.put("cells", List.of(Map.of("cell", "source", "before", before, "extra", "x")));
        body.put("rows", List.of(row));
        var masked = PolicyChangeInvestigationPrivacy.mask(body, names, ips);
        assertFalse(masked.containsKey("unregistered"));
        @SuppressWarnings("unchecked") var out = ((List<Map<String, Object>>) masked.get("rows")).get(0);
        assertFalse(out.containsKey("debugNote"));
        assertEquals("UNKNOWN", out.get("grade"));
        assertEquals("UNKNOWN", out.get("timeStatus"));
        String text = masked.toString();
        assertFalse(text.contains("2001:db8::1") || text.contains("host.example.invalid") || text.contains("192.0.2.44"));
        assertFalse(text.contains("extra"));
        assertTrue(PolicyChangeInvestigationPrivacy.rowKeys().containsAll(Set.of("actor", "grade", "cells", "eventWindow", "comment")));
        assertTrue(PolicyChangeInvestigationPrivacy.topLevelKeys().containsAll(Set.of("rows", "coverage", "coverageLine", "actorPicker")));
    }

    @Test void theCsvIsRawAndFormulaGuarded() throws Exception {
        var result = service.run(request(List.of()));
        var out = new ByteArrayOutputStream();
        service.csv(result, out);
        String csv = out.toString(StandardCharsets.UTF_8);
        assertTrue(csv.startsWith("Revision,Policy id,Policy,"));
        assertTrue(csv.contains("\"'=RULE-SYN-1\""), "a cell starting with = is guarded");
        assertFalse(csv.contains(",\"=RULE-SYN-1\""));
        assertTrue(csv.contains("POLICY-A"), "security_admin export carries the raw projection");
    }

    @Test void theAccessRowIsSanitizedAndAFailureRefusesTheCall() throws Exception {
        var result = service.run(request(List.of("ADMIN-X", "ADMIN-Z")));
        service.recordRun("actor-fingerprint-synthetic", PolicyChangeInvestigationService.RUN, true, result);
        verify(access).record(argThat(a -> a.kind().equals("RUN") && a.masked() && a.actorSelectionCount() == 2
            && a.actorSelectionHmac().matches("[0-9a-f]{64}") && a.rowCount() == result.rows().size()
            && a.policyIds().equals(List.of("p-cp", "p-pan", "p-asa")) && a.filtersJson().equals("{\"includeInitial\":false}")));
        assertEquals(service.selectionHmac(List.of("ADMIN-Z", "ADMIN-X")), service.selectionHmac(List.of("ADMIN-X", "ADMIN-Z")));
        assertNotEquals(service.selectionHmac(List.of("ADMIN-X")), service.selectionHmac(List.of("admin-x")));
        doThrow(new IllegalStateException("insert failed")).when(access).record(any());
        assertThrows(PolicyChangeInvestigationService.AccessAuditUnavailable.class,
            () -> service.recordRun("actor-fingerprint-synthetic", PolicyChangeInvestigationService.EXPORT_CSV, false, result));
        assertThrows(PolicyChangeInvestigationService.AccessAuditUnavailable.class, () -> service.recordCandidates("actor-fingerprint-synthetic", 20));
    }

    @Test void chainsBeyondTheBudgetAreListedNotEvaluated() {
        List<InvestigationRow> many = new ArrayList<>();
        for (int i = 0; i < PolicyChangeInvestigation.MAX_CHAINS + 3; i++) {
            many.add(new InvestigationRow(100_000 + i, "p-cp", "rule-" + i, "uuid:budget-" + i, false, "modified", false, "2026-06-01T11:00:00Z",
                null, null, null, "[{\"field\":\"action\",\"before\":\"Accept\",\"after\":\"Drop\"}]", "2026-06-01T06:00:00Z", null));
        }
        when(history.investigationRows(eq("p-cp"), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(many, many.size(), 0));
        when(history.ruleChains(eq("p-cp"), any())).thenReturn(Map.of());
        when(history.baselineFields(eq("p-cp"), any())).thenReturn(Map.of());
        var body = service.run(request(List.of())).body();
        @SuppressWarnings("unchecked") var rows = (List<Map<String, Object>>) body.get("rows");
        // 3 Check Point chains past the 2,000 budget, then the 3 modified Panorama rows of the next policy
        assertEquals(6, rows.stream().filter(r -> "NOT_EVALUATED_BUDGET".equals(r.get("contextStatus"))).count());
        assertEquals(many.size() + 4, rows.size(), "rows beyond the budget still list");
        @SuppressWarnings("unchecked") var coverage = (Map<String, Object>) body.get("coverage");
        @SuppressWarnings("unchecked") var counts = (Map<String, Object>) coverage.get("counts");
        assertEquals(6L, counts.get("budgetLimitedRows"));
    }
    /** s1d: with the installation wired the rows carry the P1 state now and the enrolment truth; the screen's age stays the evidence age. */
    @SuppressWarnings("unchecked")
    @Test void withTheInstallationWiredRowsCarryTheP1StateNowAndTheEnrolment() {
        var t10 = java.time.Instant.parse("2026-05-01T10:00:00Z");
        var t12 = java.time.Instant.parse("2026-05-01T12:00:00Z");
        var snapshot = new com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata("p-cp", "src-1", "MGMT-SYN-01", "CP", "dom-1", "DOMAIN-SYN-A",
            "POLICY-A", t12.toString(), "art-1", List.of(new com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target("dev-1", "edge-syn-host-01", "", null)));
        var install = new com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall("dev-1", Optional.of("POLICY-A"), Optional.of("text"),
            Optional.of(t12), "cp_policy_install_cpstat", Optional.of(t12));
        var monitoring = new PolicyInstallMonitoringService(() -> new PolicyInstallMonitoringService.StoredEvidence(List.of(snapshot), Map.of(),
            Map.of("p-cp", t10), Map.of("dev-1", install), List.of(), List.of()), names);
        var devices = mock(com.securityexpert.nexus.ui2.persistence.device.DeviceRepository.class);
        when(devices.listNameIdentities()).thenReturn(List.of(new com.securityexpert.nexus.ui2.persistence.device.DeviceRepository.NameIdentity("dev-1", Optional.empty(), Optional.empty())));
        var pinned = java.time.Instant.parse("2026-12-17T08:00:00Z");
        service.setInstallation(new PolicyChangeInvestigationInstallation(() -> monitoring, () -> devices, java.time.Clock.fixed(pinned, java.time.ZoneOffset.UTC)));

        var result = service.run(request(List.of()));
        var r10 = rowOf(result.body(), "10");
        assertEquals("INSTALLED", r10.get("installationStatus"));
        assertEquals("UNKNOWN", r10.get("installationAtChange"));
        assertEquals("NOT_EVALUATED", r10.get("enforcementStatus"));
        assertEquals(true, ((List<Map<String, Object>>) r10.get("targets")).get(0).get("enrolled"));
        var entry = ((List<Map<String, Object>>) r10.get("installation")).get(0);
        assertEquals("INSTALLED", entry.get("state"));
        assertEquals("edge-syn-host-01", entry.get("label"));
        assertEquals(pinned.toString(), result.body().get("installationAsOf"), "the state is the state at the request's own time");
        assertEquals("UNKNOWN", rowOf(result.body(), "20").get("installationStatus"), "a policy with no target has no evidence");

        var masked = service.respond(result, true).body();
        var maskedRow = ((List<Map<String, Object>>) masked.get("rows")).stream().filter(r -> "10".equals(r.get("revisionId"))).findFirst().orElseThrow();
        assertEquals("INSTALLED", maskedRow.get("installationStatus"));
        var shown = ((List<Map<String, Object>>) maskedRow.get("installation")).get(0);
        assertNotEquals("edge-syn-host-01", shown.get("label"));
        assertEquals(names.maskDeviceName("edge-syn-host-01", null, "dev-1"), shown.get("label"));
        assertEquals(true, ((List<Map<String, Object>>) maskedRow.get("targets")).get(0).get("enrolled"));
        assertNotNull(masked.get("installationAsOf"));
    }

    // ---------------------------------------------------------------- slice 2 part 3: object definitions at change (section 10.3)

    private static final String AA = "11111111-0000-4000-8000-0000000000aa", BB = "11111111-0000-4000-8000-0000000000bb";

    private static PolicyChangeRepository.ObjectRow stored(long revision, String side, String id, String type, String definition, String resolution) {
        return new PolicyChangeRepository.ObjectRow(revision, side, id, type, definition, resolution);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> cellOf(Map<String, Object> row, String cell) {
        return ((List<Map<String, Object>>) row.get("cells")).stream().filter(c -> cell.equals(c.get("cell"))).findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> refsOf(Map<String, Object> cell, String side) {
        return (List<Map<String, Object>>) ((Map<String, Object>) cell.get(side)).get("refs");
    }

    @Test void aRevisionWithObjectRowsResolvesTheRefsOfItsChangedCellsFromThemAndAnOlderRevisionKeepsSliceOneWording() {
        when(history.objects(any())).thenReturn(Map.of(10L, List.of(
            stored(10, "before", AA, "address", "{\"values\":[\"ip-netmask: 192.0.2.0/24\"]}", "RESOLVED"),
            stored(10, "after", AA, "address", "{\"values\":[\"ip-netmask: 192.0.2.0/24\"],\"ignored\":[\"x\"]}", "RESOLVED"),
            stored(10, "after", BB, "address-group", "{\"members\":[\"m1\",\"m2\"]}", "RESOLVED"))));
        var body = service.run(request(List.of())).body();
        var r10 = rowOf(body, "10");
        var source = cellOf(r10, "source");
        var before = refsOf(source, "before").get(0);
        assertEquals("DEFINITION_AT_CHANGE", before.get("resolution"));
        assertEquals("RECORDED", before.get("definitionStatus"));
        assertEquals(Map.of("type", "address", "values", List.of("ip-netmask: 192.0.2.0/24")), before.get("definition"), "the type and the closed keys only");
        var after = refsOf(source, "after");
        assertEquals("DEFINITION_AT_CHANGE", after.get(0).get("resolution"));
        assertEquals(Map.of("type", "address-group", "members", List.of("m1", "m2")), after.get(1).get("definition"));
        assertEquals("NAME_AT_CAPTURE", refsOf(cellOf(r10, "service"), "after").get(0).get("resolution"), "an unchanged cell is not resolved from the rows");
        assertFalse(refsOf(cellOf(r10, "service"), "after").get(0).containsKey("definition"));
        @SuppressWarnings("unchecked") var coverage = (Map<String, Object>) r10.get("objectCoverage");
        assertEquals("RECORDED", coverage.get("status"));
        assertNull(coverage.get("reason"));
        assertEquals(3L, coverage.get("objectsStored")); assertEquals(0L, coverage.get("objectsNotStored"));
        // the removed row 11 has no object rows: slice 1 exactly, no new key on its refs or its row
        var r11 = rowOf(body, "11");
        assertFalse(r11.containsKey("objectCoverage"));
        for (var ref : refsOf(cellOf(r11, "source"), "before")) {
            assertEquals("NAME_AT_CAPTURE", ref.get("resolution"));
            assertFalse(ref.containsKey("definitionStatus") || ref.containsKey("definition"), ref.toString());
        }
    }

    @Test void anUnresolvedRowKeepsTheSliceOneWordAndSaysItsDefinitionIsNotAvailable() {
        when(history.objects(any())).thenReturn(Map.of(10L, List.of(
            stored(10, "before", AA, "address", "{\"values\":[\"ip-netmask: 192.0.2.0/24\"]}", "RESOLVED"),
            stored(10, "after", AA, null, "{}", "UNRESOLVED"),
            stored(10, "after", BB, null, "{}", "UNRESOLVED"))));
        var r10 = rowOf(service.run(request(List.of())).body(), "10");
        var after = refsOf(cellOf(r10, "source"), "after");
        for (var ref : after) {
            assertEquals("NAME_AT_CAPTURE", ref.get("resolution"), "the slice 1 word stays");
            assertEquals("UNRESOLVED", ref.get("definitionStatus"));
            assertFalse(ref.containsKey("definition"));
        }
        assertEquals("RECORDED", ((Map<?, ?>) r10.get("objectCoverage")).get("status"), "UNRESOLVED rows are stored rows: the coverage is not incomplete");
    }

    @Test void aCapReachedRevisionSaysSoInTheRowAndInTheCoverageWithTheCountOfObjectsNotStoredAndIsNeverComplete() {
        when(history.objects(any())).thenReturn(Map.of(10L, List.of(
            stored(10, "before", AA, "address", "{\"values\":[\"ip-netmask: 192.0.2.0/24\"]}", "RESOLVED"),
            stored(10, "after", AA, "address", "{\"values\":[\"ip-netmask: 192.0.2.0/24\"]}", "RESOLVED"),
            stored(10, "after", BB, null, "{}", "CAP_REACHED"),
            stored(10, "after", "11111111-0000-4000-8000-0000000000cc", null, "{}", "CAP_REACHED"))));
        var body = service.run(request(List.of())).body();
        var r10 = rowOf(body, "10");
        @SuppressWarnings("unchecked") var coverage = (Map<String, Object>) r10.get("objectCoverage");
        assertEquals("INCOMPLETE", coverage.get("status"));
        assertEquals("OBJECT_CAP_REACHED", coverage.get("reason"));
        assertEquals(2L, coverage.get("objectsStored")); assertEquals(2L, coverage.get("objectsNotStored"));
        var bb = refsOf(cellOf(r10, "source"), "after").get(1);
        assertEquals("CAP_REACHED", bb.get("definitionStatus"));
        assertEquals("NAME_AT_CAPTURE", bb.get("resolution"));
        assertFalse(bb.containsKey("definition"));
        @SuppressWarnings("unchecked") var counts = (Map<String, Object>) ((Map<String, Object>) body.get("coverage")).get("counts");
        assertEquals(1L, counts.get("objectCapReachedRows"));
        assertEquals(2L, counts.get("objectsNotStored"));
        // the aiview projection carries both words and the counts
        @SuppressWarnings("unchecked") var masked = (Map<String, Object>) ((Map<String, Object>) service.respond(service.run(request(List.of())), true).body().get("coverage")).get("counts");
        assertEquals(1L, masked.get("objectCapReachedRows"));
        assertEquals(2L, masked.get("objectsNotStored"));
    }

    @Test void aPanoramaSynthesizedLiteralNeverGetsADefinitionEvenWhenARowResolvedIt() {
        when(history.objects(any())).thenReturn(Map.of(22L, List.of(
            stored(22, "before", AA, "address", "{\"values\":[\"ip-netmask: 192.0.2.0/24\"]}", "RESOLVED"),
            stored(22, "after", "198.51.100.7", "address", "{}", "RESOLVED"))));
        var r22 = rowOf(service.run(request(List.of())).body(), "22");
        var literal = refsOf(cellOf(r22, "source"), "after").get(0);
        assertEquals("UNRESOLVED_AT_CAPTURE", literal.get("resolution"), "section 7.2: a synthesized address literal stays unresolved");
        assertEquals("UNRESOLVED", literal.get("definitionStatus"));
        assertFalse(literal.containsKey("definition"));
        assertEquals("DEFINITION_AT_CHANGE", refsOf(cellOf(r22, "source"), "before").get(0).get("resolution"), "a named object of the same revision is resolved");
    }

    @Test void theMaskedProjectionMasksTheDefinitionAndNeverShowsTheStoredAddressOrAComment() throws Exception {
        when(history.objects(any())).thenReturn(Map.of(10L, List.of(
            stored(10, "before", AA, "address", "{\"values\":[\"ip-netmask: 192.0.2.0/24\",\"fqdn: host-syn.example.test\"]}", "RESOLVED"),
            stored(10, "after", AA, "address", "{\"values\":[\"ip-netmask: 192.0.2.0/24\"]}", "RESOLVED"),
            stored(10, "after", BB, "service", "{\"protocol\":[\"tcp\"],\"ports\":[\"protocol/tcp/port: 443\"]}", "RESOLVED"))));
        var result = service.run(request(List.of()));
        String raw = JSON.writeValueAsString(service.respond(result, false).body());
        assertTrue(raw.contains("ip-netmask: 192.0.2.0/24") && raw.contains("host-syn.example.test"), "security_admin sees the stored values");
        var masked = service.respond(result, true);
        String text = JSON.writeValueAsString(masked.body());
        for (String planted : List.of("192.0.2.0/24", "192.0.2.0", "host-syn.example.test", "NET-SYN-10", "NET-SYN-11")) assertFalse(text.contains(planted), planted);
        assertTrue(text.contains("DEFINITION_AT_CHANGE") && text.contains("Withheld in AIView") && text.contains("protocol/tcp/port: 443"));
        @SuppressWarnings("unchecked") var rows = (List<Map<String, Object>>) masked.body().get("rows");
        var source = cellOf(rows.stream().filter(r -> "10".equals(r.get("revisionId"))).findFirst().orElseThrow(), "source");
        String addressName = (String) refsOf(source, "before").get(0).get("name");
        assertTrue(addressName.startsWith("ADDR-"), "the typed namespace: " + addressName);
        assertEquals(addressName, refsOf(source, "after").get(0).get("name"), "one pseudonym per object id");
        assertTrue(((String) refsOf(source, "after").get(1).get("name")).startsWith("SVC-"));
    }
}
