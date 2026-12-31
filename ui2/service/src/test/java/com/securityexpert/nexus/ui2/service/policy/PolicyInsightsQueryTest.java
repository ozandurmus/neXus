package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.service.privacy.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/** The Insights read path: response shape, paging, filters, the detail view, an unsupported (ASA, FortiGate) package and the AIView projection. */
class PolicyInsightsQueryTest {
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);

    JsonNode json(Object body) { return mapper.valueToTree(body); }
    JsonNode masked(Object body) { return json(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips)); }

    @Test void overviewCountsFilterPagingAndDetailAreCoherent() {
        var snapshot = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "host", "any"), cp("r2", 2, "Accept", "host", "any"),
            PolicyInsightsTest.withHits(cp("r3", 3, "Accept", "net", "any"), 0L, null)));
        var all = json(query.insights(snapshot, 0, "", "", 90).body());
        assertTrue(all.path("supported").asBoolean());
        assertEquals("CP", all.path("vendor").asText());
        assertEquals(3, all.path("counts").path("rules").asInt());
        assertEquals(all.path("total").asInt(), all.path("insights").size());
        assertEquals(1, all.path("byType").path("I1").asInt()); assertEquals(1, all.path("byType").path("I10").asInt());
        // The I5 and I7 measurement blocks sit next to the I3 and I4 ones, with every counter and the not-evaluable list.
        for (String block : List.of("unionCover", "partialShadow", "merge", "safeReorder")) assertTrue(all.has(block), block);
        for (String key : List.of("evaluated", "candidates", "alreadyShadowed", "differsInSeveralCells", "differentEffect", "differentInstallOn", "anchorBlocked", "notProven", "narrowAboveWide", "notEvaluable"))
            assertTrue(all.path("merge").has(key), key);
        for (String key : List.of("evaluated", "safe", "safeInspectionChanges", "unsafeDifferentEffect", "anchorBlocked", "crossesSection", "notProven", "notEvaluable"))
            assertTrue(all.path("safeReorder").has(key), key);
        // r3 (the /24) overlaps r1 (one host) with the same action: one promote of r3 above r1, across r2, with no behaviour change.
        assertEquals(1, all.path("byType").path("I7").asInt());
        assertEquals(1, all.path("safeReorder").path("safe").asInt());
        var i1 = json(query.insights(snapshot, 0, "I1", "", 90).body());
        assertEquals(1, i1.path("total").asInt());
        var row = i1.path("insights").get(0);
        assertEquals("PROVEN", row.path("evidenceGrade").asText());
        assertEquals("INSTALL_STATE_NOT_VERIFIED", row.path("insightCaveats").get(0).asText());
        assertEquals(0, json(query.insights(snapshot, 0, "I1", "INDICATED", 90).body()).path("total").asInt());
        assertEquals(0, json(query.insights(snapshot, Integer.MAX_VALUE, "", "", 90).body()).path("insights").size());
        var detail = json(query.insightDetail(snapshot, row.path("insightId").asText(), 90).orElseThrow().body());
        assertEquals(2, detail.path("rules").size());
        assertEquals("r2", detail.path("rules").get(0).path("id").asText());
        // The cells of both rules resolve: every object they name is listed once, without members or values.
        var named = new java.util.TreeSet<String>();
        for (JsonNode o : detail.path("ruleObjects")) { named.add(o.path("id").asText()); assertEquals(0, o.path("values").size()); }
        assertEquals(java.util.Set.of("any", "host"), named);
        assertEquals(named.size(), detail.path("ruleObjects").size());
        assertTrue(query.insightDetail(snapshot, "not-an-insight", 90).isEmpty());
    }
    @Test void typeI6IsAcceptedByTheRouteFiltersTheListAndAnUnsupportedPackageStillAnswersUnsupported() {
        var snapshot = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "any", "any"), cp("r2", 2, "Accept", "host", "any")));
        var mocked = mock(PolicyQueryService.class);
        when(mocked.find("p1")).thenReturn(Optional.of(snapshot));
        when(mocked.insights(snapshot, 0, "I6", "", 90)).thenAnswer(inv -> query.insights(snapshot, 0, "I6", "", 90));
        var controller = new com.securityexpert.nexus.ui2.service.policy.PolicyController(mocked);
        assertEquals(400, controller.insights("p1", 0, "I15", "", 90).getStatusCode().value(), "an unknown type is still refused");
        var ok = controller.insights("p1", 0, "I6", "", 90);
        assertEquals(200, ok.getStatusCode().value());
        var body = json(((PolicyResponse) ok.getBody()).body());
        assertEquals(2, body.path("total").asInt(), "both rules are High: any destination and any service");
        for (JsonNode row : body.path("insights")) {
            assertEquals("I6", row.path("insightType").asText()); assertEquals("PROVEN", row.path("evidenceGrade").asText());
            assertEquals("TRAFFIC_LOGS", row.path("raiseTo").path("insightNeeds").asText()); assertEquals("SUPPORTED", row.path("raiseTo").path("evidenceGrade").asText());
        }
        assertEquals(2, json(query.insights(snapshot, 0, "", "", 90).body()).path("byType").path("I6").asInt());
        assertEquals(0, json(query.insights(snapshot, 0, "I6", "INDICATED", 90).body()).path("total").asInt());
        var masked = masked(query.insights(snapshot, 0, "I6", "", 90).body());
        assertFalse(masked.toString().contains("OBJ-RULE-"));
        assertEquals(json(query.insights(snapshot, 0, "I6", "", 90).body()).path("insights").get(0).path("evidence"), masked.path("insights").get(0).path("evidence"));
        var maskedCounter = masked.path("insights").get(0).path("counter");
        assertEquals("High", maskedCounter.path("permissivenessLevel").asText(), "the level is a closed word, never a pseudonym");
        assertTrue(maskedCounter.path("permissivenessScore").isNumber());
        for (String vendor : List.of("ASA", "FGT")) {
            var other = json(query.insights(PolicyUnionCoverTest.unsupportedVendorSnapshot(vendor), 0, "I6", "", 90).body());
            assertFalse(other.path("supported").asBoolean(), vendor);
            assertFalse(other.has("insights"));
        }
    }
    @Test void broadRowsCarryTheRuleActionWordAndItsClassAlsoInAiview() {
        var snapshot = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "any", "any"), cp("r2", 2, "Drop", "any", "any"),
            cp("r3", 3, "Apply Layer", "any", "any")));
        var body = query.insights(snapshot, 0, "I6", "", 90).body();
        for (JsonNode answer : List.of(json(body), masked(body))) {
            var found = new java.util.TreeMap<String, String>();
            for (JsonNode row : answer.path("insights"))
                found.put(row.path("rules").get(0).path("ruleId").asText(), row.path("action").asText() + " " + row.path("actionClass").asText());
            assertEquals(Map.of("r1", "Accept ALLOW", "r2", "Drop DENY", "r3", "Apply Layer OTHER"), found);
        }
        assertEquals("OTHER", PolicyNormalization.actionClass(null));
        assertEquals("OTHER", PolicyNormalization.actionClass("UNKNOWN"));
        for (String deny : List.of("Drop", "Reject", "deny", "drop", "reset-both")) assertEquals("DENY", PolicyNormalization.actionClass(deny), deny);
        for (String allow : List.of("Accept", "allow", "permit", "accept")) assertEquals("ALLOW", PolicyNormalization.actionClass(allow), allow);
    }
    @Test void aPackageOfAnotherVendorIsUnsupportedNotEmpty() {
        // Phase P2 opened Palo Alto (PolicyInsightsPanTest); ASA and FortiGate stay unsupported.
        for (String vendor : List.of("ASA", "FGT")) {
            var other = PolicyUnionCoverTest.unsupportedVendorSnapshot(vendor);
            var body = json(query.insights(other, 0, "", "", 90).body());
            assertFalse(body.path("supported").asBoolean(), vendor);
            assertFalse(body.has("insights")); assertFalse(body.has("counts"));
            assertTrue(query.insightDetail(other, "x", 90).isEmpty());
        }
        var pan = PolicyHygieneTest.snapshot(List.of(PolicyHygieneTest.rule("r1", "any", "any", "allow", true)), PolicyHygieneTest.objects());
        assertTrue(json(query.insights(pan, 0, "", "", 90).body()).path("supported").asBoolean(), "Palo Alto answers /insights");
        var proposal = json(query.proposal(pan, 90).body());
        assertTrue(proposal.path("supported").asBoolean(), "Palo Alto answers the read-only reorder proposal route (G1020)");
    }
    @Test void proposalControllerValidatesDaysUsesHeavyGuardAndProjectsForAiview() {
        var snapshot = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "host", "any"), cp("r2", 2, "Accept", "host", "any"),
            PolicyInsightsTest.withHits(cp("r3", 3, "Accept", "net", "any"), 0L, null)));
        var mocked = mock(PolicyQueryService.class);
        when(mocked.find("p1")).thenReturn(Optional.of(snapshot));
        when(mocked.proposal(snapshot, 90)).thenAnswer(inv -> query.proposal(snapshot, 90));
        var controller = new com.securityexpert.nexus.ui2.service.policy.PolicyController(mocked);
        assertEquals(400, controller.proposal("p1", 0).getStatusCode().value());
        assertEquals(400, controller.proposal("p1", 36501).getStatusCode().value());
        assertEquals(404, controller.proposal("missing", 90).getStatusCode().value());
        var ok = controller.proposal("p1", 90);
        assertEquals(200, ok.getStatusCode().value());
        var body = json(((PolicyResponse) ok.getBody()).body());
        assertTrue(body.path("supported").asBoolean());
        assertEquals(1, body.path("accepted").asInt());
        assertEquals("EQUIVALENT", body.path("packageVerdict").asText());
        var projected = masked(((PolicyResponse) ok.getBody()).body());
        assertFalse(projected.toString().contains("OBJ-RULE-"));
        assertEquals(PolicyProposalView.CAVEAT, projected.path("caveat").asText());
        // Saturated bulkhead answers 503 POLICY_BUSY.
        var saturated = new PolicyBulkhead(1, 0);
        try (var ignored = saturated.tryEnter()) {
            assertEquals(503, new com.securityexpert.nexus.ui2.service.policy.PolicyController(mocked, saturated).proposal("p1", 90).getStatusCode().value());
        }
    }
    @Test void theAiviewProjectionKeepsGradesAndCountsAndMasksRuleNames() {
        var snapshot = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "host", "any"), cp("r2", 2, "Accept", "host", "any"),
            PolicyInsightsTest.withHits(cp("r3", 3, "Accept", "net", "any"), 0L, null)));
        var body = masked(query.insights(snapshot, 0, "", "", 90).body());
        assertEquals(3, body.path("counts").path("rules").asInt());
        assertTrue(body.path("merge").path("evaluated").isNumber(), "the I5 counters pass the projection as numbers");
        assertTrue(body.path("safeReorder").path("evaluated").isNumber(), "the I7 counters pass the projection as numbers");
        for (JsonNode row : body.path("insights")) {
            assertTrue(PolicyInsights.TYPES.contains(row.path("insightType").asText()));
            assertTrue(PolicyInsights.GRADES.contains(row.path("evidenceGrade").asText()));
            assertTrue(PolicyInsights.NEEDS.contains(row.path("raiseTo").path("insightNeeds").asText()));
            for (JsonNode e : row.path("evidence")) assertTrue(PolicyHygiene.EVIDENCE.contains(e.asText()) || PolicyInsights.EVIDENCE.contains(e.asText()) || PolicyPrivacy.permissivenessReason(e.asText()) || PolicyZeroHits.isSentence(e.asText()), e.asText());
            for (JsonNode rule : row.path("rules")) assertNotEquals(names.maskPolicyName("x", "y"), "", "projection ran");
        }
        // The synthetic rule names must not pass through unchanged.
        assertFalse(body.toString().contains("OBJ-RULE-"), "rule names are pseudonymised for aiview");
        var detailId = json(query.insights(snapshot, 0, "I1", "", 90).body()).path("insights").get(0).path("insightId").asText();
        var detail = masked(query.insightDetail(snapshot, detailId, 90).orElseThrow().body());
        assertEquals(2, detail.path("rules").size());
        assertFalse(detail.toString().contains("OBJ-RULE-"));
        assertEquals(2, detail.path("ruleObjects").size());
        assertFalse(detail.toString().contains("OBJ-TEST-"), "object names in the compared cells are pseudonymised for aiview");
    }
    @Test void theAiviewProjectionKeepsNotReadableAndWaitingCountsUnmangled() {
        var objects = new HashMap<>(cpObjects());
        objects.put("role-dyn", new com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject(
            "role-dyn", "OBJ-ROLE-01", "access-role", List.of(), List.of(), "DYNAMIC"));
        var base = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "role-dyn", "net"), cp("r2", 2, "Drop", "host", "net")));
        var snapshot = new com.securityexpert.nexus.ui2.policy.PolicySnapshot(base.metadata(), base.sections(), objects);
        var counts = masked(query.insights(snapshot, 0, "", "", 90).body()).path("counts");
        assertEquals(1, counts.path("notReadable").asInt());
        assertEquals(1, counts.path("waiting").asInt());
        assertEquals(PolicyHygiene.ACCESS_ROLE_CONSTRAINT, counts.path("notDecidable").get(0).path("shadowReason").asText());
        var waiting = counts.path("waitingRules").get(0);
        assertEquals("r1", waiting.path("blockingRuleId").asText());
        assertEquals(1, waiting.path("blockingRuleNumber").asInt());
        assertEquals(PolicyHygiene.ACCESS_ROLE_CONSTRAINT, waiting.path("shadowReason").asText());
        assertEquals("LOGS", waiting.path("reasonClass").asText());
        assertEquals(1, waiting.path("rules").asInt());
    }
    // ---- what a zero hit count proves on Check Point (PO 2026-12-16 D2): word for word from the decision record ----

    static final String CP_SILENT_ZERO = "Check Point hit counts total only supported gateways with Hit Count enabled; a zero means no match on "
        + "those gateways, and gateways with Hit Count disabled, unsupported gateways, or documented vendor hit-count defects also report zero.";
    static final String CP_RETENTION_UNKNOWN = "Management hit-count retention is not known (Check Point default is 3 months); hits older than "
        + "the management retention period are not reported by the manager.";

    @Test void checkPointUnusedAnswersCarryTheTwoCaveatSentencesAlsoWhenMasked() {
        var snapshot = csvSnapshot("RULE-ALPHA-02");
        var expected = json(List.of(CP_SILENT_ZERO, CP_RETENTION_UNKNOWN));
        for (String type : List.of("", "I10")) {
            var body = query.insights(snapshot, 0, type, "", 90).body();
            assertEquals(expected, json(body).path("cpUnusedCaveat"), "list, type " + type);
            assertEquals(expected, masked(body).path("cpUnusedCaveat"), "aiview list, type " + type);
        }
        assertFalse(json(query.insights(snapshot, 0, "I1", "", 90).body()).has("cpUnusedCaveat"), "a list without unused rules carries none");
        var unused = json(query.insights(snapshot, 0, "I10", "", 90).body()).path("insights").get(0).path("insightId").asText();
        var detail = query.insightDetail(snapshot, unused, 90).orElseThrow().body();
        assertEquals(expected, json(detail).path("cpUnusedCaveat"));
        assertEquals(expected, masked(detail).path("cpUnusedCaveat"));
        var other = json(query.insights(snapshot, 0, "I1", "", 90).body()).path("insights").get(0).path("insightId").asText();
        assertFalse(json(query.insightDetail(snapshot, other, 90).orElseThrow().body()).has("cpUnusedCaveat"));
        assertEquals("Withheld in AIView", PolicyPrivacy.mask("OBJ-RULE-" + "planted", "cpUnusedCaveat", names, ips), "only the two fixed sentences pass");
    }

    @Test void theCsvCaveatsCellOfACheckPointUnusedRowCarriesTheTwoSentences() {
        var snapshot = csvSnapshot("RULE-ALPHA-02");
        for (boolean masked : List.of(false, true)) {
            var rows = lines(csv(snapshot, "", "", masked)).stream().skip(1).toList();
            var unused = rows.stream().filter(row -> row.contains(",\"I10\",")).toList();
            assertEquals(1, unused.size());
            assertTrue(unused.get(0).contains(CP_SILENT_ZERO + " " + CP_RETENTION_UNKNOWN), unused.get(0));
            assertTrue(rows.stream().filter(row -> !row.contains(",\"I10\",")).noneMatch(row -> row.contains("Hit Count") || row.contains("retention")));
        }
    }

    // ---- the insight list as CSV (design section 8 item 2) ----
    static com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule renamed(com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule r, String name) {
        return new com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule(r.id(), r.uuid(), r.number(), name, r.enabled(), r.source(), r.destination(), r.service(),
            r.application(), r.action(), r.log(), r.comment(), r.extras(), r.hitCounts());
    }
    com.securityexpert.nexus.ui2.policy.PolicySnapshot csvSnapshot(String shadowedName) {
        return cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "host", "any"), renamed(cp("r2", 2, "Accept", "host", "any"), shadowedName),
            PolicyInsightsTest.withHits(cp("r3", 3, "Accept", "net", "any"), 0L, null)));
    }
    String csv(com.securityexpert.nexus.ui2.policy.PolicySnapshot snapshot, String type, String grade, boolean masked) {
        return new String(query.insightsCsv(snapshot, type, grade, 90, masked), java.nio.charset.StandardCharsets.UTF_8);
    }
    static List<String> lines(String csv) { return Arrays.stream(csv.split("\r\n")).toList(); }

    @Test void csvHasAFixedHeaderAndOneRowPerListedInsightForEveryFilter() {
        var snapshot = csvSnapshot("RULE-ALPHA-02");
        String header = "Insight id,Type,Evidence grade,Can be raised to,Needs,Scope,Rule numbers,Rule names,Rule ids,Rule roles,Object ids,Caveats,Evidence,Schedule state,Schedule end,Object scope,Evidence collected,Seen in logs state,Seen in logs last day (UTC),Covered log days,Hits,Last hit,Install-on,Comment preview";
        var all = json(query.insights(snapshot, 0, "", "", 90).body());
        assertTrue(all.path("total").asInt() >= 3, "the fixture carries several insight types");
        var types = new TreeSet<String>(); var grades = new TreeSet<String>();
        for (JsonNode row : all.path("insights")) { types.add(row.path("insightType").asText()); grades.add(row.path("evidenceGrade").asText()); }
        assertTrue(types.size() >= 2 && !grades.isEmpty());
        List<String[]> filters = new ArrayList<>(); filters.add(new String[] {"", ""});
        for (String t : types) filters.add(new String[] {t, ""});
        for (String g : grades) filters.add(new String[] {"", g});
        for (String t : types) for (String g : grades) filters.add(new String[] {t, g});
        for (String[] f : filters) {
            var lines = lines(csv(snapshot, f[0], f[1], false));
            assertEquals(header, lines.get(0), "fixed header");
            var list = json(query.insights(snapshot, 0, f[0], f[1], 90).body());
            assertEquals(list.path("total").asInt(), lines.size() - 1, "rows = list total for " + Arrays.toString(f));
            // The list's order: the same insight ids, top to bottom.
            for (int i = 0; i < list.path("insights").size(); i++) assertTrue(lines.get(i + 1).startsWith("\"" + list.path("insights").get(i).path("insightId").asText() + "\","), "order row " + i);
        }
        assertTrue(csv(snapshot, "", "", false).endsWith("\r\n"));
    }
    @Test void csvGuardsAFormulaPrefixedRuleName() {
        var snapshot = csvSnapshot("=HYPERLINK(\"x\")");
        var csv = csv(snapshot, "", "", false);
        assertFalse(csv.contains(",\"=HYPERLINK"), "no cell starts with =");
        assertTrue(csv.contains("\"'=HYPERLINK(\"\"x\"\")"), "the cell is prefixed with an apostrophe and quotes are doubled");
        for (String prefix : List.of("=", "+", "-", "@", "\t", "\r")) {
            var row = csv(csvSnapshot(prefix + "cmd"), "", "", false);
            assertFalse(row.contains(",\"" + prefix + "cmd"), "guarded: " + prefix.strip());
        }
    }
    @Test void aMaskedCsvCarriesNoRawNamesTheUnmaskedOneDoes() {
        var snapshot = csvSnapshot("FW-TANGO-04 via 192.0.2.7");
        var raw = csv(snapshot, "", "", false);
        var masked = csv(snapshot, "", "", true);
        assertTrue(raw.contains("FW-TANGO-04 via 192.0.2.7"));
        assertFalse(masked.contains("FW-TANGO-04")); assertFalse(masked.contains("192.0.2.7")); assertFalse(masked.contains("OBJ-RULE-"));
        assertEquals(lines(raw).size(), lines(masked).size());
        // Exactly the projection the JSON list gives the masked caller: the same rule names, in the same order.
        var list = masked(query.insights(snapshot, 0, "", "", 90).body());
        var maskedLines = lines(masked);
        for (int i = 0; i < list.path("insights").size(); i++) {
            var names = new ArrayList<String>();
            for (JsonNode r : list.path("insights").get(i).path("rules")) names.add(r.path("name").asText());
            assertTrue(maskedLines.get(i + 1).contains("\"" + String.join("; ", names) + "\""), "masked names of row " + i + " equal the list's");
        }
    }
    @Test void csvControllerValidatesAnswers404SetsHeadersAndMasksForAiview() {
        var snapshot = csvSnapshot("RULE-ALPHA-02");
        var mocked = mock(PolicyQueryService.class);
        when(mocked.find("p1")).thenReturn(Optional.of(snapshot));
        when(mocked.insightsCsv(any(), anyString(), anyString(), anyInt(), anyBoolean())).thenAnswer(inv -> query.insightsCsv(snapshot, inv.getArgument(1), inv.getArgument(2), inv.getArgument(3), inv.getArgument(4)));
        var controller = new com.securityexpert.nexus.ui2.service.policy.PolicyController(mocked);
        var request = mock(jakarta.servlet.http.HttpServletRequest.class);
        assertEquals(400, controller.insightsCsv("p1", "I99", "", 90, request).getStatusCode().value());
        assertEquals(400, controller.insightsCsv("p1", "", "BOGUS", 90, request).getStatusCode().value());
        assertEquals(400, controller.insightsCsv("p1", "", "", 0, request).getStatusCode().value());
        assertEquals(400, controller.insightsCsv("p1", "", "", 36501, request).getStatusCode().value());
        assertEquals(404, controller.insightsCsv("missing", "", "", 90, request).getStatusCode().value());
        var ok = controller.insightsCsv("p1", "", "", 90, request);
        assertEquals(200, ok.getStatusCode().value());
        assertEquals("attachment; filename=policy-insights.csv", ok.getHeaders().getFirst("Content-Disposition"));
        assertTrue(ok.getHeaders().getFirst("Cache-Control").contains("no-store"));
        assertTrue(String.valueOf(ok.getHeaders().getContentType()).startsWith("text/csv"));
        verify(mocked).insightsCsv(snapshot, "", "", 90, false);
    }
    @SuppressWarnings("unchecked")
    @Test void theCsvRouteHandsTheUsageLedgerToTheFileAndTheLedgerFunctionAsksForThePoliciesRules() {
        var snapshot = csvSnapshot("RULE-ALPHA-02");
        var mocked = mock(PolicyQueryService.class);
        when(mocked.find("p1")).thenReturn(Optional.of(snapshot));
        var view = mock(RouRuleLedgerView.class);
        var seen = new RouRuleLedgerView.RuleLedger("r3", RouRuleLedgerView.State.SEEN, null, java.time.Instant.parse("2026-11-29T10:00:00Z"), java.time.Instant.parse("2026-11-01T10:00:00Z"),
            9L, 3, 40, 60, null, null, 0, false, false);
        when(view.rulesForPolicy(eq("p1"), anyList())).thenReturn(List.of(seen));
        when(mocked.insightsCsv(any(), anyString(), anyString(), anyInt(), anyBoolean(), any())).thenAnswer(inv ->
            query.insightsCsv(snapshot, inv.getArgument(1), inv.getArgument(2), inv.getArgument(3), inv.getArgument(4), inv.getArgument(5)));
        var controller = new PolicyController(mocked, new PolicyBulkhead(), new PolicyHygieneFleetSummary(mocked), null, view);
        var ok = controller.insightsCsv("p1", "", "", 90, mock(jakarta.servlet.http.HttpServletRequest.class));
        assertEquals(200, ok.getStatusCode().value());
        var rows = lines(new String((byte[]) ok.getBody(), java.nio.charset.StandardCharsets.UTF_8));
        var i10 = rows.stream().filter(line -> line.contains("\"I10\"")).toList();
        assertEquals(1, i10.size());
        assertTrue(i10.get(0).endsWith("\"SEEN\",\"2026-11-29\",\"40\",\"\",\"\",\"\",\"\""), "the three ledger cells precede the four empty counter-fact cells of the I10 row: " + i10.get(0));
        verify(view).rulesForPolicy(eq("p1"), eq(List.of("r3")));
        for (String line : rows) if (!line.contains("\"I10\"") && !line.startsWith("Insight id")) {
            String[] cells = line.substring(1, line.length() - 1).split("\",\"", -1);
            assertEquals(List.of("", "", ""), List.of(cells).subList(cells.length - 7, cells.length - 4), "empty ledger cells: " + line);
        }
    }
    @Test void anUnsupportedPackageAnswersTheHeaderRowOnly() {
        for (String vendor : List.of("ASA", "FGT")) {
            var body = lines(csv(PolicyUnionCoverTest.unsupportedVendorSnapshot(vendor), "", "", false));
            assertEquals(1, body.size(), vendor);
            assertTrue(body.get(0).startsWith("Insight id,Type,"), vendor);
            assertEquals(1, lines(csv(PolicyUnionCoverTest.unsupportedVendorSnapshot(vendor), "I1", "PROVEN", true)).size(), vendor);
        }
    }
}
